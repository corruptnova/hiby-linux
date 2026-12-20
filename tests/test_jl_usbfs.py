import os
import struct
import tempfile
import unittest

from jldfu import device, flasher, loader, ufw, usbfs
from jldfu.transport import CommandFailed, TransportError
from tests import jl_samples as S
from tests.fake_bot import EP_IN, EP_OUT, FakeBotIo
from tests.fake_jl import FakeJl


class Echo:
    """SCSI target: 0xC1 returns n bytes, 0xC2 accepts data, 0xC3 fails."""

    def __init__(self):
        self.got = None

    def execute(self, cdb, data_out=None, data_in_len=0, timeout=None):
        if cdb[0] == 0xC1:
            return bytes(range(256)) * (data_in_len // 256) + bytes(data_in_len % 256)
        if cdb[0] == 0xC2:
            self.got = data_out
            return b""
        raise CommandFailed(1, bytes.fromhex("700005000000000a00000000240000000000"))


def bot(target=None):
    io = FakeBotIo(target or Echo())
    return usbfs.BotTransport(io, ep_out=EP_OUT, ep_in=EP_IN), io


class Bot(unittest.TestCase):
    def test_data_in(self):
        t, io = bot()
        self.assertEqual(t.execute(bytes([0xC1]) + bytes(15), data_in_len=512), bytes(range(256)) * 2)

    def test_cbw_layout(self):
        t, io = bot()
        sent = []
        orig = io.bulk
        io.bulk = lambda ep, d, tmo: (sent.append(bytes(d)) if ep == EP_OUT else None) or orig(ep, d, tmo)
        t.execute(bytes([0xC1]) + bytes(15), data_in_len=16)
        t.execute(bytes([0xC1]) + bytes(15), data_in_len=16)
        sig, tag1, dlen, flags, lun, cblen = struct.unpack_from("<4sIIBBB", sent[0])
        self.assertEqual((sig, dlen, flags, lun, cblen), (b"USBC", 16, 0x80, 0, 16))
        self.assertEqual(sent[0][15:31], bytes([0xC1]) + bytes(15))
        self.assertEqual(struct.unpack_from("<I", sent[1], 4)[0], tag1 + 1)

    def test_data_out(self):
        target = Echo()
        t, io = bot(target)
        t.execute(bytes([0xC2]) + bytes(15), data_out=b"z" * 0x8000)
        self.assertEqual(target.got, b"z" * 0x8000)
        self.assertTrue(all(n <= usbfs.MAX_BULK for ep, n in io.calls))

    def test_large_data_in_is_chunked(self):
        t, io = bot()
        self.assertEqual(len(t.execute(bytes([0xC1]) + bytes(15), data_in_len=0x8000)), 0x8000)
        self.assertTrue(all(n <= usbfs.MAX_BULK for ep, n in io.calls))

    def test_check_condition_reports_sense(self):
        t, io = bot()
        with self.assertRaises(CommandFailed) as cm:
            t.execute(bytes([0xC3]) + bytes(15), data_in_len=16)
        self.assertEqual(cm.exception.sense[2] & 0x0F, 5)
        self.assertEqual(cm.exception.sense[12], 0x24)
        self.assertEqual(t.execute(bytes([0xC1]) + bytes(15), data_in_len=256), bytes(range(256)))

    def test_device_gone(self):
        t, io = bot()
        io.gone = True
        with self.assertRaises(TransportError):
            t.execute(bytes([0xC1]) + bytes(15), data_in_len=16)

    def test_inquiry(self):
        t, io = bot()
        self.assertEqual(device.Device(t).inquiry(), ("WL83", "UBOOT1.00"))

    def test_full_flash_over_bot(self):
        f = ufw.parse_ufw(S.build_ufw(image=S.build_image(product="AC792N_TEST", size=0x8000)))
        fake = FakeJl(product="AC792N_TEST")
        t, io = bot(fake)
        with S.pin_test_loader():
            flasher.flash(device.Device(t), f, S.TEST_LOADER)
        self.assertEqual(fake.rebooted_with, 2000)


class Discovery(unittest.TestCase):
    def make(self, root, name, vid, pid, busnum=3, devnum=7, iface_class=8, driver="usb-storage"):
        d = os.path.join(root, name)
        os.makedirs(d)
        for k, v in (("idVendor", f"{vid:04x}"), ("idProduct", f"{pid:04x}"), ("busnum", str(busnum)),
                     ("devnum", str(devnum)), ("product", "WL83UBOOT1.00")):
            with open(os.path.join(d, k), "w") as f:
                f.write(v + "\n")
        i = os.path.join(root, name + ":1.0")
        os.makedirs(i)
        for k, v in (("bInterfaceNumber", "00"), ("bInterfaceClass", f"{iface_class:02x}")):
            with open(os.path.join(i, k), "w") as f:
                f.write(v + "\n")
        for ep, typ in (("ep_81", "Bulk"), ("ep_02", "Bulk")):
            e = os.path.join(i, ep)
            os.makedirs(e)
            for k, v in (("bEndpointAddress", ep[3:]), ("type", typ)):
                with open(os.path.join(e, k), "w") as f:
                    f.write(v + "\n")
        if driver:
            os.makedirs(os.path.join(root, "drivers", driver), exist_ok=True)
            os.symlink(os.path.join(root, "drivers", driver), os.path.join(i, "driver"))

    def test_finds_bootloader(self):
        with tempfile.TemporaryDirectory() as root:
            self.make(root, "3-2", 0x4C4A, 0x2942)
            self.make(root, "3-3", 0x1234, 0x5678, devnum=8)
            (d,) = usbfs.find_bootloaders(root)
            self.assertEqual((d.vid, d.pid, d.node, d.interface, d.ep_in, d.ep_out, d.driver),
                             (0x4C4A, 0x2942, "/dev/bus/usb/003/007", 0, 0x81, 0x02, "usb-storage"))
            self.assertEqual(d.product, "WL83UBOOT1.00")

    def test_ignores_non_storage_interface(self):
        with tempfile.TemporaryDirectory() as root:
            self.make(root, "3-2", 0x4C4A, 0x2942, iface_class=3)
            self.assertEqual(usbfs.find_bootloaders(root), [])



class Stalls(unittest.TestCase):
    def test_stalled_command_block_is_not_delivered_and_recovered(self):
        t, io = bot()
        io.halted = {EP_OUT}
        with self.assertRaises(TransportError) as cm:
            t.execute(bytes([0xC1]) + bytes(15), data_in_len=16)
        self.assertFalse(cm.exception.delivered)
        self.assertEqual(t.execute(bytes([0xC1]) + bytes(256 - 241), data_in_len=256), bytes(range(256)))

    def test_failure_after_the_command_block_counts_as_delivered(self):
        t, io = bot()
        orig = io.bulk

        def bulk(ep, d, tmo):
            if ep == EP_IN:
                raise OSError(110, "Connection timed out")
            return orig(ep, d, tmo)
        io.bulk = bulk
        with self.assertRaises(TransportError) as cm:
            t.execute(bytes([0xC1]) + bytes(15), data_in_len=16)
        self.assertTrue(cm.exception.delivered)


class Races(unittest.TestCase):
    def test_device_half_gone_while_scanning_is_skipped(self):
        with tempfile.TemporaryDirectory() as root:
            Discovery().make(root, "3-2", 0x4C4A, 0x2942)
            os.remove(os.path.join(root, "3-2", "devnum"))           # re-enumerating
            os.makedirs(os.path.join(root, "3-5"))
            with open(os.path.join(root, "3-5", "idVendor"), "w") as f:  # no idProduct yet
                f.write("4c4a\n")
            self.assertEqual(usbfs.find_bootloaders(root), [])

    def test_interface_half_gone_is_skipped(self):
        with tempfile.TemporaryDirectory() as root:
            Discovery().make(root, "3-2", 0x4C4A, 0x2942)
            os.remove(os.path.join(root, "3-2:1.0", "bInterfaceNumber"))
            self.assertEqual(usbfs.find_bootloaders(root), [])


class RecoveryAfterUsbErrors(unittest.TestCase):
    def test_timeout_after_command_block_triggers_reset_recovery(self):
        t, io = bot()
        recovered = []
        io.reset_recovery = lambda: recovered.append(1)
        orig = io.bulk

        def bulk(ep, d, tmo):
            if ep == EP_IN:
                raise OSError(110, "Connection timed out")
            return orig(ep, d, tmo)
        io.bulk = bulk
        with self.assertRaises(TransportError):
            t.execute(bytes([0xC1]) + bytes(15), data_in_len=16)
        self.assertEqual(recovered, [1])


if __name__ == "__main__":
    unittest.main()

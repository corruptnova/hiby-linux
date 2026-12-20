import os
import tempfile
import unittest

from jldfu import dacmode


def xor8(b):
    x = 0
    for v in b:
        x ^= v
    return x


class FakeDac:
    """Control-transfer level W4 in DAC mode.

    v2 (firmware 1.30, observed 2026-12-18): requests need [0x3D] = XOR of bytes 0..59, replies are
    05 <cmd echo> <status> <data...> with a BE16 XOR checksum at 0x3C; cmd 6 answers version 2.0.
    v1 (firmware 1.00, from the capture): no checksums, info replies are 00 00 00 00 + JSON, and
    cmd 6 gets no meaningful answer.
    """

    def __init__(self, version=2):
        self.version = version
        self.sent, self.pending = [], None
        self.values = {0: "HiBy W4 CYAN", 1: "AC7923B", 3: "1.30"}

    def _reply_v2(self, cmd, status, data=b""):
        r = bytearray(62)
        r[0] = 5
        r[1:5] = cmd.to_bytes(4, "little")
        r[5] = status
        r[6:6 + len(data)] = data
        r[0x3C:0x3E] = xor8(r[:0x3C]).to_bytes(2, "big")
        return bytes(r)

    def control(self, rtype, req, value, index, data_or_len=0, timeout_ms=1000):
        if rtype == 0x21 and req == 0x09:
            d = bytes(data_or_len)
            self.sent.append(d)
            cmd = int.from_bytes(d[1:5], "little")
            if self.version == 2:
                if d[0x3D] != xor8(d[:0x3C]):
                    self.pending = self._reply_v2(cmd, 8)              # ERROR_CHECKSUM
                elif cmd == 6:
                    self.pending = self._reply_v2(6, 0, b"\x02\x00")
                elif cmd == 0:
                    key = d[6]
                    self.pending = self._reply_v2(0, 0, ('{"%d":"%s"}' % (key, self.values[key])).encode())
            else:
                if cmd == 0:
                    key = d[6]
                    self.pending = b"\0\0\0\0" + ('{"%d":"%s"}' % (key, self.values[key])).encode()
                elif cmd == 6:
                    self.pending = bytes(62)                            # stale/garbage
            return len(d)
        if rtype == 0xA1 and req == 0x01:
            r, self.pending = self.pending or b"", None
            return r
        raise AssertionError("unexpected control transfer")


class Reports(unittest.TestCase):
    def test_v1_enter_dfu_report_matches_official_tool(self):
        self.assertEqual(dacmode.build_report(dacmode.CMD_ENTER_DFU, v2=False),
                         bytes.fromhex("05ff55bbaa") + bytes(57))

    def test_v2_report_has_checksum(self):
        r = dacmode.build_report(dacmode.CMD_ENTER_DFU, v2=True)
        self.assertEqual(r[:5], bytes.fromhex("05ff55bbaa"))
        self.assertEqual((r[0x3C], r[0x3D]), (0, 0xBE))

    def test_version_query_matches_official_tool(self):
        # HiBy's tool always sends cmd 6 with the checksum (capture: ... 00 03)
        self.assertEqual(dacmode.build_report(dacmode.CMD_PROTO_VERSION, v2=True),
                         bytes.fromhex("0506") + bytes(59) + b"\x03")

    def test_unknown_command_refused(self):
        with self.assertRaises(ValueError):
            dacmode.build_report(0x1000000A)


class HidV2(unittest.TestCase):
    def test_detects_v2_and_reads_info(self):
        dev = FakeDac(version=2)
        h = dacmode.HibyHid(dev.control, 3)
        self.assertEqual(h.protocol, 2)
        self.assertEqual(h.info(dacmode.KEY_NAME), "HiBy W4 CYAN")
        self.assertEqual(h.info(dacmode.KEY_VERSION), "1.30")
        self.assertTrue(all(s[0x3D] == xor8(s[:0x3C]) for s in dev.sent))

    def test_enter_dfu_v2(self):
        dev = FakeDac(version=2)
        dacmode.HibyHid(dev.control, 3).enter_dfu()
        self.assertEqual(dev.sent[-1], dacmode.build_report(dacmode.CMD_ENTER_DFU, v2=True))


class HidV1(unittest.TestCase):
    def test_falls_back_to_v1(self):
        dev = FakeDac(version=1)
        h = dacmode.HibyHid(dev.control, 2)
        self.assertEqual(h.protocol, 1)
        self.assertEqual(h.info(dacmode.KEY_VERSION), "1.30")
        self.assertEqual(dev.sent[-1], bytes.fromhex("05000000000203") + bytes(55))

    def test_enter_dfu_v1(self):
        dev = FakeDac(version=1)
        dacmode.HibyHid(dev.control, 2).enter_dfu()
        self.assertEqual(dev.sent[-1], bytes.fromhex("05ff55bbaa") + bytes(57))

    def test_enter_dfu_tolerates_disconnect(self):
        dev = FakeDac(version=2)
        h = dacmode.HibyHid(dev.control, 3)

        def gone(*a, **k):
            raise OSError(71, "Protocol error")
        h.control = gone
        h.enter_dfu()


W4_130_CONTROL_DESC = bytes.fromhex("0632ff0903a101150026ff00850609007508953d9122850709007508953d8102"
                                    "850509007508953db20201c0")
W4_130_CONSUMER_DESC = bytes.fromhex("050c0901a1011500250109e909ea09e209cd09b509b609b309b709ca09cb09cc"
                                     "09e00a50010a510109b009b1750195108142c0")


class Discovery(unittest.TestCase):
    def _device(self, root, interfaces):
        d = os.path.join(root, "1-4")
        os.makedirs(d)
        for k, v in (("idVendor", "32bb"), ("idProduct", "0004"), ("busnum", "1"), ("devnum", "12"),
                     ("product", "HiBy W4")):
            with open(os.path.join(d, k), "w") as f:
                f.write(v + "\n")
        for n, cls, drv, desc in interfaces:
            i = os.path.join(root, f"1-4:1.{n}")
            os.makedirs(i)
            with open(os.path.join(i, "bInterfaceNumber"), "w") as f:
                f.write(f"{n:02x}\n")
            with open(os.path.join(i, "bInterfaceClass"), "w") as f:
                f.write(cls + "\n")
            if drv:
                os.makedirs(os.path.join(root, "drv", drv), exist_ok=True)
                os.symlink(os.path.join(root, "drv", drv), os.path.join(i, "driver"))
            if desc is not None:
                h = os.path.join(i, f"0003:32BB:0004.{n:04X}")
                os.makedirs(h)
                with open(os.path.join(h, "report_descriptor"), "wb") as f:
                    f.write(desc)

    def test_firmware_100_layout_driverless_interface_2(self):
        with tempfile.TemporaryDirectory() as root:
            self._device(root, [(0, "01", "snd-usb-audio", None), (1, "01", "snd-usb-audio", None),
                                (2, "03", None, None)])
            (dac,) = dacmode.find_dacs(root)
            self.assertEqual((dac.node, dac.interface, dac.product), ("/dev/bus/usb/001/012", 2, "HiBy W4"))

    def test_firmware_130_layout_usage_page_ff32(self):
        with tempfile.TemporaryDirectory() as root:
            self._device(root, [(0, "01", "snd-usb-audio", None), (1, "01", "snd-usb-audio", None),
                                (2, "01", "snd-usb-audio", None),
                                (3, "03", "usbhid", W4_130_CONTROL_DESC),
                                (4, "03", "usbhid", W4_130_CONSUMER_DESC)])
            (dac,) = dacmode.find_dacs(root)
            self.assertEqual(dac.interface, 3)

    def test_consumer_control_only_is_not_a_match(self):
        with tempfile.TemporaryDirectory() as root:
            self._device(root, [(4, "03", "usbhid", W4_130_CONSUMER_DESC)])
            self.assertEqual(dacmode.find_dacs(root), [])



class StaleDac(FakeDac):
    """The first GET_REPORT after each SET_REPORT still returns the previous reply."""

    def __init__(self, version=2):
        super().__init__(version)
        self.prev, self.queue = None, []

    def control(self, rtype, req, value, index, data_or_len=0, timeout_ms=1000):
        if rtype == 0xA1:
            if self.queue:
                return self.queue.pop(0)
            return b""
        n = super().control(rtype, req, value, index, data_or_len, timeout_ms)
        new, self.pending = self.pending, None
        self.queue = ([self.prev] if self.prev else []) + ([new] if new else [])
        self.prev = new
        return n


class StaleReplies(unittest.TestCase):
    def test_v2_info_waits_for_the_reply_to_its_own_key(self):
        h = dacmode.HibyHid(StaleDac(2).control, 3)
        self.assertEqual(h.protocol, 2)
        self.assertEqual(h.info(dacmode.KEY_NAME), "HiBy W4 CYAN")
        self.assertEqual(h.info(dacmode.KEY_VERSION), "1.30")

    def test_v1_info_waits_for_the_reply_to_its_own_key(self):
        h = dacmode.HibyHid(StaleDac(1).control, 2)
        self.assertEqual(h.protocol, 1)
        self.assertEqual(h.info(dacmode.KEY_NAME), "HiBy W4 CYAN")
        self.assertEqual(h.info(dacmode.KEY_VERSION), "1.30")


W4_100_CONTROL_DESC = bytes.fromhex("0632ff0903a10185050900750895 3db20201c0".replace(" ", ""))
DECOY_DESC = bytes.fromhex("050c0901a101150026ff0085070632ff750895018142c0")   # 06 32 ff, but not as the top-level page


class ControlInterfaceMatch(unittest.TestCase):
    def _root(self, root, desc3, desc4=None):
        Discovery()._device(root, [(3, "03", "usbhid", desc3)] + ([(4, "03", "usbhid", desc4)] if desc4 else []))

    def test_firmware_100_descriptor_matches_when_bound(self):
        with tempfile.TemporaryDirectory() as root:
            self._root(root, W4_100_CONTROL_DESC)
            self.assertEqual([d.interface for d in dacmode.find_dacs(root)], [3])

    def test_ff32_bytes_elsewhere_do_not_match(self):
        with tempfile.TemporaryDirectory() as root:
            self._root(root, DECOY_DESC, W4_130_CONTROL_DESC)
            self.assertEqual([d.interface for d in dacmode.find_dacs(root)], [4])

    def test_half_gone_device_is_skipped(self):
        with tempfile.TemporaryDirectory() as root:
            self._root(root, W4_130_CONTROL_DESC)
            os.remove(os.path.join(root, "1-4", "devnum"))
            self.assertEqual(dacmode.find_dacs(root), [])


class ReportSize(unittest.TestCase):
    def test_payload_too_long_refused(self):
        with self.assertRaises(ValueError):
            dacmode.build_report(dacmode.CMD_INFO, b"x" * 56)
        self.assertEqual(len(dacmode.build_report(dacmode.CMD_INFO, b"x" * 55)), dacmode.REPORT_LEN)


class LateVersionReply(FakeDac):
    """Ignores the first protocol-version query, as a busy device might."""

    def __init__(self):
        super().__init__(version=2)
        self.ignored = False

    def control(self, rtype, req, value, index, data_or_len=0, timeout_ms=1000):
        if rtype == 0x21 and bytes(data_or_len)[1:5] == bytes([6, 0, 0, 0]) and not self.ignored:
            self.ignored = True
            self.sent.append(bytes(data_or_len))
            return len(data_or_len)
        return super().control(rtype, req, value, index, data_or_len, timeout_ms)


class Detection(unittest.TestCase):
    def test_late_version_reply_still_detects_v2(self):
        h = dacmode.HibyHid(LateVersionReply().control, 3)
        self.assertEqual(h.protocol, 2)


if __name__ == "__main__":
    unittest.main()

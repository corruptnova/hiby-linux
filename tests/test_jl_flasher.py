import struct
import unittest
from unittest import mock

from jldfu import crypto, device, flasher, loader, plan, ufw
from tests import jl_samples as S
from tests.fake_jl import KEY_MAC, FakeJl, old_firmware


def setup(product="AC792N_TEST", **fake_args):
    f = ufw.parse_ufw(S.build_ufw(image=S.build_image(product="AC792N_TEST", size=0x8000),
                                  resources=[("LOGOPACKRES", 0x20000, 0x8000, bytes(range(256)) * 35)]))
    fake = FakeJl(product=product, **fake_args)
    return f, S.TEST_LOADER, fake, device.Device(fake)


_pin = S.pin_test_loader()


def setUpModule():
    _pin.start()


def tearDownModule():
    _pin.stop()


def touched(fake):
    return [e for e in fake.log if e[0] in ("erase", "write")]


class Flash(unittest.TestCase):
    def test_full_flash(self):
        f, upload, fake, dev = setup()
        progress = []
        info = flasher.flash(dev, f, upload, progress=lambda done, total, phase: progress.append((done, total)))
        lay = plan.build_layout(f)
        self.assertEqual(bytes(fake.flash[:lay.end]), lay.content)
        old = old_firmware("AC792N_TEST")
        self.assertEqual(bytes(fake.flash[lay.end:len(old)]), old[lay.end:], "past the end: untouched")
        self.assertEqual(set(fake.flash[len(old):KEY_MAC]), {0xFF})
        self.assertEqual(bytes(fake.flash[KEY_MAC:]), fake.key_mac)
        blob = loader.upload_image(upload.data, f.isd_config)
        self.assertEqual(bytes(fake.ram[:len(blob)]), blob)
        self.assertEqual(fake.config, f.isd_config[:32])
        self.assertEqual(fake.rebooted_with, 2000)
        self.assertEqual(info.product_id, "AC792N_TEST")
        self.assertEqual(info.flash_name, "Winbond W25Q128 (16 MB)")
        self.assertEqual(progress[-1][0], progress[-1][1])

    def test_device_already_running_loader(self):
        f, upload, fake, dev = setup(state="loader")
        flasher.flash(dev, f, upload)
        self.assertEqual(fake.rebooted_with, 2000)

    def test_wrong_product_is_refused_before_touching_flash(self):
        f, upload, fake, dev = setup(product="AC792N_W4_CYAN")
        with self.assertRaisesRegex(flasher.FlashError, "AC792N_W4_CYAN.*AC792N_TEST|AC792N_TEST.*AC792N_W4_CYAN"):
            flasher.flash(dev, f, upload)
        self.assertEqual(touched(fake), [])
        self.assertIsNone(fake.rebooted_with)

    def test_unknown_flash_chip_refused(self):
        f, upload, fake, dev = setup(flash_id=0xC84018)
        with self.assertRaisesRegex(flasher.FlashError, "c84018"):
            flasher.flash(dev, f, upload)
        self.assertEqual(touched(fake), [])

    def test_unexpected_buffer_size_refused(self):
        f, upload, fake, dev = setup(buffer_size=0x4000)
        with self.assertRaisesRegex(flasher.FlashError, "buffer"):
            flasher.flash(dev, f, upload)
        self.assertEqual(touched(fake), [])

    def test_loader_readback_mismatch_stops_before_jump(self):
        f, upload, fake, dev = setup()
        fake.corrupt_readback = True
        with self.assertRaisesRegex(flasher.FlashError, "read-back"):
            flasher.flash(dev, f, upload)
        self.assertEqual(fake.ops("jump"), [])

    def test_verify_failure_stops_and_does_not_reboot(self):
        f, upload, fake, dev = setup()
        fake.corrupt_write_at = 0x20010
        with self.assertRaisesRegex(flasher.FlashError, r"verify failed at 0x1d020\+0x5fe0"):
            flasher.flash(dev, f, upload)
        self.assertIsNone(fake.rebooted_with)

    def test_resumes_after_interrupted_update(self):
        f, upload, fake, dev = setup()
        fake.flash[0:0x6000] = b"\xff" * 0x6000
        fake.flash[0x80:0x80 + plan.MARKER_LEN] = plan.marker("AC792N_TEST")
        flasher.flash(dev, f, upload)
        self.assertEqual(fake.rebooted_with, 2000)

    def test_marker_of_other_product_refused(self):
        f, upload, fake, dev = setup()
        fake.flash[0:0x6000] = b"\xff" * 0x6000
        fake.flash[0x80:0x80 + plan.MARKER_LEN] = plan.marker("AC792N_STORY")
        with self.assertRaisesRegex(flasher.FlashError, "AC792N_STORY"):
            flasher.flash(dev, f, upload)
        self.assertEqual(touched(fake), [])

    def test_unidentifiable_device_refused(self):
        f, upload, fake, dev = setup()
        fake.flash[0:0x6000] = b"\xff" * 0x6000
        with self.assertRaisesRegex(flasher.FlashError, "identify"):
            flasher.flash(dev, f, upload)
        self.assertEqual(touched(fake), [])

    def test_unsupported_chip_in_file(self):
        f, upload, fake, dev = setup()
        other = ufw.Ufw("BR28", f.records, f.image, f.product_id, f.image_files, f.isd_config)
        with self.assertRaisesRegex(flasher.FlashError, "BR28"):
            flasher.flash(dev, other, upload)
        self.assertEqual(fake.log, [])


class Probe(unittest.TestCase):
    def test_probe_reads_identity_without_writing(self):
        f, upload, fake, dev = setup()
        info = flasher.probe(dev, upload, f.isd_config)
        self.assertEqual((info.flash_type, info.flash_id, info.buffer_size), (3, 0xEF4018, 0x8000))
        self.assertEqual(info.product_id, "AC792N_TEST")
        self.assertEqual(info.vid, "0.01")
        self.assertEqual(touched(fake), [])
        self.assertIsNone(fake.rebooted_with)



class Robustness(unittest.TestCase):
    def test_short_reply_mid_flash_is_a_flash_error(self):
        f, upload, fake, dev = setup()

        class Short:
            def __init__(self, inner):
                self.inner, self.n = inner, 0

            def execute(self, cdb, data_out=None, data_in_len=0, timeout=None):
                r = self.inner.execute(cdb, data_out, data_in_len, timeout)
                if len(self.inner.ops("crc")) == 3 and self.n == 0 and data_in_len == 16:
                    self.n = 1
                    return r[:5]
                return r
        with self.assertRaises(flasher.FlashError):
            flasher.flash(device.Device(Short(fake)), f, upload)

    def test_restart_command_not_delivered(self):
        f, upload, fake, dev = setup()
        orig = fake.execute

        def execute(cdb, data_out=None, data_in_len=0, timeout=None):
            from jldfu import crypto
            from jldfu.transport import TransportError
            try:
                if crypto.unscramble_cdb(cdb)[:2] == b"\xfc\x0c":
                    raise TransportError("pipe stalled", delivered=False)
            except ValueError:
                pass
            return orig(cdb, data_out, data_in_len, timeout)
        fake.execute = execute
        with self.assertRaisesRegex(flasher.RestartFailed, "verified"):
            flasher.flash(dev, f, upload)
        lay = plan.build_layout(f)
        self.assertEqual(bytes(fake.flash[:lay.end]), lay.content)

    def test_resumes_from_marker_in_a_later_boot_sector(self):
        f, upload, fake, dev = setup()
        fake.flash[0:0x6000] = b"\xff" * 0x6000
        fake.flash[0x2080:0x2080 + plan.MARKER_LEN] = plan.marker("AC792N_TEST")
        flasher.flash(dev, f, upload)
        self.assertEqual(fake.rebooted_with, 2000)

    def test_resumes_from_marker_in_app_dir_head_sector(self):
        f, upload, fake, dev = setup()
        fake.flash[0:0x6000] = b"\xff" * 0x6000
        fake.flash[0x5080:0x5080 + plan.MARKER_LEN] = plan.marker("AC792N_TEST")
        info = flasher.flash(dev, f, upload)
        self.assertEqual((info.product_id, info.product_source), ("AC792N_TEST", "update marker"))
        self.assertEqual(fake.rebooted_with, 2000)

    def test_no_extra_read_when_header_is_present(self):
        f, upload, fake, dev = setup()
        flasher.probe(dev, upload, f.isd_config)
        self.assertEqual(fake.ops("read"), [("read", 0, 0x4000)])


class ReviewFixes(unittest.TestCase):
    def test_refusal_before_erase_says_flash_unchanged(self):
        f, upload, fake, dev = setup(product="AC792N_W4_CYAN")
        with self.assertRaises(flasher.FlashError) as cm:
            flasher.flash(dev, f, upload)
        self.assertFalse(cm.exception.flash_changed)

    def test_usb_failure_after_first_erase_is_a_flash_error_marked_incomplete(self):
        from jldfu.transport import TransportError
        f, upload, fake, dev = setup()
        orig = fake.execute

        def execute(cdb, data_out=None, data_in_len=0, timeout=None):
            if len(fake.ops("write")) >= 10:
                raise TransportError("cable pulled")
            return orig(cdb, data_out, data_in_len, timeout)
        fake.execute = execute
        with self.assertRaises(flasher.FlashError) as cm:
            flasher.flash(dev, f, upload)
        self.assertTrue(cm.exception.flash_changed)

    def test_verify_failure_is_marked_incomplete(self):
        f, upload, fake, dev = setup()
        fake.corrupt_write_at = 0x20010
        with self.assertRaises(flasher.FlashError) as cm:
            flasher.flash(dev, f, upload)
        self.assertTrue(cm.exception.flash_changed)

    def test_never_touches_last_sector_even_if_file_claims_key_mac_elsewhere(self):
        img = S.build_image(product="AC792N_TEST", size=0x8000, key_mac=0x2000000)
        f = ufw.parse_ufw(S.build_ufw(image=img, resources=[("RES", 0xFFE000, 0x2000, b"r" * 0x1800)]))
        fake = FakeJl(product="AC792N_TEST")
        with self.assertRaisesRegex(flasher.FlashError, "key_mac"):
            flasher.flash(device.Device(fake), f, S.TEST_LOADER)
        self.assertEqual(touched(fake), [])

    def test_guard_catches_a_plan_bug(self):
        f, upload, fake, dev = setup()
        real = plan.flash_ops
        with mock.patch.object(plan, "flash_ops",
                               side_effect=lambda lay, n: real(lay, n) + [plan.Erase(0xFFF000, 0x1000)]):
            with self.assertRaisesRegex(flasher.FlashError, "key_mac"):
                flasher.flash(dev, f, upload)
        self.assertEqual(touched(fake), [])


class ProductIdText(unittest.TestCase):
    def test_any_trailing_mix_of_ff_and_nul_is_padding(self):
        self.assertEqual(ufw.product_text(b"AC792N_TEST\xff\x00\xff\x00\xff"), "AC792N_TEST")
        self.assertEqual(ufw.product_text(b"AC792N_TEST\x00\x00\x00\x00\x00"), "AC792N_TEST")

    def test_unreadable_is_empty(self):
        self.assertEqual(ufw.product_text(b"\x80\x81"), "")
        self.assertEqual(ufw.product_text(b"\xff" * 16), "")

    def test_device_marker_with_mixed_padding_matches_file(self):
        f, upload, fake, dev = setup()
        fake.flash[0:0x6000] = b"\xff" * 0x6000
        m = bytearray(plan.marker("AC792N_TEST"))
        m[0x14 + 11] = 0xFF                      # odd padding right after the name
        struct.pack_into("<H", m, 4, crypto.crc16(bytes(m[6:])))
        fake.flash[0x80:0x80 + len(m)] = m
        info = flasher.flash(dev, f, upload)
        self.assertEqual(info.product_id, "AC792N_TEST")


class LoaderPin(unittest.TestCase):
    """The pinned-loader rule is enforced by flash() itself, not only by the command line."""

    def test_flash_refuses_an_unknown_loader_before_any_usb(self):
        f, _, fake, dev = setup()
        with self.assertRaisesRegex(flasher.FlashError, "loader"):
            flasher.flash(dev, f, loader.Loader(b"x" * 512, "loader-$-@unknown"))
        self.assertEqual(fake.log, [])

    def test_flash_refuses_an_experimental_loader(self):
        f, _, fake, dev = setup()
        exp = loader.Loader(b"e" * 512, "loader-$-@experimental")
        with mock.patch.dict(loader.EXPERIMENTAL_LOADERS, {exp.sha256: "test"}):
            with self.assertRaisesRegex(flasher.FlashError, "loader"):
                flasher.flash(dev, f, exp)
        self.assertEqual(fake.log, [])

    def test_probe_may_use_an_experimental_loader(self):
        f, _, fake, dev = setup()
        exp = loader.Loader(bytes(range(255, -1, -1)) * 2, "loader-$-@experimental")
        with mock.patch.dict(loader.EXPERIMENTAL_LOADERS, {exp.sha256: "test"}):
            info = flasher.probe(dev, exp, f.isd_config)
        self.assertEqual(info.product_id, "AC792N_TEST")
        self.assertEqual(bytes(fake.ram[:len(exp.data)]), exp.data)

    def test_probe_refuses_an_unknown_loader(self):
        f, _, fake, dev = setup()
        with self.assertRaisesRegex(flasher.FlashError, "loader"):
            flasher.probe(dev, loader.Loader(b"x" * 512, "?"), f.isd_config)
        self.assertEqual(fake.log, [])


if __name__ == "__main__":
    unittest.main()

import unittest

from jldfu import device, flasher, loader, plan, ufw
from tests import jl_samples as S
from tests.fake_jl import KEY_MAC, FakeJl, old_firmware


def setup(product="AC792N_TEST", **fake_args):
    f = ufw.parse_ufw(S.build_ufw(image=S.build_image(product="AC792N_TEST", size=0x8000),
                                  resources=[("LOGOPACKRES", 0x20000, 0x8000, bytes(range(256)) * 35)]))
    upload = loader.upload_image(bytes(range(256)) * 0x78, f.isd_config)
    fake = FakeJl(product=product, **fake_args)
    return f, upload, fake, device.Device(fake)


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
        self.assertEqual(bytes(fake.ram[:len(upload)]), upload)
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


if __name__ == "__main__":
    unittest.main()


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

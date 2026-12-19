"""Interrupt a simulated DAC flash at every step and check the next run still finishes it.

This is the property the whole update design rests on: there is no point where an interrupted
update leaves the device unidentifiable or unrecoverable by running `flash` again.

Two kinds of interruption, both modelled at the command level:
- cable pulled: the command fails, the loader keeps running in RAM (the W4 has a battery);
- power loss: the chip restarts into its ROM bootloader with whatever the flash holds. That the real
  ROM falls back to the bootloader with a half-written flash is JieLi's documented behaviour for a
  blank flash and the reason for the update markers; this test covers the tool's side only.
"""
import unittest

from jldfu import device, flasher, loader, plan, ufw
from jldfu.transport import TransportError
from tests import jl_samples as S
from tests.fake_jl import KEY_MAC, LOAD_ADDR, FakeJl

PRODUCT = "AC792N_TEST"


class Cut:
    """Passes commands through to the device until the k-th, which fails as if the cable was pulled."""

    def __init__(self, inner, k):
        self.inner, self.k, self.n = inner, k, 0

    def execute(self, cdb, data_out=None, data_in_len=0, timeout=None):
        self.n += 1
        if self.n >= self.k:
            raise TransportError("cable pulled")
        return self.inner.execute(cdb, data_out, data_in_len, timeout)


def firmware():
    # a resource at 0x1F000 makes the layout end at 0x20000: sector erases, one 64 KB block erase,
    # main writes, boot area, both verify passes and the app_dir_head write all appear
    image = S.build_image(product=PRODUCT, size=0x8000)
    f = ufw.parse_ufw(S.build_ufw(image=image, resources=[("RES", 0x1F000, 0x1000, b"r" * 0x100)]))
    return f, S.TEST_LOADER


_pin = S.pin_test_loader()


def setUpModule():
    _pin.start()


def tearDownModule():
    _pin.stop()


class EveryInterruptionPoint(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f, cls.upload = firmware()
        cls.layout = plan.build_layout(cls.f)
        fake = FakeJl(product=PRODUCT)
        counter = Cut(fake, 10 ** 9)
        cls.first_erase = None

        class Watch:
            def execute(self, *a, **k):
                r = counter.execute(*a, **k)
                if cls.first_erase is None and fake.ops("erase"):
                    cls.first_erase = counter.n
                return r
        flasher.flash(device.Device(Watch()), cls.f, cls.upload)
        cls.total = counter.n
        blob = loader.upload_image(cls.upload.data, cls.f.isd_config)
        cls.rom_commands = 2 * len(blob) // loader.UPLOAD_BLOCK + 1           # upload, read-back, jump

    def cut_points(self):
        early = [1, self.rom_commands // 2, self.rom_commands]
        return early + list(range(self.rom_commands + 1, self.total + 1))

    def check_recovers(self, k, power_loss):
        fake = FakeJl(product=PRODUCT)
        try:
            flasher.flash(device.Device(Cut(fake, k)), self.f, self.upload)
        except flasher.FlashError as e:
            # from the first erase command on, the flash may have changed even if the command's
            # answer was lost, so the tool must say "incomplete" rather than "nothing was written"
            self.assertEqual(e.flash_changed, k >= self.first_erase, f"cut at {k}: flash_changed is wrong")
        if power_loss:
            fake.state, fake.session, fake.counter = "rom", None, None
            fake.ram[:] = bytes(len(fake.ram))
        info = flasher.flash(device.Device(fake), self.f, self.upload)
        self.assertEqual(info.product_id, PRODUCT, f"cut at {k}")
        self.assertEqual(bytes(fake.flash[:self.layout.end]), self.layout.content, f"cut at {k}")
        self.assertEqual(bytes(fake.flash[KEY_MAC:]), fake.key_mac, f"cut at {k}")
        self.assertEqual(fake.rebooted_with, 2000, f"cut at {k}")

    def test_cable_pulled_at_every_step(self):
        for k in self.cut_points():
            with self.subTest(cut=k):
                self.check_recovers(k, power_loss=False)

    def test_power_lost_at_every_step(self):
        for k in self.cut_points():
            with self.subTest(cut=k):
                self.check_recovers(k, power_loss=True)

    def test_covers_every_kind_of_step(self):
        kinds = {type(op).__name__ for op in plan.flash_ops(self.layout, flasher.BUFFER_SIZE)}
        sizes = {op.size for op in plan.flash_ops(self.layout, flasher.BUFFER_SIZE) if isinstance(op, plan.Erase)}
        self.assertEqual(kinds, {"Erase", "Write", "Check"})
        self.assertEqual(sizes, {plan.SECTOR, plan.BLOCK})


if __name__ == "__main__":
    unittest.main()

import contextlib
import io
import unittest
from unittest import mock

from jldfu import cli, dacmode, loader, usbfs
from tests import jl_samples as S
from tests.fake_bot import EP_IN, EP_OUT, FakeBotIo
from tests.fake_jl import FakeJl
from tests.test_jl_dacmode import FakeDac

LOADER_DATA = bytes(range(256)) * 0x78
DLL = S.build_pe_with_resource("LOADER", 0x7A, S.build_jlfv(LOADER_DATA))
FW = S.build_ufw(image=S.build_image(product="AC792N_TEST", size=0x8000),
                 resources=[("LOGOPACKRES", 0x20000, 0x8000, bytes(range(256)) * 35)])
INIT = S.build_ufw(image=S.build_image(product="AC792N_STORY", size=0x8000, seed=5))
BOOT = usbfs.UsbDev("3-2", 0x4C4A, 0x2942, "WL83UBOOT1.00", "/dev/bus/usb/003/007", 0, 0x81, 0x01, "usb-storage")
DAC = dacmode.DacDev("3-2", "/dev/bus/usb/003/008", "HiBy W4", 2)


class FakeEnv:
    def __init__(self, fake=None, answer="", boot=True, dac_after=True):
        self.out = io.StringIO()
        self.fake = fake or FakeJl(product="AC792N_TEST")
        self.files = {"fw.ufw": FW, "/hiby/JL/jl_firmware_upgrade_x86.dll": DLL,
                      "/hiby/JL/JLdfuInit.ufw": INIT}
        self.answer, self.asked = answer, []
        self.boot = [BOOT] if boot else []
        self.dac = FakeDac()
        self.dacs = [] if boot else [DAC]
        self.dac_after = dac_after

    def read_file(self, path):
        if path not in self.files:
            raise FileNotFoundError(2, "No such file or directory", path)
        return self.files[path]

    def dll_candidates(self):
        return ["/nope/jl_firmware_upgrade_x86.dll", "/hiby/JL/jl_firmware_upgrade_x86.dll"]

    def exists(self, path):
        return path in self.files

    def find_bootloaders(self):
        return list(self.boot)

    @contextlib.contextmanager
    def open_bootloader(self, dev):
        yield usbfs.BotTransport(FakeBotIo(self.fake), EP_OUT, EP_IN)

    def find_dacs(self):
        if self.fake.state == "gone" and self.dac_after:
            return [DAC]
        return list(self.dacs)

    @contextlib.contextmanager
    def open_dac(self, dev):
        yield dacmode.HibyHid(self.dac.control, dev.interface)

    def wait(self, find, timeout):
        if self.dac.sent and self.dac.sent[-1][1:5] == bytes.fromhex("ff55bbaa"):
            self.boot, self.dacs = [BOOT], []
        return find()

    def ask(self, prompt):
        self.asked.append(prompt)
        return self.answer


def run(env, *argv):
    with mock.patch.dict(loader.KNOWN_LOADERS, {loader.Loader(LOADER_DATA, "").sha256: "test"}):
        code = cli.main(list(argv), env)
    return code, env.out.getvalue()


class Check(unittest.TestCase):
    def test_check_summarises_file_and_plan(self):
        code, out = run(FakeEnv(), "check", "fw.ufw")
        self.assertEqual(code, 0, out)
        self.assertIn("AC792N_TEST", out)
        self.assertIn("LOGOPACKRES", out)
        self.assertIn("0x23000", out)
        self.assertIn("loader-$-@20990101-$test", out)

    def test_check_bad_file(self):
        env = FakeEnv()
        env.files["bad.ufw"] = b"\0" * 0x1000
        code, out = run(env, "check", "bad.ufw")
        self.assertEqual(code, 1)
        self.assertIn("error", out)


class Flash(unittest.TestCase):
    def test_cancel_sends_nothing_but_inquiry(self):
        env = FakeEnv(answer="no")
        code, out = run(env, "flash", "fw.ufw")
        self.assertEqual(code, 1)
        self.assertIn("cancelled", out)
        self.assertEqual(env.fake.log, [])

    def test_flash_with_confirmation(self):
        env = FakeEnv(answer="flash")
        code, out = run(env, "flash", "fw.ufw")
        self.assertEqual(code, 0, out)
        self.assertEqual(env.fake.rebooted_with, 2000)
        self.assertIn("1.30", out)               # version read back from the DAC afterwards
        self.assertEqual(len(env.asked), 1)

    def test_yes_skips_question(self):
        env = FakeEnv()
        code, out = run(env, "flash", "--yes", "fw.ufw")
        self.assertEqual(code, 0, out)
        self.assertEqual(env.asked, [])

    def test_dry_run_touches_nothing(self):
        env = FakeEnv()
        code, out = run(env, "flash", "--dry-run", "fw.ufw")
        self.assertEqual(code, 0, out)
        self.assertEqual(env.fake.log, [])
        self.assertIn("dry run", out)

    def test_wrong_variant(self):
        env = FakeEnv(fake=FakeJl(product="AC792N_W4_CYAN"))
        code, out = run(env, "flash", "--yes", "fw.ufw")
        self.assertEqual(code, 1)
        self.assertIn("AC792N_W4_CYAN", out)
        self.assertEqual([e for e in env.fake.log if e[0] in ("erase", "write")], [])

    def test_dac_mode_hint(self):
        env = FakeEnv(boot=False)
        code, out = run(env, "flash", "--yes", "fw.ufw")
        self.assertEqual(code, 1)
        self.assertIn("enter-dfu", out)

    def test_missing_dll(self):
        env = FakeEnv()
        del env.files["/hiby/JL/jl_firmware_upgrade_x86.dll"]
        code, out = run(env, "flash", "--yes", "fw.ufw")
        self.assertEqual(code, 1)
        self.assertIn("--dll", out)

    def test_trace(self):
        env = FakeEnv()
        class KeepOpen(io.StringIO):
            def close(self):
                pass
        trace = KeepOpen()
        with mock.patch.object(cli, "_open_trace", return_value=trace):
            code, out = run(env, "flash", "--yes", "--trace", "t.log", "fw.ufw")
        self.assertEqual(code, 0, out)
        lines = trace.getvalue().splitlines()
        self.assertTrue(any(" fb04" in l for l in lines))


class Info(unittest.TestCase):
    def test_info_reports_device_without_writing(self):
        env = FakeEnv()
        code, out = run(env, "info")
        self.assertEqual(code, 0, out)
        self.assertIn("AC792N_TEST", out)
        self.assertIn("W25Q128", out)
        self.assertEqual([e for e in env.fake.log if e[0] in ("erase", "write")], [])
        self.assertIsNone(env.fake.rebooted_with)


class EnterDfu(unittest.TestCase):
    def test_enter_dfu_after_confirmation(self):
        env = FakeEnv(boot=False, answer="yes")
        code, out = run(env, "enter-dfu")
        self.assertEqual(code, 0, out)
        self.assertIn("HiBy W4 CYAN", out)
        self.assertEqual(env.dac.sent[-1], dacmode.build_report(dacmode.CMD_ENTER_DFU, v2=True))
        self.assertIn("4c4a:2942", out)

    def test_enter_dfu_cancel(self):
        env = FakeEnv(boot=False, answer="")
        code, out = run(env, "enter-dfu")
        self.assertEqual(code, 1)
        self.assertFalse(any(s[1:5] == bytes.fromhex("ff55bbaa") for s in env.dac.sent))


class ListCmd(unittest.TestCase):
    def test_list(self):
        code, out = run(FakeEnv(), "list")
        self.assertEqual(code, 0)
        self.assertIn("4c4a:2942", out)



class AfterFlash(unittest.TestCase):
    def test_version_readback_error_does_not_fail_a_good_flash(self):
        env = FakeEnv()

        @contextlib.contextmanager
        def broken(dev):
            raise OSError(32, "Broken pipe")
            yield
        env.open_dac = broken
        code, out = run(env, "flash", "--yes", "fw.ufw")
        self.assertEqual(code, 0, out)
        self.assertIn("flashed and verified", out)
        self.assertIn("could not read", out)

    def test_no_dac_after_flash_advises_power_button(self):
        env = FakeEnv(dac_after=False)
        code, out = run(env, "flash", "--yes", "fw.ufw")
        self.assertEqual(code, 0, out)
        self.assertIn("power button", out)
        self.assertNotIn("unplug and reconnect", out)

    def test_restart_failure(self):
        from jldfu import flasher
        env = FakeEnv()
        with mock.patch.object(cli.flasher, "flash", side_effect=flasher.RestartFailed(
                "all data was written and verified, but the restart command failed (x)")):
            code, out = run(env, "flash", "--yes", "fw.ufw")
        self.assertEqual(code, 1)
        self.assertIn("power button", out)
        self.assertNotIn("Run the same command again", out)


class Files(unittest.TestCase):
    def test_missing_firmware_file(self):
        code, out = run(FakeEnv(), "flash", "--yes", "missing.ufw")
        self.assertEqual(code, 1)
        self.assertIn("missing.ufw", out)
        self.assertIn("No such file", out)
        self.assertNotIn("USB", out)

    def test_missing_dll_given_explicitly(self):
        code, out = run(FakeEnv(), "check", "--dll", "/nope.dll", "fw.ufw")
        self.assertIn("/nope.dll", out)
        self.assertNotIn("USB", out)

    def test_unwritable_trace_file(self):
        with mock.patch.object(cli, "_open_trace", side_effect=FileNotFoundError(2, "No such file or directory")):
            code, out = run(FakeEnv(), "flash", "--yes", "--trace", "/no/dir/t.log", "fw.ufw")
        self.assertEqual(code, 1)
        self.assertIn("trace", out)


class OnlyTheDll(unittest.TestCase):
    """Nothing from HiBy's tool is needed except jl_firmware_upgrade_x86.dll."""

    def test_info_with_firmware_file_needs_only_the_dll(self):
        env = FakeEnv()
        del env.files["/hiby/JL/JLdfuInit.ufw"]
        code, out = run(env, "info", "fw.ufw")
        self.assertEqual(code, 0, out)
        self.assertIn("AC792N_TEST", out)

    def test_info_without_file_asks_for_the_firmware_file(self):
        env = FakeEnv()
        del env.files["/hiby/JL/JLdfuInit.ufw"]
        code, out = run(env, "info")
        self.assertEqual(code, 1)
        self.assertIn("jl_update.py info FILE.ufw", out)
        self.assertEqual(env.fake.log, [])

    def test_missing_dll_message_names_the_file_to_copy(self):
        env = FakeEnv()
        del env.files["/hiby/JL/jl_firmware_upgrade_x86.dll"]
        code, out = run(env, "flash", "--yes", "fw.ufw")
        self.assertEqual(code, 1)
        self.assertIn("jl_firmware_upgrade_x86.dll", out)
        self.assertIn("--dll", out)
        self.assertNotIn("Wine", out)


class ExperimentalLoader(unittest.TestCase):
    SDK_DATA = bytes(range(255, -1, -1)) * 0x8C

    def _env(self):
        env = FakeEnv()
        env.files["sdk.bin"] = S.build_jlfv(self.SDK_DATA, b"loader-$-@20990401-$sdk", outer=False)
        return env

    def _run(self, env, *argv):
        sha = loader.Loader(self.SDK_DATA, "").sha256
        with mock.patch.dict(loader.EXPERIMENTAL_LOADERS, {sha: "test"}):
            return run(env, *argv)

    def test_info_with_experimental_loader(self):
        env = self._env()
        code, out = self._run(env, "info", "--loader", "sdk.bin", "fw.ufw")
        self.assertEqual(code, 0, out)
        self.assertEqual(bytes(env.fake.ram[:len(self.SDK_DATA)]), self.SDK_DATA)
        self.assertIn("experimental", out)
        self.assertIn("loader-$-@20990401-$sdk", out)
        self.assertIn("10 seconds", out)
        self.assertEqual([e for e in env.fake.log if e[0] in ("erase", "write")], [])

    def test_experimental_loader_needs_firmware_file(self):
        env = self._env()
        code, out = self._run(env, "info", "--loader", "sdk.bin")
        self.assertEqual(code, 1)
        self.assertIn("FILE.ufw", out)
        self.assertEqual(env.fake.log, [])

    def test_unknown_loader_file_is_refused(self):
        env = self._env()
        env.files["other.bin"] = S.build_jlfv(b"q" * 512, outer=False)
        code, out = self._run(env, "info", "--loader", "other.bin", "fw.ufw")
        self.assertEqual(code, 1)
        self.assertEqual(env.fake.log, [])

    def test_flash_has_no_loader_option(self):
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stderr(io.StringIO()):
                cli.main(["flash", "--loader", "sdk.bin", "fw.ufw"], self._env())


class FailureMessages(unittest.TestCase):
    def test_refusal_says_nothing_was_written(self):
        env = FakeEnv(fake=FakeJl(product="AC792N_W4_CYAN"))
        code, out = run(env, "flash", "--yes", "fw.ufw")
        self.assertEqual(code, 1)
        self.assertIn("Nothing was written", out)
        self.assertNotIn("finish the update", out)

    def test_failure_after_erase_says_incomplete_and_run_again(self):
        from jldfu import flasher
        env = FakeEnv()
        with mock.patch.object(cli.flasher, "flash",
                               side_effect=flasher.FlashError("USB transfer failed", flash_changed=True)):
            code, out = run(env, "flash", "--yes", "fw.ufw")
        self.assertEqual(code, 1)
        self.assertIn("incomplete", out)
        self.assertIn("Run the same command again", out)


if __name__ == "__main__":
    unittest.main()

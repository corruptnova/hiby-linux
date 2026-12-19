import io
import os
import tempfile
import unittest

from qccdfu import cli
from qccdfu.hidraw import QccDevice, ReportCaps
from qccdfu.upgrader import UpgradeError
from tests.test_upgrade_file import build

DEV = QccDevice(node="/dev/hidraw7", vid=0x0A12, pid=0x4007, name="HiBy HiBy W4 BT",
                caps=ReportCaps(0xFF00, 1, 64, 64, 64))


class StubUpgrader:
    """version: what the device runs before flashing; after: what it reports once flashed."""

    def __init__(self, version=(1, 14, 1), fail=None, after=(1, 30, 1), resume=0):
        self.version = version
        self.after = after
        self.resume = resume
        self.fail = fail
        self.flashed = None
        self.aborted = False

    def query_version(self):
        if self.flashed is not None and self.after is not None:
            return self.after
        return self.version

    def status(self):
        return self.resume

    result = None

    def upgrade(self, image):
        if self.fail:
            raise UpgradeError(self.fail)
        self.flashed = image
        return self.result

    def abort(self):
        self.aborted = True


class Env:
    def __init__(self, devices=(DEV,), answer="", upgrader=None):
        self.devices = list(devices)
        self.answer = answer
        self.up = upgrader or StubUpgrader()
        self.out = io.StringIO()
        self.prompts = []

    def find_devices(self):
        return self.devices

    def make_upgrader(self, dev, progress, log, trace=None):
        self.trace = trace
        return self.up

    def ask(self, prompt):
        self.prompts.append(prompt)
        return self.answer


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.good = os.path.join(self.tmp.name, "fw.bin")
        with open(self.good, "wb") as f:
            f.write(build(minor=30))
        self.bad = os.path.join(self.tmp.name, "bad.bin")
        with open(self.bad, "wb") as f:
            f.write(b"not firmware")

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, argv, env):
        return cli.main(argv, env=env)

    def test_check_reports_variant_and_version(self):
        env = Env()
        self.assertEqual(self.run_cli(["check", self.good], env), 0)
        self.assertIn("QCC518Xx", env.out.getvalue())
        self.assertIn("1.30", env.out.getvalue())

    def test_check_rejects_invalid_file(self):
        env = Env()
        self.assertEqual(self.run_cli(["check", self.bad], env), 1)
        self.assertIn("APPUHDR", env.out.getvalue())

    def test_info_prints_device_version(self):
        env = Env(upgrader=StubUpgrader(version=(1, 14, 1)))
        self.assertEqual(self.run_cli(["info"], env), 0)
        self.assertIn("1.14", env.out.getvalue())
        self.assertIn("HiBy W4 BT", env.out.getvalue())

    def test_flash_asks_and_does_nothing_unless_confirmed(self):
        env = Env(answer="no")
        self.assertEqual(self.run_cli(["flash", self.good], env), 1)
        self.assertEqual(len(env.prompts), 1)
        self.assertIsNone(env.up.flashed)

    def test_flash_after_typed_confirmation(self):
        env = Env(answer="flash")
        self.assertEqual(self.run_cli(["flash", self.good], env), 0)
        with open(self.good, "rb") as f:
            self.assertEqual(env.up.flashed, f.read())
        self.assertIn("1.14", env.out.getvalue())     # current version shown before flashing
        self.assertIn("1.30", env.out.getvalue())

    def test_flash_yes_flag_skips_prompt(self):
        env = Env()
        self.assertEqual(self.run_cli(["flash", "--yes", self.good], env), 0)
        self.assertEqual(env.prompts, [])
        self.assertIsNotNone(env.up.flashed)

    def test_flash_refuses_invalid_file_before_touching_device(self):
        env = Env(answer="flash")
        self.assertEqual(self.run_cli(["flash", self.bad], env), 1)
        self.assertEqual(env.prompts, [])
        self.assertIsNone(env.up.flashed)

    def test_flash_without_device_explains_bt_mode(self):
        env = Env(devices=())
        self.assertEqual(self.run_cli(["flash", "--yes", self.good], env), 1)
        self.assertIn("BT mode", env.out.getvalue())

    def test_two_devices_are_refused(self):
        env = Env(devices=(DEV, DEV))
        self.assertEqual(self.run_cli(["info"], env), 1)
        self.assertIn("more than one", env.out.getvalue())

    def test_upgrade_error_is_reported_with_nonzero_exit(self):
        env = Env(upgrader=StubUpgrader(fail="device reported error 0x21 (UPGRADE_HOST_ERROR_BATTERY_LOW)"))
        self.assertEqual(self.run_cli(["flash", "--yes", self.good], env), 1)
        self.assertIn("BATTERY_LOW", env.out.getvalue())

    def test_trace_option_passes_a_writable_log(self):
        env = Env()
        path = os.path.join(self.tmp.name, "trace.log")
        self.assertEqual(self.run_cli(["flash", "--yes", "--trace", path, self.good], env), 0)
        self.assertTrue(os.path.exists(path))
        self.assertTrue(env.trace.closed)          # closed when the command finishes

    def test_flash_reports_version_the_device_now_runs(self):
        env = Env()
        env.up.result = (1, 30, 1)
        self.assertEqual(self.run_cli(["flash", "--yes", self.good], env), 0)
        self.assertIn("now running 1.30", env.out.getvalue())

    def test_flash_fails_if_device_reports_other_version_afterwards(self):
        env = Env()
        env.up.result = (1, 13, 1)
        self.assertEqual(self.run_cli(["flash", "--yes", self.good], env), 1)
        self.assertIn("1.13", env.out.getvalue())

    def test_status_explains_uncommitted_image(self):
        env = Env(upgrader=StubUpgrader())
        env.up.status = lambda: 3
        self.assertEqual(self.run_cli(["status"], env), 0)
        self.assertIn("not committed", env.out.getvalue())

    def test_status_when_nothing_is_pending(self):
        env = Env(upgrader=StubUpgrader())
        env.up.status = lambda: 0
        self.assertEqual(self.run_cli(["status"], env), 0)
        self.assertIn("no upgrade pending", env.out.getvalue())

    def test_abort_command(self):
        env = Env()
        self.assertEqual(self.run_cli(["abort"], env), 0)
        self.assertTrue(env.up.aborted)


class FlashVersionChecks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.good = os.path.join(self.tmp.name, "fw.bin")
        with open(self.good, "wb") as f:
            f.write(build(minor=30))

    def tearDown(self):
        self.tmp.cleanup()

    def test_pending_image_of_another_version_is_refused(self):
        env = Env(upgrader=StubUpgrader(version=(1, 14, 1), resume=3))
        self.assertEqual(cli.main(["flash", "--yes", self.good], env=env), 1)
        self.assertIn("abort", env.out.getvalue())
        self.assertIsNone(env.up.flashed)

    def test_pending_image_of_the_same_version_is_committed(self):
        env = Env(upgrader=StubUpgrader(version=(1, 30, 1), resume=3))
        self.assertEqual(cli.main(["flash", "--yes", self.good], env=env), 0)
        self.assertIsNotNone(env.up.flashed)

    def test_version_is_checked_after_a_host_driven_commit(self):
        env = Env(upgrader=StubUpgrader(after=(1, 30, 1)))
        self.assertEqual(cli.main(["flash", "--yes", self.good], env=env), 0)
        self.assertIn("now running 1.30", env.out.getvalue())

    def test_wrong_version_after_a_host_driven_commit_fails(self):
        env = Env(upgrader=StubUpgrader(after=(1, 13, 1)))
        self.assertEqual(cli.main(["flash", "--yes", self.good], env=env), 1)
        self.assertIn("1.13", env.out.getvalue())

    def test_unwritable_trace_file(self):
        env = Env()
        code = cli.main(["flash", "--yes", "--trace", os.path.join(self.tmp.name, "no", "t.log"), self.good],
                        env=env)
        self.assertEqual(code, 1)
        self.assertIn("trace", env.out.getvalue())


class InterruptionHints(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.good = os.path.join(self.tmp.name, "fw.bin")
        with open(self.good, "wb") as f:
            f.write(build(minor=30))

    def tearDown(self):
        self.tmp.cleanup()

    def test_ctrl_c_during_flash_points_to_status(self):
        up = StubUpgrader()
        up.upgrade = lambda image: (_ for _ in ()).throw(KeyboardInterrupt())
        env = Env(upgrader=up)
        self.assertEqual(cli.main(["flash", "--yes", self.good], env=env), 130)
        self.assertIn("status", env.out.getvalue())

    def test_usb_drop_during_flash_points_to_status(self):
        up = StubUpgrader()
        up.upgrade = lambda image: (_ for _ in ()).throw(OSError(19, "No such device"))
        env = Env(upgrader=up)
        self.assertEqual(cli.main(["flash", "--yes", self.good], env=env), 1)
        self.assertIn("status", env.out.getvalue())

    def test_older_file_is_flagged(self):
        env = Env(upgrader=StubUpgrader(version=(1, 31, 1)))
        cli.main(["flash", "--yes", self.good], env=env)
        self.assertIn("older", env.out.getvalue())


if __name__ == "__main__":
    unittest.main()

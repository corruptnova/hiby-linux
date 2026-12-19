import hashlib
import os
import unittest

from qccdfu import protocol as p
from qccdfu.upgrader import Upgrader, UpgradeError
from tests.fake_qcc import FakeQccDevice
from tests.test_upgrade_file import REAL_BT_BIN

IMAGE = bytes((i * 7 + 3) & 0xFF for i in range(5037))


class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def sleep(self, s):
        self.sleeps.append(s)
        self.now += s

    def monotonic(self):
        return self.now


def make(dev, **kw):
    clock = FakeClock()
    up = Upgrader(dev.open, dev.device_present, sleep=clock.sleep, clock=clock.monotonic, **kw)
    return up, clock


class VersionTests(unittest.TestCase):
    def test_query_version_returns_major_minor_config_and_disconnects(self):
        dev = FakeQccDevice(0, version=(1, 30, 1))
        up, _ = make(dev)
        self.assertEqual(up.query_version(), (1, 30, 1))
        self.assertEqual(dev.events[0], ("feature", p.HID_CMD_CONNECTION_REQ))
        self.assertEqual(dev.events[-1], ("feature", p.HID_CMD_DISCONNECT_REQ))
        self.assertTrue(dev.transport.closed)


class UpgradeTests(unittest.TestCase):
    def test_upgrade_sends_whole_image_and_commits(self):
        dev = FakeQccDevice(len(IMAGE), block=1000)
        up, clock = make(dev)
        up.upgrade(IMAGE)
        self.assertEqual(dev.received_image(), IMAGE)
        self.assertTrue(dev.committed)
        self.assertEqual(dev.reboots, 1)
        self.assertFalse(dev.connected)
        self.assertIn(0.1, clock.sleeps)                     # IS_VALIDATION_DONE_CFM delay

    def test_only_the_final_data_packet_has_the_last_flag(self):
        dev = FakeQccDevice(len(IMAGE), block=1000)
        up, _ = make(dev)
        up.upgrade(IMAGE)
        flags = [last for _, _, last in dev.chunks]
        self.assertEqual(flags[-1], 1)
        self.assertEqual(sum(flags), 1)

    def test_data_packets_fill_the_report(self):
        dev = FakeQccDevice(len(IMAGE), block=1000, report_len=64)
        up, _ = make(dev)
        up.upgrade(IMAGE)
        sizes = {len(data) for _, data, _ in dev.chunks}
        self.assertEqual(max(sizes), p.data_chunk_size(64))

    def test_message_sequence_matches_hiddfu(self):
        dev = FakeQccDevice(len(IMAGE), block=len(IMAGE), validation_delays=0)
        up, _ = make(dev)
        up.upgrade(IMAGE)
        ops = [op for op in dev.opcodes_sent() if op != p.DATA]
        self.assertEqual(ops, [p.SYNC_REQ, p.START_REQ, p.START_DATA_REQ, p.IS_VALIDATION_DONE_REQ,
                               p.TRANSFER_COMPLETE_RES,
                               p.SYNC_REQ, p.START_REQ, p.PROCEED_TO_COMMIT, p.COMMIT_CFM])

    def test_skip_offset_in_data_bytes_req_is_honoured(self):
        dev = FakeQccDevice(len(IMAGE), block=1000, skips={2: 300})
        up, _ = make(dev)
        up.upgrade(IMAGE)
        for pos, data, _ in dev.chunks:
            self.assertEqual(data, IMAGE[pos:pos + len(data)])
        self.assertEqual(dev.chunks[-1][0] + len(dev.chunks[-1][1]), len(IMAGE))

    def test_reconnects_after_reboot_even_if_first_opens_fail(self):
        dev = FakeQccDevice(len(IMAGE), failed_opens_after_reboot=3)
        up, _ = make(dev)
        up.upgrade(IMAGE)
        self.assertTrue(dev.committed)

    def test_progress_is_reported_up_to_100(self):
        dev = FakeQccDevice(len(IMAGE))
        seen = []
        up, _ = make(dev, progress=seen.append)
        up.upgrade(IMAGE)
        self.assertEqual(seen[-1], 100)
        self.assertEqual(seen, sorted(seen))


@unittest.skipUnless(os.path.exists(REAL_BT_BIN), "V1.30 BT firmware not present")
class RealImageTests(unittest.TestCase):
    def test_real_w4_bt_image_arrives_intact(self):
        with open(REAL_BT_BIN, "rb") as f:
            image = f.read()
        dev = FakeQccDevice(len(image), block=4096, skips={5: 0})
        up, _ = make(dev)
        up.upgrade(image)
        self.assertEqual(hashlib.sha256(dev.received_image()).hexdigest(),
                         hashlib.sha256(image).hexdigest())
        self.assertTrue(dev.committed)


class ResumeTests(unittest.TestCase):
    def test_post_reboot_resume_point_goes_straight_to_commit(self):
        dev = FakeQccDevice(len(IMAGE), resume_point=p.RESUME_POST_REBOOT)
        up, _ = make(dev)
        up.upgrade(IMAGE)
        self.assertNotIn(p.DATA, dev.opcodes_sent())
        self.assertTrue(dev.committed)

    def test_unexpected_resume_point_is_refused_with_abort_hint(self):
        dev = FakeQccDevice(len(IMAGE), resume_point=p.RESUME_PRE_REBOOT)
        up, _ = make(dev)
        with self.assertRaisesRegex(UpgradeError, "abort"):
            up.upgrade(IMAGE)
        self.assertNotIn(p.DATA, dev.opcodes_sent())

    def test_missing_post_reboot_state_is_an_error(self):
        dev = FakeQccDevice(len(IMAGE), post_reboot_resume=p.RESUME_START)
        up, _ = make(dev)
        with self.assertRaisesRegex(UpgradeError, "after reboot"):
            up.upgrade(IMAGE)
        self.assertFalse(dev.committed)


class ErrorTests(unittest.TestCase):
    def test_error_indication_is_acknowledged_and_reported(self):
        dev = FakeQccDevice(len(IMAGE), error_on=(p.START_REQ, 0x21))
        up, _ = make(dev)
        with self.assertRaisesRegex(UpgradeError, "BATTERY_LOW"):
            up.upgrade(IMAGE)
        self.assertIn(("msg", p.ERROR_RES, b"\x00\x21"), dev.events)
        self.assertEqual(dev.events[-1], ("feature", p.HID_CMD_DISCONNECT_REQ))

    def test_sync_identifier_mismatch_is_an_error(self):
        dev = FakeQccDevice(len(IMAGE), sync_id=0xDEADBEEF)
        up, _ = make(dev)
        with self.assertRaisesRegex(UpgradeError, "identifier"):
            up.upgrade(IMAGE)

    def test_already_connected_status_triggers_one_reconnect(self):
        dev = FakeQccDevice(len(IMAGE), connect_statuses=[2])
        up, _ = make(dev)
        up.upgrade(IMAGE)
        feats = [e[1] for e in dev.events if e[0] == "feature"][:3]
        self.assertEqual(feats, [p.HID_CMD_CONNECTION_REQ, p.HID_CMD_DISCONNECT_REQ,
                                 p.HID_CMD_CONNECTION_REQ])
        self.assertTrue(dev.committed)

    def test_bad_connection_status_is_an_error(self):
        dev = FakeQccDevice(len(IMAGE), connect_statuses=[1])
        up, _ = make(dev)
        with self.assertRaisesRegex(UpgradeError, "UNEXPECTED_ERROR"):
            up.upgrade(IMAGE)

    def test_silent_device_times_out(self):
        dev = FakeQccDevice(len(IMAGE))
        up, _ = make(dev)
        dev.on_output = lambda data: None      # device swallows every message
        with self.assertRaisesRegex(UpgradeError, "no response"):
            up.upgrade(IMAGE)


class SelfCompleteTests(unittest.TestCase):
    """Observed on a real W4 BT (fw 1.13 -> 1.30): validation ends with opcode 0x22, then the chip
    reboots, swaps and commits on its own after the host disconnects."""

    def test_self_completing_device_is_verified_and_succeeds(self):
        dev = FakeQccDevice(len(IMAGE), self_complete=True, version=(1, 13, 1), new_version=(1, 30, 1))
        up, _ = make(dev)
        self.assertEqual(up.upgrade(IMAGE), (1, 30, 1))
        self.assertTrue(dev.committed)
        ops = dev.opcodes_sent()
        self.assertNotIn(p.TRANSFER_COMPLETE_RES, ops)
        self.assertNotIn(p.COMMIT_CFM, ops)
        self.assertEqual(ops[-2:], [p.SYNC_REQ, p.HOST_VERSION_REQ])
        self.assertFalse(dev.connected)

    def test_self_completing_device_left_uncommitted_gets_committed(self):
        dev = FakeQccDevice(len(IMAGE), self_complete=True,
                            self_complete_resume=p.RESUME_POST_REBOOT, new_version=(1, 30, 1))
        up, _ = make(dev)
        up.upgrade(IMAGE)
        self.assertTrue(dev.committed)
        self.assertEqual(dev.opcodes_sent()[-4:],
                         [p.SYNC_REQ, p.START_REQ, p.PROCEED_TO_COMMIT, p.COMMIT_CFM])

    def test_second_reboot_right_after_reconnect_is_survived(self):
        # the real chip re-enumerated twice, 4 s apart, after it took over the upgrade
        dev = FakeQccDevice(len(IMAGE), self_complete=True, new_version=(1, 30, 1), extra_reboots=1)
        up, _ = make(dev)
        self.assertEqual(up.upgrade(IMAGE), (1, 30, 1))

    def test_normal_path_returns_no_version(self):
        dev = FakeQccDevice(len(IMAGE))
        up, _ = make(dev)
        self.assertIsNone(up.upgrade(IMAGE))


class StatusTests(unittest.TestCase):
    def test_status_reports_resume_point_without_starting_anything(self):
        dev = FakeQccDevice(0, resume_point=p.RESUME_POST_REBOOT)
        up, _ = make(dev)
        self.assertEqual(up.status(), p.RESUME_POST_REBOOT)
        self.assertEqual(dev.opcodes_sent(), [p.SYNC_REQ])
        self.assertEqual(dev.events[-1], ("feature", p.HID_CMD_DISCONNECT_REQ))


class AbortTests(unittest.TestCase):
    def test_abort_sends_abort_request_and_waits_for_confirm(self):
        dev = FakeQccDevice(0, resume_point=p.RESUME_PRE_REBOOT)
        up, _ = make(dev)
        up.abort()
        self.assertEqual(dev.opcodes_sent(), [p.ABORT_REQ])
        self.assertEqual(dev.resume_point, p.RESUME_START)
        self.assertEqual(dev.events[-1], ("feature", p.HID_CMD_DISCONNECT_REQ))

    def test_interrupt_during_transfer_aborts_the_device(self):
        dev = FakeQccDevice(len(IMAGE), block=1000)

        def progress(pct):
            if pct >= 40:
                raise KeyboardInterrupt

        up, _ = make(dev, progress=progress)
        with self.assertRaises(KeyboardInterrupt):
            up.upgrade(IMAGE)
        self.assertIn(p.ABORT_REQ, dev.opcodes_sent())
        self.assertNotIn(p.TRANSFER_COMPLETE_RES, dev.opcodes_sent())
        self.assertFalse(dev.connected)


class AbortTimeoutTests(unittest.TestCase):
    def test_interrupt_abort_waits_briefly_not_the_full_read_timeout(self):
        dev = FakeQccDevice(len(IMAGE), block=1000)
        timeouts = []

        def opener():
            t = dev.open()
            inner = t.read

            def read(timeout):
                timeouts.append(timeout)
                return inner(timeout)
            t.read = read
            return t

        def progress(pct):
            if pct >= 40:
                raise KeyboardInterrupt

        clock = FakeClock()
        up = Upgrader(opener, dev.device_present, sleep=clock.sleep, clock=clock.monotonic, progress=progress)
        with self.assertRaises(KeyboardInterrupt):
            up.upgrade(IMAGE)
        self.assertLessEqual(timeouts[-1], 5.0)
        self.assertEqual(timeouts[0], up.settings.read_timeout_s)


class InputRobustness(unittest.TestCase):
    def test_stray_report_with_other_id_is_ignored_at_connect(self):
        dev = FakeQccDevice(0, version=(1, 30, 1))
        orig = dev.on_feature

        def on_feature(data):
            if data[2] == p.HID_CMD_CONNECTION_REQ:
                dev.queue.append(bytes([0x02, 0x07, 0x09]) + bytes(dev.input_len - 3))   # e.g. a media key
            return orig(data)
        dev.on_feature = on_feature
        up, _ = make(dev)
        self.assertEqual(up.query_version(), (1, 30, 1))

    def test_endless_empty_reports_time_out_overall(self):
        clock = FakeClock()

        class Chatty:
            input_len = output_len = feature_len = 64
            reads = 0

            def set_feature(self, data):
                pass

            def write(self, data):
                pass

            def read(self, timeout):
                Chatty.reads += 1
                if Chatty.reads > 1000:
                    raise AssertionError("no overall deadline: still reading")
                clock.now += 1.0
                return bytes([0x06, 0x00]) + bytes(62)        # empty report, decodes to nothing

            def close(self):
                pass

        up = Upgrader(lambda: Chatty(), None, sleep=clock.sleep, clock=clock.monotonic)
        with self.assertRaisesRegex(UpgradeError, "no response"):
            up.query_version()


class MidTransferDrop(unittest.TestCase):
    def test_usb_drop_during_transfer_commits_nothing(self):
        dev = FakeQccDevice(len(IMAGE), block=1000)
        orig = dev.on_output

        def on_output(data):
            if data[2] == p.DATA and len(dev.chunks) >= 5:
                dev.transport.alive = False
                raise OSError(19, "No such device")
            return orig(data)
        dev.on_output = on_output
        up, _ = make(dev)
        with self.assertRaises(OSError):
            up.upgrade(IMAGE)
        self.assertFalse(dev.committed)
        self.assertNotIn(p.TRANSFER_COMPLETE_RES, dev.opcodes_sent())


if __name__ == "__main__":
    unittest.main()

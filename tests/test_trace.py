import io
import unittest

from qccdfu.trace import TracingTransport
from qccdfu.upgrader import Upgrader, UpgradeError
from tests.fake_qcc import FakeQccDevice

IMAGE = bytes(range(256)) * 20


def traced(dev, out):
    def open_transport():
        return TracingTransport(dev.open(), out)
    return Upgrader(open_transport, dev.device_present, sleep=lambda s: None)


class TraceTests(unittest.TestCase):
    def test_feature_output_and_input_reports_are_logged_in_hex(self):
        dev = FakeQccDevice(0)
        out = io.StringIO()
        traced(dev, out).query_version()
        lines = out.getvalue().splitlines()
        self.assertTrue(any(" F> 03 01 02" in l for l in lines))          # connect
        self.assertTrue(any(" O> 05 03 19 00 00" in l for l in lines))    # HOST_VERSION_REQ
        self.assertTrue(any(" I< 06 09 1a 00 06" in l for l in lines))    # HOST_VERSION_CFM
        self.assertTrue(any(" F> 03 01 07" in l for l in lines))          # disconnect

    def test_data_packets_are_abbreviated(self):
        dev = FakeQccDevice(len(IMAGE), report_len=255, block=len(IMAGE), validation_delays=0)
        out = io.StringIO()
        traced(dev, out).upgrade(IMAGE)
        data_lines = [l for l in out.getvalue().splitlines() if " O> 05 " in l and " 04 " in l[:40]]
        self.assertTrue(data_lines)
        self.assertTrue(all(len(l) < 120 for l in data_lines), max(data_lines, key=len))

    def test_timeouts_are_logged(self):
        dev = FakeQccDevice(0)
        dev.on_output = lambda data: None
        out = io.StringIO()
        with self.assertRaises(UpgradeError):
            traced(dev, out).query_version()
        self.assertIn("I< timeout", out.getvalue())


if __name__ == "__main__":
    unittest.main()

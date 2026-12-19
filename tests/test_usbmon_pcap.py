"""tools/usbmon_pcap.py: the steps a contributor uses to trim a recording before sharing it."""
import contextlib
import io
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import usbmon_pcap  # noqa: E402


def packet(dev, xfer, ev, ep, data=b""):
    hdr = struct.pack("<QBBBBHbbqiiII", 1, ord(ev), xfer, ep, dev, 1, 0, 0, 0, 0, 0, len(data), len(data))
    hdr += bytes(8) + bytes(16)                      # setup, then the rest of the 64-byte header
    body = hdr + data
    return struct.pack("<IIII", 0, 0, len(body), len(body)) + body


def device_descriptor(vid, pid):
    return struct.pack("<BBHBBBBHHHBBBB", 18, 1, 0x200, 0, 0, 0, 64, vid, pid, 0x101, 1, 2, 3, 1)


def write_pcap(path, packets):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 220) + b"".join(packets))


class Trim(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "cap.pcap")
        write_pcap(self.path, [
            packet(6, 2, "C", 0x80, device_descriptor(0x32BB, 0x0004)),
            packet(3, 2, "C", 0x80, device_descriptor(0x046D, 0xC52B)),   # someone's keyboard receiver
            packet(3, 1, "C", 0x81, b"\x00\x00\x04\x00\x00\x00\x00\x00"),
            packet(7, 2, "C", 0x80, device_descriptor(0x4C4A, 0x2942)),
            packet(7, 3, "S", 0x01, b"USBC" + bytes(27)),
        ])

    def tearDown(self):
        self.tmp.cleanup()

    def test_summary_names_each_device(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            usbmon_pcap.summary(self.path)
        text = out.getvalue()
        self.assertIn("dev   6  32bb:0004", text)
        self.assertIn("dev   7  4c4a:2942", text)
        self.assertIn("dev   3  046d:c52b", text)

    def test_filter_keeps_only_chosen_devices(self):
        out_path = os.path.join(self.tmp.name, "trimmed.pcap")
        with contextlib.redirect_stdout(io.StringIO()):
            usbmon_pcap.filter_devices(self.path, out_path, "6,7")
        self.assertEqual(sorted({r["dev"] for r in usbmon_pcap.records(out_path)}), [6, 7])


if __name__ == "__main__":
    unittest.main()

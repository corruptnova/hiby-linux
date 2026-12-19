import os
import struct
import unittest

from qccdfu.upgrade_file import parse_upgrade_file, UpgradeFileError

REAL_BT_BIN = os.environ.get(
    "HIBY_W4_BT_BIN",
    os.path.expanduser("~/Downloads/V1.30/V1.30 for CYAN color only/"
                       "HiBy_W4_BT_1_30_1_RELEASE_20261013.bin"))


def section(tag, body):
    return tag + struct.pack(">I", len(body)) + body


def build(variant=b"QCC518Xx", major=1, minor=30, parts=(b"\x00\x00\x00\x01abc",), footer=bytes(256),
          magic=b"APPUHDR5"):
    hdr = variant + struct.pack(">HHH", major, minor, 1) + struct.pack(">HH", 1, 0xFFFF) \
        + struct.pack(">HH", 1, 2) + struct.pack(">HH", 1, 2) + b"\x00\x00"
    out = section(magic, hdr)
    for part in parts:
        out += section(b"PARTDATA", part)
    if footer is not None:
        out += section(b"APPUPFTR", footer)
    return out


class ParseTests(unittest.TestCase):
    def test_reads_variant_version_and_sections(self):
        info = parse_upgrade_file(build(parts=(b"\x00\x00\x00\x01xyz", b"\x00\x00\x00\x05" + bytes(10))))
        self.assertEqual(info.variant, "QCC518Xx")
        self.assertEqual((info.major, info.minor), (1, 30))
        self.assertEqual([s.partition for s in info.partitions], [1, 5])
        self.assertEqual(info.footer_len, 256)

    def test_rejects_wrong_magic(self):
        with self.assertRaisesRegex(UpgradeFileError, "APPUHDR"):
            parse_upgrade_file(b"MZ" + bytes(100))

    def test_rejects_truncated_section(self):
        with self.assertRaisesRegex(UpgradeFileError, "truncated"):
            parse_upgrade_file(build()[:-10])

    def test_rejects_missing_footer(self):
        with self.assertRaisesRegex(UpgradeFileError, "APPUPFTR"):
            parse_upgrade_file(build(footer=None))

    def test_rejects_data_after_footer(self):
        with self.assertRaisesRegex(UpgradeFileError, "after"):
            parse_upgrade_file(build() + b"junk")

    def test_rejects_unknown_section(self):
        bad = build()
        bad = bad.replace(b"PARTDATA", b"PARTXXXX", 1)
        with self.assertRaisesRegex(UpgradeFileError, "PARTXXXX"):
            parse_upgrade_file(bad)


@unittest.skipUnless(os.path.exists(REAL_BT_BIN), "V1.30 BT firmware not present")
class RealFileTests(unittest.TestCase):
    def test_hiby_w4_bt_v130(self):
        with open(REAL_BT_BIN, "rb") as f:
            info = parse_upgrade_file(f.read())
        self.assertEqual(info.variant, "QCC518Xx")
        self.assertEqual((info.major, info.minor), (1, 30))
        self.assertEqual([s.partition for s in info.partitions], [0, 1, 4, 5, 6, 7, 9, 11])
        self.assertEqual(info.footer_len, 256)
        self.assertEqual(info.size, 2226568)


if __name__ == "__main__":
    unittest.main()

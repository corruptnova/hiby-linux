import os
import tempfile
import unittest

from qccdfu import hidraw

# Real descriptor of the HiBy W4 UAC-mode vendor interface (read by hiby_probe.py)
W4_VENDOR_DESC = bytes.fromhex("0632ff0903a101850509007508953db20201c0")

# Qualcomm-style DFU interface: vendor page FF00 usage 1, output id 5, input id 6, feature id 3
QCC_DESC = bytes.fromhex(
    "0600ff" "0901" "a101"
    "8505" "0900" "1500" "26ff00" "7508" "953f" "9102"
    "8506" "0900" "953f" "8102"
    "8503" "0900" "953f" "b102"
    "c0")

# Real descriptor of the HiBy W4 in BT mode (0a12:4007), read from sysfs on 2026-12-18
W4_BT_DESC = bytes.fromhex(
    "0600ff0901a101150026ff0075080902963e0085019102090296fe008505910209029510850281020902960c"
    "00850681020902953e8503b1020902953e8504b102c0")

# Consumer-control descriptor seen on the W4's other HID interface
CONSUMER_DESC = bytes.fromhex("050c0901a101150025010" "9e909ea7501951081" "42c0".replace(" ", ""))


class DescriptorTests(unittest.TestCase):
    def test_w4_vendor_interface_feature_length(self):
        caps = hidraw.parse_report_descriptor(W4_VENDOR_DESC)
        self.assertEqual(caps.feature_len, 62)
        self.assertEqual(caps.usage_page, 0xFF32)
        self.assertEqual(caps.usage, 0x03)

    def test_qcc_interface_lengths_include_report_id(self):
        caps = hidraw.parse_report_descriptor(QCC_DESC)
        self.assertEqual((caps.input_len, caps.output_len, caps.feature_len), (64, 64, 64))
        self.assertEqual((caps.usage_page, caps.usage), (0xFF00, 0x01))

    def test_longest_report_of_each_type_wins(self):
        desc = QCC_DESC[:-1] + bytes.fromhex("8507" "0900" "95ff" "9102") + b"\xc0"
        self.assertEqual(hidraw.parse_report_descriptor(desc).output_len, 256)

    def test_consumer_interface_is_not_vendor(self):
        caps = hidraw.parse_report_descriptor(CONSUMER_DESC)
        self.assertEqual(caps.usage_page, 0x0C)


class IoctlTests(unittest.TestCase):
    def test_feature_ioctl_numbers(self):
        self.assertEqual(hidraw.HIDIOCSFEATURE(64), 0xC0404806)
        self.assertEqual(hidraw.HIDIOCGFEATURE(64), 0xC0404807)


class DiscoveryTests(unittest.TestCase):
    def make_node(self, root, name, hid_id, hid_name, desc):
        d = os.path.join(root, name, "device")
        os.makedirs(d)
        with open(os.path.join(d, "uevent"), "w") as f:
            f.write(f"DRIVER=hid-generic\nHID_ID={hid_id}\nHID_NAME={hid_name}\n")
        with open(os.path.join(d, "report_descriptor"), "wb") as f:
            f.write(desc)

    def test_finds_only_the_qcc_dfu_interface(self):
        with tempfile.TemporaryDirectory() as root:
            self.make_node(root, "hidraw0", "0018:000006CB:0000CEE7", "SYNA32E3:00", CONSUMER_DESC)
            self.make_node(root, "hidraw1", "0003:00000A12:00004007", "HiBy HiBy W4 BT", QCC_DESC)
            self.make_node(root, "hidraw2", "0003:000032BB:00000004", "HiBy W4 HiBy W4", CONSUMER_DESC)
            found = hidraw.find_qcc_devices(sysfs_root=root)
        self.assertEqual(len(found), 1)
        dev = found[0]
        self.assertEqual(dev.node, "/dev/hidraw1")
        self.assertEqual((dev.vid, dev.pid), (0x0A12, 0x4007))
        self.assertEqual(dev.name, "HiBy HiBy W4 BT")
        self.assertEqual(dev.caps.output_len, 64)

    def test_real_w4_bt_descriptor_lengths(self):
        caps = hidraw.parse_report_descriptor(W4_BT_DESC)
        self.assertEqual((caps.usage_page, caps.usage), (0xFF00, 0x01))
        self.assertEqual((caps.input_len, caps.output_len, caps.feature_len), (17, 255, 63))

    def test_reopen_after_reboot_accepts_other_qcc_id(self):
        with tempfile.TemporaryDirectory() as root:
            self.make_node(root, "hidraw4", "0003:00000A12:00001243", "QCC DFU", QCC_DESC)
            _, present = hidraw.opener(0x0A12, 0x4007, sysfs_root=root)
            self.assertTrue(present())
            self.assertEqual(hidraw.pick_device(0x0A12, 0x4007, sysfs_root=root).pid, 0x1243)

    def test_original_id_is_preferred_when_several_present(self):
        with tempfile.TemporaryDirectory() as root:
            self.make_node(root, "hidraw4", "0003:00000A12:00001243", "QCC DFU", QCC_DESC)
            self.make_node(root, "hidraw5", "0003:00000A12:00004007", "HiBy HiBy W4 BT", QCC_DESC)
            self.assertEqual(hidraw.pick_device(0x0A12, 0x4007, sysfs_root=root).node, "/dev/hidraw5")

    def test_known_id_without_vendor_page_is_ignored(self):
        with tempfile.TemporaryDirectory() as root:
            self.make_node(root, "hidraw3", "0003:00000A12:00004007", "HiBy HiBy W4 BT", CONSUMER_DESC)
            self.assertEqual(hidraw.find_qcc_devices(sysfs_root=root), [])


if __name__ == "__main__":
    unittest.main()

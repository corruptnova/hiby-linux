import os
import struct
import tempfile
import unittest
from unittest import mock

import hiby_probe
from tests.test_jl_dacmode import W4_130_CONSUMER_DESC, W4_130_CONTROL_DESC


def make_w4(root, interfaces):
    d = os.path.join(root, "1-4")
    os.makedirs(d)
    for k, v in (("idVendor", "32bb"), ("idProduct", "0004"), ("busnum", "1"), ("devnum", "15"),
                 ("product", "HiBy W4"), ("bcdDevice", "0100")):
        with open(os.path.join(d, k), "w") as f:
            f.write(v + "\n")
    for n, cls, eps, drv, desc in interfaces:
        i = os.path.join(root, f"1-4:1.{n}")
        os.makedirs(i)
        for k, v in (("bInterfaceNumber", f"{n:02x}"), ("bInterfaceClass", cls), ("bNumEndpoints", f"{eps:02x}")):
            with open(os.path.join(i, k), "w") as f:
                f.write(v + "\n")
        if drv:
            os.makedirs(os.path.join(root, "drv", drv), exist_ok=True)
            os.symlink(os.path.join(root, "drv", drv), os.path.join(i, "driver"))
        if desc is not None:
            h = os.path.join(i, f"0003:32BB:0004.{n:04X}")
            os.makedirs(h)
            with open(os.path.join(h, "report_descriptor"), "wb") as f:
                f.write(desc)


class Candidates(unittest.TestCase):
    def test_dac_firmware_100_layout(self):
        with tempfile.TemporaryDirectory() as root:
            make_w4(root, [(0, "01", 0, "snd-usb-audio", None), (1, "01", 1, "snd-usb-audio", None),
                           (2, "03", 0, None, None)])
            (dev,) = hiby_probe.find_devices(base=root)
            self.assertEqual(hiby_probe.candidate_interfaces(dev), [2])

    def test_dac_firmware_130_layout_uses_ff32_interface_even_with_usbhid(self):
        with tempfile.TemporaryDirectory() as root:
            make_w4(root, [(0, "01", 0, "snd-usb-audio", None), (1, "01", 1, "snd-usb-audio", None),
                           (2, "01", 1, "snd-usb-audio", None),
                           (3, "03", 1, "usbhid", W4_130_CONTROL_DESC),
                           (4, "03", 1, "usbhid", W4_130_CONSUMER_DESC)])
            (dev,) = hiby_probe.find_devices(base=root)
            self.assertEqual(hiby_probe.candidate_interfaces(dev), [3])


class Claim(unittest.TestCase):
    def test_claim_detaches_kernel_driver_and_release_gives_it_back(self):
        calls = []
        with mock.patch.object(hiby_probe.os, "open", return_value=99), \
                mock.patch.object(hiby_probe.os, "close"), \
                mock.patch.object(hiby_probe.fcntl, "ioctl", side_effect=lambda fd, req, *a: calls.append(req) or 0):
            usb = hiby_probe.Usb("/dev/bus/usb/001/015")
            usb.claim(3)
            usb.close()
        self.assertEqual(calls, [hiby_probe.USBDEVFS_DISCONNECT_CLAIM, hiby_probe.USBDEVFS_RELEASEINTERFACE,
                                 hiby_probe.USBDEVFS_IOCTL])


class Main(unittest.TestCase):
    def test_usb_error_is_reported_not_raised(self):
        dev = dict(sysname="1-4", vid=0x32BB, pid=4, product="HiBy W4", bcd="0100", node="/dev/x", ifaces=[])
        with mock.patch.object(hiby_probe, "find_devices", return_value=[dev]), \
                mock.patch.object(hiby_probe, "probe", side_effect=OSError(16, "Device or resource busy")), \
                mock.patch("sys.argv", ["hiby_probe.py"]), \
                mock.patch("builtins.print") as p:
            self.assertEqual(hiby_probe.main(), 1)
        self.assertIn("busy", " ".join(str(c) for c in p.call_args_list))



class ProbeMatch(unittest.TestCase):
    def test_ff32_elsewhere_in_descriptor_is_not_a_match(self):
        dev = dict(ifaces=[dict(num=3, cls=3, driver="usbhid",
                                rdesc=bytes.fromhex("050c0901a101150026ff0085070632ff750895018142c0")),
                           dict(num=4, cls=3, driver="usbhid", rdesc=W4_130_CONTROL_DESC)])
        self.assertEqual(hiby_probe.candidate_interfaces(dev), [4])


if __name__ == "__main__":
    unittest.main()

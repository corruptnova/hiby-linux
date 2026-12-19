"""Linux hidraw transport for the Qualcomm HID DFU interface.

Report sizes come from the HID report descriptor, like HidP_GetCaps on Windows: for each report
type, the longest report plus one byte for the report ID.
"""
import fcntl
import os
import select
from dataclasses import dataclass

# HID IDs HibyDeviceClass routes to the QCC helper (usage page FF00, usage 1)
QCC_IDS = {(0x0A12, 0x4007), (0x0A12, 0x1243), (0x32BB, 0x0082)}
QCC_USAGE_PAGE = 0xFF00
QCC_USAGE = 0x0001
SYSFS_HIDRAW = "/sys/class/hidraw"


def _ioc_rw(nr, size):
    return (3 << 30) | (size << 16) | (ord("H") << 8) | nr


def HIDIOCSFEATURE(size):
    return _ioc_rw(0x06, size)


def HIDIOCGFEATURE(size):
    return _ioc_rw(0x07, size)


@dataclass
class ReportCaps:
    usage_page: int = 0
    usage: int = 0
    input_len: int = 0
    output_len: int = 0
    feature_len: int = 0


def parse_report_descriptor(desc):
    """Return the top-level usage and the byte length of the longest report of each type."""
    caps = ReportCaps()
    bits = {}                                     # (type, report_id) -> bits
    g = {"page": 0, "size": 0, "count": 0, "id": 0}
    stack = []
    usages = []
    seen_collection = False
    i = 0
    while i < len(desc):
        prefix = desc[i]
        if prefix == 0xFE:                        # long item
            i += 3 + (desc[i + 1] if i + 1 < len(desc) else 0)
            continue
        size = (0, 1, 2, 4)[prefix & 3]
        val = int.from_bytes(desc[i + 1:i + 1 + size], "little")
        tag = prefix & 0xFC
        i += 1 + size
        if tag == 0x04:
            g["page"] = val
        elif tag == 0x74:
            g["size"] = val
        elif tag == 0x94:
            g["count"] = val
        elif tag == 0x84:
            g["id"] = val
        elif tag == 0xA4:
            stack.append(dict(g))
        elif tag == 0xB4 and stack:
            g = stack.pop()
        elif tag == 0x08:
            usages.append((val >> 16, val & 0xFFFF) if size == 4 else (g["page"], val))
        elif tag in (0x80, 0x90, 0xB0):
            key = (tag, g["id"])
            bits[key] = bits.get(key, 0) + g["size"] * g["count"]
            usages = []
        elif tag == 0xA0:
            if not seen_collection:
                page, usage = usages[-1] if usages else (g["page"], 0)
                caps.usage_page, caps.usage = page, usage
                seen_collection = True
            usages = []
    for tag, attr in ((0x80, "input_len"), (0x90, "output_len"), (0xB0, "feature_len")):
        lengths = [(b + 7) // 8 + 1 for (t, _), b in bits.items() if t == tag]
        setattr(caps, attr, max(lengths) if lengths else 0)
    return caps


@dataclass
class QccDevice:
    node: str
    vid: int
    pid: int
    name: str
    caps: ReportCaps


def _read(path, mode="r"):
    with open(path, mode) as f:
        return f.read()


def find_qcc_devices(sysfs_root=SYSFS_HIDRAW, ids=QCC_IDS):
    found = []
    try:
        entries = sorted(os.listdir(sysfs_root))
    except FileNotFoundError:
        return found
    for entry in entries:
        dev_dir = os.path.join(sysfs_root, entry, "device")
        try:
            uevent = dict(line.split("=", 1) for line in _read(os.path.join(dev_dir, "uevent")).split("\n")
                          if "=" in line)
            desc = _read(os.path.join(dev_dir, "report_descriptor"), "rb")
        except OSError:
            continue
        try:
            _, vid, pid = uevent.get("HID_ID", "").split(":")
            vid, pid = int(vid, 16), int(pid, 16)
        except ValueError:
            continue
        if (vid, pid) not in ids:
            continue
        caps = parse_report_descriptor(desc)
        if (caps.usage_page, caps.usage) != (QCC_USAGE_PAGE, QCC_USAGE):
            continue
        found.append(QccDevice(node="/dev/" + entry, vid=vid, pid=pid,
                               name=uevent.get("HID_NAME", ""), caps=caps))
    return found


class HidrawTransport:
    def __init__(self, device):
        self.device = device
        self.input_len = device.caps.input_len
        self.output_len = device.caps.output_len
        self.feature_len = device.caps.feature_len
        self.fd = os.open(device.node, os.O_RDWR)
        self._drain()

    def _drain(self):
        while select.select([self.fd], [], [], 0)[0]:
            os.read(self.fd, 4096)

    def set_feature(self, data):
        buf = bytearray(data)
        fcntl.ioctl(self.fd, HIDIOCSFEATURE(len(buf)), buf)

    def write(self, data):
        n = os.write(self.fd, bytes(data))
        if n != len(data):
            raise OSError(f"short write to {self.device.node}: {n} of {len(data)} bytes")

    def read(self, timeout):
        if not select.select([self.fd], [], [], timeout)[0]:
            raise TimeoutError
        return os.read(self.fd, 4096)

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def pick_device(vid, pid, sysfs_root=SYSFS_HIDRAW):
    """The device to talk to: the original VID:PID if present, otherwise the only QCC DFU
    interface present. After the mid-upgrade reboot the chip may enumerate with another ID from
    the table; HidDfu.dll re-finds it as the child of the same hub, not by VID:PID."""
    devs = find_qcc_devices(sysfs_root)
    same = [d for d in devs if (d.vid, d.pid) == (vid, pid)]
    if len(same) == 1:
        return same[0]
    if len(same) > 1 or len(devs) > 1:
        raise OSError("more than one Qualcomm DFU device connected; unplug the others")
    if not devs:
        raise OSError(f"no {vid:04x}:{pid:04x} DFU interface present")
    return devs[0]


def opener(vid, pid, sysfs_root=SYSFS_HIDRAW, wrap=None):
    """Callables for Upgrader: (open_transport, device_present). Re-discovers the node each time,
    because the hidraw number usually changes when the device reboots."""
    def open_transport():
        transport = HidrawTransport(pick_device(vid, pid, sysfs_root))
        return wrap(transport) if wrap else transport

    def device_present():
        return bool(find_qcc_devices(sysfs_root))

    return open_transport, device_present

"""The W4 in normal USB DAC mode (32bb:0004): read name/version, and switch it to update mode.

HiBy's "hiby_hid" protocol: HID feature report 5, 62 bytes, [05][cmd u32 LE][payload], sent as
SET_REPORT to the vendor HID interface (usage page FF32) through usbfs control transfers, answered
via GET_REPORT. Version 2 adds [0x3C] = 0, [0x3D] = XOR of bytes 0..59 to requests; replies are
[05][cmd echo][status][data] with a BE16 XOR checksum at 0x3C. Like HiBy's tool, we first ask for the
protocol version (cmd 6, always sent with the checksum) and fall back to v1 if the answer is invalid.
  DAC firmware 1.00: v1, control interface #2 has no endpoint (no kernel driver); info replies are
                     00 00 00 00 + JSON, e.g. {"3":"1.00"}
  DAC firmware 1.30: v2 (cmd 6 answers 2.0), control interface #3 is bound to usbhid; info replies
                     carry the JSON at byte 6
Only three commands are possible here: protocol version (6), info (0) and enter-update-mode
(0xAABB55FF, as HiBy's tool sends it). The W4 then restarts as the JieLi bootloader 4c4a:2942.
"""
import contextlib
import json
import os
import re
import struct
import time
from dataclasses import dataclass

from .usbfs import SYSFS, UsbfsIo, _attr

DAC_IDS = {(0x32BB, 0x0004): "HiBy W4 (USB DAC mode)"}
REPORT_ID = 0x05
REPORT_LEN = 62
CMD_INFO = 0x00000000
CMD_PROTO_VERSION = 0x00000006
CMD_ENTER_DFU = 0xAABB55FF
# report descriptor starts with Usage Page FF32, Usage 3: HiBy's own match key (usagePage, usage)
CONTROL_DESC_START = b"\x06\x32\xff\x09\x03"
KEY_NAME, KEY_VERSION = 0, 3


@dataclass(frozen=True)
class DacDev:
    sysname: str
    node: str
    product: str
    interface: int


def _xor8(b):
    x = 0
    for v in b:
        x ^= v
    return x


def build_report(cmd, payload=b"", v2=True):
    if cmd not in (CMD_INFO, CMD_PROTO_VERSION, CMD_ENTER_DFU):
        raise ValueError(f"command {cmd:#x} is not allowed")
    if len(payload) > 0x3C - 5:
        raise ValueError(f"payload of {len(payload)} bytes does not fit a report")
    pkt = bytearray(REPORT_LEN)
    pkt[0] = REPORT_ID
    struct.pack_into("<I", pkt, 1, cmd)
    pkt[5:5 + len(payload)] = payload
    if v2:
        pkt[0x3D] = _xor8(pkt[:0x3C])
    return bytes(pkt)


def _v2_reply_ok(resp, cmd):
    return (len(resp) >= REPORT_LEN and resp[0] == REPORT_ID
            and struct.unpack_from("<I", resp, 1)[0] == cmd
            and struct.unpack_from(">H", resp, 0x3C)[0] == _xor8(resp[:0x3C]))


class HibyHid:
    def __init__(self, control, interface):
        self.control, self.iface = control, interface
        self.protocol = self._detect()

    def _set(self, report):
        return self.control(0x21, 0x09, (3 << 8) | REPORT_ID, self.iface, report)

    def _transact(self, report, accept, timeout=1.0):
        """SET_REPORT, then GET_REPORT until accept(reply) gives a result. The device's feature buffer
        can still hold the previous command's reply for a moment, so other replies are skipped."""
        self._set(report)
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            r = bytes(self.control(0xA1, 0x01, (3 << 8) | REPORT_ID, self.iface, REPORT_LEN))
            if r:
                result = accept(r)
                if result is not None:
                    return result
            time.sleep(0.01)
        return None

    def _detect(self, attempts=2):
        """v2 if the device answers the version query properly. Asked twice, so a late answer from
        a busy v2 device doesn't make us fall back to v1 requests it would reject."""
        def accept(r):
            return r if _v2_reply_ok(r, CMD_PROTO_VERSION) else None
        for _ in range(attempts):
            r = self._transact(build_report(CMD_PROTO_VERSION, v2=True), accept)
            if r is not None:
                return 2 if r[5] == 0 and r[6] >= 2 else 1
        return 1

    def info(self, key):
        v2 = self.protocol == 2

        def accept(r):
            if v2:
                if not _v2_reply_ok(r, CMD_INFO):
                    return None
                if r[5] != 0:
                    return ""                       # the device refused this request
                r = r[6:0x3C]
            m = re.search(rb"\{[^}]*\}", r)
            try:
                value = json.loads(m.group(0)).get(str(key)) if m else None
            except ValueError:
                value = None
            return value                            # None (another key's reply): keep polling

        return self._transact(build_report(CMD_INFO, bytes([0x02, key]), v2=v2), accept) or None

    def enter_dfu(self):
        try:
            self._set(build_report(CMD_ENTER_DFU, v2=self.protocol == 2))
        except OSError:
            pass                      # the device may drop off the bus before acknowledging


def _control_interface(base, name):
    """The FF32 vendor HID interface: by report descriptor (usbhid bound, firmware 1.30), else the
    HID interface the kernel left without a driver (firmware 1.00)."""
    unbound = None
    for iname in sorted(os.listdir(base)):
        ip = os.path.join(base, iname)
        if not iname.startswith(name + ":") or _attr(ip, "bInterfaceClass") != "03":
            continue
        for sub in os.listdir(ip):
            try:
                with open(os.path.join(ip, sub, "report_descriptor"), "rb") as f:
                    if f.read().startswith(CONTROL_DESC_START):
                        return int(_attr(ip, "bInterfaceNumber"), 16)
            except OSError:
                continue
        if unbound is None and not os.path.islink(os.path.join(ip, "driver")):
            unbound = int(_attr(ip, "bInterfaceNumber"), 16)
    return unbound


def find_dacs(base=SYSFS):
    out = []
    for name in sorted(os.listdir(base)):
        p = os.path.join(base, name)
        if ":" in name or not _attr(p, "idVendor"):
            continue
        try:
            if (int(_attr(p, "idVendor"), 16), int(_attr(p, "idProduct"), 16)) not in DAC_IDS:
                continue
            iface = _control_interface(base, name)
            if iface is not None:
                out.append(DacDev(name, "/dev/bus/usb/%03d/%03d" % (int(_attr(p, "busnum")),
                                                                     int(_attr(p, "devnum"))),
                                  _attr(p, "product") or "", iface))
        except (OSError, TypeError, ValueError):
            continue                        # still enumerating or just vanished: next poll
    return out


@contextlib.contextmanager
def open_dac(dev):
    io = UsbfsIo(dev.node)
    try:
        io.claim(dev.interface)
        yield HibyHid(io.control, dev.interface)
    finally:
        with contextlib.suppress(OSError):
            io.release(dev.interface)
        io.close()


def wait_for(find, timeout, poll=0.25):
    t0 = time.monotonic()
    while True:
        found = find()
        if found or time.monotonic() - t0 >= timeout:
            return found
        time.sleep(poll)

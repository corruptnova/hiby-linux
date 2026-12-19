"""Talk to the JieLi UBOOT bootloader (USB mass storage, 4c4a:2942) through usbfs.

The kernel's usb-storage driver would need root (SG_IO refuses vendor opcodes without
CAP_SYS_RAWIO), so we detach it from the interface and speak the USB mass-storage bulk-only
transport ourselves: 31-byte CBW, data stage, 13-byte CSW. Needs read/write access to
/dev/bus/usb/BBB/DDD (70-hiby.rules); usb-storage is re-attached when we are done.
"""
import contextlib
import ctypes
import errno
import fcntl
import os
import struct
from dataclasses import dataclass

from .transport import CommandFailed, TransportError

BOOT_IDS = {(0x4C4A, 0x2942): "JieLi UBOOT bootloader (WL83)"}
SYSFS = "/sys/bus/usb/devices"
MAX_BULK = 16384
DEFAULT_TIMEOUT = 5.0

USBDEVFS_CONTROL = 0xC0185500           # _IOWR('U', 0, struct usbdevfs_ctrltransfer)
USBDEVFS_BULK = 0xC0185502              # _IOWR('U', 2, struct usbdevfs_bulktransfer)
USBDEVFS_RELEASEINTERFACE = 0x80045510  # _IOR('U', 16, unsigned int)
USBDEVFS_IOCTL = 0xC0105512             # _IOWR('U', 18, struct usbdevfs_ioctl)
USBDEVFS_CLEAR_HALT = 0x80045515        # _IOR('U', 21, unsigned int)
USBDEVFS_CONNECT = 0x5517               # _IO('U', 23)
USBDEVFS_DISCONNECT_CLAIM = 0x8108551B  # _IOR('U', 27, struct usbdevfs_disconnect_claim)


@dataclass(frozen=True)
class UsbDev:
    sysname: str
    vid: int
    pid: int
    product: str
    node: str
    interface: int
    ep_in: int
    ep_out: int
    driver: str


def _attr(path, name):
    try:
        with open(os.path.join(path, name)) as f:
            return f.read().strip()
    except OSError:
        return None


def find_devices(ids, base=SYSFS, iface_class=0x08):
    """Matching devices. One that is still enumerating or just vanished (missing attributes or
    directories) is skipped this time round, so callers can simply poll again."""
    out = []
    for name in sorted(os.listdir(base)):
        try:
            out += _scan_device(ids, base, name, iface_class)
        except (OSError, TypeError, ValueError):
            continue
    return out


def _scan_device(ids, base, name, iface_class):
    out = []
    p = os.path.join(base, name)
    if ":" in name or not _attr(p, "idVendor"):
        return out
    key = (int(_attr(p, "idVendor"), 16), int(_attr(p, "idProduct"), 16))
    if key not in ids:
        return out
    for iname in sorted(os.listdir(base)):
        if not iname.startswith(name + ":"):
            continue
        ip = os.path.join(base, iname)
        if int(_attr(ip, "bInterfaceClass") or "0", 16) != iface_class:
            continue
        eps = {}
        for e in os.listdir(ip):
            if e.startswith("ep_") and _attr(os.path.join(ip, e), "type") == "Bulk":
                addr = int(_attr(os.path.join(ip, e), "bEndpointAddress"), 16)
                eps["in" if addr & 0x80 else "out"] = addr
        if len(eps) != 2:
            continue
        drv = os.path.join(ip, "driver")
        out.append(UsbDev(name, key[0], key[1], _attr(p, "product") or "",
                          "/dev/bus/usb/%03d/%03d" % (int(_attr(p, "busnum")), int(_attr(p, "devnum"))),
                          int(_attr(ip, "bInterfaceNumber"), 16), eps["in"], eps["out"],
                          os.path.basename(os.readlink(drv)) if os.path.islink(drv) else ""))
    return out


def find_bootloaders(base=SYSFS):
    return find_devices(BOOT_IDS, base)


class UsbfsIo:
    """Thin usbfs ioctl wrapper (64-bit struct layouts)."""

    def __init__(self, node):
        assert struct.calcsize("P") == 8, "usbfs struct layouts below assume a 64-bit system"
        self.fd = os.open(node, os.O_RDWR)

    def _buf(self, data_or_len):
        if isinstance(data_or_len, int):
            return ctypes.create_string_buffer(max(data_or_len, 1)), data_or_len
        data = bytes(data_or_len)
        return ctypes.create_string_buffer(data, max(len(data), 1)), len(data)

    def control(self, rtype, req, value, index, data_or_len=0, timeout_ms=1000):
        buf, length = self._buf(data_or_len)
        arg = bytearray(struct.pack("<BBHHHI4xQ", rtype, req, value, index, length, timeout_ms,
                                    ctypes.addressof(buf)))
        n = fcntl.ioctl(self.fd, USBDEVFS_CONTROL, arg, True)
        return buf.raw[:n] if isinstance(data_or_len, int) else n

    def bulk(self, ep, data_or_len, timeout_ms):
        buf, length = self._buf(data_or_len)
        arg = bytearray(struct.pack("<III4xQ", ep, length, timeout_ms, ctypes.addressof(buf)))
        n = fcntl.ioctl(self.fd, USBDEVFS_BULK, arg, True)
        return buf.raw[:n] if isinstance(data_or_len, int) else n

    def clear_halt(self, ep):
        fcntl.ioctl(self.fd, USBDEVFS_CLEAR_HALT, struct.pack("I", ep))

    def claim(self, iface):
        """Claim the interface, detaching usb-storage from it."""
        fcntl.ioctl(self.fd, USBDEVFS_DISCONNECT_CLAIM, struct.pack("<II256s", iface, 0, b""))

    def release(self, iface):
        fcntl.ioctl(self.fd, USBDEVFS_RELEASEINTERFACE, struct.pack("I", iface))
        fcntl.ioctl(self.fd, USBDEVFS_IOCTL, bytearray(struct.pack("<iiQ", iface, USBDEVFS_CONNECT, 0)), True)

    def reset_recovery(self, iface, ep_in, ep_out):
        self.control(0x21, 0xFF, 0, iface)          # Bulk-Only Mass Storage Reset
        self.clear_halt(ep_in)
        self.clear_halt(ep_out)

    def close(self):
        os.close(self.fd)


class BotTransport:
    """jldfu.transport interface over USB mass-storage bulk-only transport."""

    def __init__(self, io, ep_out, ep_in, interface=0):
        self.io, self.ep_out, self.ep_in, self.interface = io, ep_out, ep_in, interface
        self.tag = 0x4A4C0000

    def _recover(self):
        try:
            if hasattr(self.io, "reset_recovery"):
                if isinstance(self.io, UsbfsIo):
                    self.io.reset_recovery(self.interface, self.ep_in, self.ep_out)
                else:
                    self.io.reset_recovery()
        except OSError:
            pass

    def _csw(self, tmo):
        for attempt in (0, 1):
            try:
                return self.io.bulk(self.ep_in, 13, tmo)
            except OSError as e:
                if e.errno != errno.EPIPE or attempt:
                    raise
                self.io.clear_halt(self.ep_in)

    def _transfer(self, cdb, data_out, data_in_len, tmo):
        self.tag = (self.tag + 1) & 0xFFFFFFFF
        dlen = len(data_out) if data_out is not None else data_in_len
        flags = 0x80 if data_out is None and dlen else 0x00
        cbw = struct.pack("<4sIIBBB", b"USBC", self.tag, dlen, flags, 0, len(cdb)) + bytes(cdb).ljust(16, b"\0")
        try:
            self.io.bulk(self.ep_out, cbw, tmo)
        except OSError as e:
            self._recover()                 # a stalled CBW needs the bulk-only reset recovery
            raise TransportError(f"command not delivered: {os.strerror(e.errno) if e.errno else e}",
                                 delivered=False) from None
        data = b""
        if data_out is not None and dlen:
            try:
                for o in range(0, dlen, MAX_BULK):
                    self.io.bulk(self.ep_out, data_out[o:o + MAX_BULK], tmo)
            except OSError as e:
                if e.errno != errno.EPIPE:
                    raise
                self.io.clear_halt(self.ep_out)
        elif dlen:
            buf = bytearray()
            try:
                while len(buf) < dlen:
                    want = min(MAX_BULK, dlen - len(buf))
                    chunk = self.io.bulk(self.ep_in, want, tmo)
                    buf += chunk
                    if len(chunk) < want:
                        break
            except OSError as e:
                if e.errno != errno.EPIPE:
                    raise
                self.io.clear_halt(self.ep_in)
            data = bytes(buf)
        csw = self._csw(tmo)
        if len(csw) != 13 or csw[:4] != b"USBS" or struct.unpack_from("<I", csw, 4)[0] != self.tag:
            self._recover()
            raise TransportError(f"invalid status from device ({bytes(csw).hex()})")
        return data, csw[12]

    def execute(self, cdb, data_out=None, data_in_len=0, timeout=None):
        tmo = int((timeout or DEFAULT_TIMEOUT) * 1000)
        try:
            data, status = self._transfer(cdb, data_out, data_in_len, tmo)
            if status == 1:
                sense, st = self._transfer(bytes([0x03, 0, 0, 0, 18, 0]) + bytes(10), None, 18, tmo)
                raise CommandFailed(1, sense if st == 0 else b"")
        except TransportError:
            raise
        except OSError as e:
            self._recover()                 # the device may be mid-command; resynchronise it
            raise TransportError(f"USB transfer failed: {os.strerror(e.errno) if e.errno else e}") from None
        if status != 0:
            self._recover()
            raise TransportError(f"device reported phase error (status {status})")
        return data


@contextlib.contextmanager
def open_bootloader(dev):
    io = UsbfsIo(dev.node)
    try:
        io.claim(dev.interface)
        yield BotTransport(io, dev.ep_out, dev.ep_in, dev.interface)
    finally:
        with contextlib.suppress(OSError):
            io.release(dev.interface)      # gives the interface back to usb-storage
        io.close()

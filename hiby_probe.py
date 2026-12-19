#!/usr/bin/env python3
"""Read-only probe for HiBy devices that speak the "hiby_hid" control protocol.

Reverse-engineered from HiBy USB DFU Tool 1.3.9 (hibydfutools.exe). See docs/PROTOCOL_NOTES.md.

Only two commands are ever sent, and both are queries the Windows tool itself sends
when a device is plugged in:
    0x00000006            protocol version
    0x00000000 [02, key]  device info (key 0 = name, 1 = MCU, 3 = firmware version)
Anything else (reboot, enter-DFU) is refused by ALLOWED_COMMANDS below.

Why raw usbfs instead of hidraw: on the HiBy W4 with DAC firmware 1.00 the vendor HID interface
(#2) has no interrupt endpoint, so the kernel's usbhid driver refuses it and no /dev/hidraw node
exists. HID feature reports are plain control transfers, so we send them ourselves. With DAC
firmware 1.30 the vendor interface is #3 and usbhid binds it; it is found by its report
descriptor (usage page FF32), detached from usbhid for the probe and handed back afterwards.

Needs write access to /dev/bus/usb/BBB/DDD: run with sudo, or install 70-hiby.rules.
No third-party modules required.
"""
import argparse, ctypes, fcntl, json, os, re, struct, sys, time

# ---- usbfs ioctls (linux/usbdevice_fs.h), 64-bit layout --------------------------
USBDEVFS_CONTROL = 0xC0185500           # _IOWR('U', 0, struct usbdevfs_ctrltransfer)
USBDEVFS_RELEASEINTERFACE = 0x80045510   # _IOR('U', 16, unsigned int)
USBDEVFS_IOCTL = 0xC0105512              # _IOWR('U', 18, struct usbdevfs_ioctl)
USBDEVFS_CONNECT = 0x5517                # _IO('U', 23)
USBDEVFS_DISCONNECT_CLAIM = 0x8108551B   # _IOR('U', 27, struct usbdevfs_disconnect_claim)
CONTROL_DESC_START = b"\x06\x32\xff\x09\x03"   # Usage Page FF32, Usage 3: HiBy's match key
assert struct.calcsize("P") == 8, "struct layout below assumes a 64-bit kernel/Python"

# ---- device table recovered from hibydfutools.exe (hiby_hid devices only) ---------
HIBY_HID_IDS = {
    (0x32BB, 0x0004): "HiBy W4 / W4 CYAN / BD100 (JieLi AC792N) or Airoha",
    (0x22E1, 0xF00A): "TempoTec (Airoha)",
    (0x22E1, 0xF00B): "TempoTec M1 / M1 SV (JieLi) or Airoha",
    (0x22E1, 0xF00C): "TempoTec (Airoha)",
    (0x22E1, 0xF00D): "TempoTec (Airoha)",
    (0x22E1, 0xF00E): "TempoTec (Airoha)",
    (0x3302, 0x51C0): "Airoha (consumer-page interface)",
}

REPORT_ID = 0x05
REPORT_LEN = 62           # 0x3E, including the report ID byte
CMD_INFO = 0x00000000
CMD_PROTO_VERSION = 0x00000006
ALLOWED_COMMANDS = {CMD_INFO, CMD_PROTO_VERSION}
INFO_KEYS = {0: "name", 1: "mcu", 3: "firmware_version"}
STATUS = ["SUCCESS", "ERROR_INVALID_CMD", "ERROR_INVALID_PARAM", "ERROR_NOT_SUPPORTED",
          "ERROR_AUTH_REQUIRED", "ERROR_AUTH_FAILED", "ERROR_INTERNAL", "ERROR_TIMEOUT",
          "ERROR_CHECKSUM"]


def hexdump(b):
    return " ".join(f"{x:02x}" for x in b)


def xor8(b):
    v = 0
    for x in b:
        v ^= x
    return v


def build_request(cmd, payload=b"", checksum=True):
    """FUN_140003ad0: [05][cmd u32 LE][payload ...][60]=0 [61]=XOR(0..59)."""
    if cmd not in ALLOWED_COMMANDS:
        raise ValueError(f"command 0x{cmd:08x} is not on the read-only allowlist")
    pkt = bytearray(REPORT_LEN)
    pkt[0] = REPORT_ID
    pkt[1:5] = struct.pack("<I", cmd)
    payload = payload[:0x39]
    pkt[5:5 + len(payload)] = payload
    if checksum:
        pkt[0x3C] = 0
        pkt[0x3D] = xor8(pkt[:0x3C])
    return bytes(pkt)


def check_response(resp, cmd):
    """FUN_140004710 (v2): report id, command echo, BE16 checksum over bytes 0..59."""
    problems = []
    if len(resp) < REPORT_LEN:
        problems.append(f"short response ({len(resp)} bytes)")
        return problems, None
    if resp[0] != REPORT_ID:
        problems.append(f"report id {resp[0]:#x} != 0x05")
    if struct.unpack_from("<I", resp, 1)[0] != cmd:
        problems.append(f"command echo {struct.unpack_from('<I', resp, 1)[0]:#x} != {cmd:#x}")
    want = struct.unpack_from(">H", resp, 0x3C)[0]
    got = xor8(resp[:0x3C])
    if want != got:
        problems.append(f"checksum {got:#06x} != {want:#06x}")
    status = resp[5]
    return problems, status


# ---- sysfs discovery --------------------------------------------------------------
def read_attr(path, name):
    try:
        with open(os.path.join(path, name)) as f:
            return f.read().strip()
    except OSError:
        return None


def read_report_descriptor(iface_path):
    """Report descriptor from sysfs when a HID driver is bound (none on unbound interfaces)."""
    for sub in sorted(os.listdir(iface_path)):
        try:
            with open(os.path.join(iface_path, sub, "report_descriptor"), "rb") as f:
                return f.read()
        except OSError:
            continue
    return None


def find_devices(vid=None, pid=None, base="/sys/bus/usb/devices"):
    out = []
    for d in sorted(os.listdir(base)):
        p = os.path.join(base, d)
        v, i = read_attr(p, "idVendor"), read_attr(p, "idProduct")
        if not v or ":" in d:
            continue
        key = (int(v, 16), int(i, 16))
        if (vid is None and key in HIBY_HID_IDS) or (vid is not None and key == (vid, pid)):
            ifaces = []
            for e in sorted(os.listdir(base)):
                if e.startswith(d + ":"):
                    ip = os.path.join(base, e)
                    drv = os.path.basename(os.readlink(os.path.join(ip, "driver"))) \
                        if os.path.islink(os.path.join(ip, "driver")) else None
                    ifaces.append(dict(num=int(read_attr(ip, "bInterfaceNumber"), 16),
                                       cls=int(read_attr(ip, "bInterfaceClass"), 16),
                                       eps=int(read_attr(ip, "bNumEndpoints"), 16),
                                       driver=drv, rdesc=read_report_descriptor(ip)))
            out.append(dict(sysname=d, vid=key[0], pid=key[1],
                            product=read_attr(p, "product"),
                            bcd=read_attr(p, "bcdDevice"),
                            node="/dev/bus/usb/%03d/%03d" % (int(read_attr(p, "busnum")),
                                                             int(read_attr(p, "devnum"))),
                            ifaces=ifaces))
    return out


def candidate_interfaces(dev):
    """HID interfaces to try: those whose report descriptor (sysfs) has usage page FF32, else the
    HID interfaces left without a kernel driver."""
    hid = [it for it in dev["ifaces"] if it["cls"] == 3]
    ff32 = [it["num"] for it in hid if it.get("rdesc") and it["rdesc"].startswith(CONTROL_DESC_START)]
    return ff32 or [it["num"] for it in hid if it["driver"] is None]


# ---- usbfs control transfers ------------------------------------------------------
class Usb:
    def __init__(self, node):
        self.fd = os.open(node, os.O_RDWR)
        self.claimed = []

    def claim(self, ifnum):
        """Claim the interface, detaching a kernel driver (usbhid) if one is bound."""
        fcntl.ioctl(self.fd, USBDEVFS_DISCONNECT_CLAIM, struct.pack("<II256s", ifnum, 0, b""))
        self.claimed.append(ifnum)

    def control(self, rtype, req, value, index, data_or_len, timeout_ms=1000):
        if isinstance(data_or_len, int):
            buf = ctypes.create_string_buffer(data_or_len)
            length = data_or_len
        else:
            buf = ctypes.create_string_buffer(bytes(data_or_len), len(data_or_len))
            length = len(data_or_len)
        ctrl = bytearray(struct.pack("<BBHHHI4xQ", rtype, req, value, index, length,
                                     timeout_ms, ctypes.addressof(buf)))
        n = fcntl.ioctl(self.fd, USBDEVFS_CONTROL, ctrl, True)
        return buf.raw[:n]

    def close(self):
        for i in self.claimed:
            try:
                fcntl.ioctl(self.fd, USBDEVFS_RELEASEINTERFACE, struct.pack("I", i))
                # let the kernel re-bind its driver (usbhid on DAC firmware 1.30)
                fcntl.ioctl(self.fd, USBDEVFS_IOCTL, bytearray(struct.pack("<iiQ", i, USBDEVFS_CONNECT, 0)), True)
            except OSError:
                pass
        os.close(self.fd)


def get_report_descriptor(usb, ifnum):
    # standard GET_DESCRIPTOR(Report=0x22) to the interface
    return usb.control(0x81, 0x06, 0x2200, ifnum, 512)


def describe_report_descriptor(rd):
    """Tiny HID item walker: report usage pages, usages, report IDs, sizes, main items."""
    i, out = 0, []
    names = {0x04: "UsagePage", 0x08: "Usage", 0x84: "ReportID", 0x74: "ReportSize",
             0x94: "ReportCount", 0x80: "Input", 0x90: "Output", 0xB0: "Feature",
             0xA0: "Collection", 0xC0: "EndCollection", 0x14: "LogMin", 0x24: "LogMax"}
    while i < len(rd):
        b = rd[i]
        size = [0, 1, 2, 4][b & 3]
        tag = b & 0xFC
        val = int.from_bytes(rd[i + 1:i + 1 + size], "little")
        out.append(f"{names.get(tag, hex(tag))}={val:#x}")
        i += 1 + size
    return " ".join(out)


def set_feature(usb, ifnum, data):
    # HID SET_REPORT, report type 3 (Feature); data stage starts with the report id
    return usb.control(0x21, 0x09, (3 << 8) | data[0], ifnum, data)


def get_feature(usb, ifnum, report_id, length):
    return usb.control(0xA1, 0x01, (3 << 8) | report_id, ifnum, length)


def transact(usb, ifnum, req, timeout_s=1.0, attempts=3, verbose=True):
    """Mirror of HidBase::hidcmd_featureReport_withResponse (1000 ms, 10 ms poll, 3 tries)."""
    for attempt in range(1, attempts + 1):
        if verbose:
            print(f"    -> {hexdump(req)}")
        set_feature(usb, ifnum, req)
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout_s:
            try:
                resp = get_feature(usb, ifnum, REPORT_ID, REPORT_LEN)
            except OSError as e:
                print(f"    GET_REPORT failed: {e}")
                resp = b""
            if resp:
                if verbose:
                    print(f"    <- {hexdump(resp)}")
                if len(resp) >= REPORT_LEN and resp[5] == 7:
                    print("    device says ERROR_TIMEOUT, retrying")
                    break
                return resp
            time.sleep(0.01)
        print(f"    no response, attempt {attempt}/{attempts}")
    return None


def extract_json(data):
    text = bytes(b for b in data if b).decode("latin-1")
    m = re.search(r"\{[^}]+\}", text)
    if not m:
        return None, text
    try:
        return json.loads(m.group(0)), text
    except ValueError:
        return None, text


def probe(dev, ifnum_override=None):
    print(f"\n== {dev['sysname']}  {dev['vid']:04x}:{dev['pid']:04x}  {dev['product']!r}  "
          f"bcdDevice={dev['bcd']}  ({HIBY_HID_IDS.get((dev['vid'], dev['pid']), '?')})")
    for it in dev["ifaces"]:
        print(f"   interface {it['num']}: class={it['cls']:#04x} endpoints={it['eps']} "
              f"driver={it['driver']}")
    usb = Usb(dev["node"])
    try:
        candidates = [ifnum_override] if ifnum_override is not None else candidate_interfaces(dev)
        if not candidates:
            print("   no FF32 or unbound HID interface found; pass --interface N")
            return
        target = None
        for ifnum in candidates:
            usb.claim(ifnum)
            rd = get_report_descriptor(usb, ifnum)
            print(f"   interface {ifnum} report descriptor ({len(rd)} bytes): {hexdump(rd)}")
            print(f"     {describe_report_descriptor(rd)}")
            if rd.startswith(CONTROL_DESC_START) or ifnum_override is not None:
                target = ifnum
        if target is None:
            target = candidates[0]
            print(f"   (usage page FF32 not seen; trying interface {target} anyway)")

        print(f"\n   [1] protocol version (cmd 0x06) on interface {target}")
        resp = transact(usb, target, build_request(CMD_PROTO_VERSION, checksum=True))
        v2 = False
        if resp:
            problems, status = check_response(resp, CMD_PROTO_VERSION)
            print(f"    status={STATUS[status] if status is not None and status < len(STATUS) else status}"
                  f" problems={problems or 'none'}")
            if not problems:
                major, minor = resp[6], resp[7]
                v2 = major >= 2
                print(f"    protocol version {major}.{minor}  -> using {'v2' if v2 else 'v1'}")
            else:
                print("    treating as v1 (the Windows tool does the same)")

        for key, name in INFO_KEYS.items():
            print(f"\n   [2] info key {key} ({name})")
            resp = transact(usb, target, build_request(CMD_INFO, bytes([0x02, key]), checksum=v2))
            if not resp:
                continue
            data = resp
            if v2:
                problems, status = check_response(resp, CMD_INFO)
                print(f"    status={STATUS[status] if status is not None and status < len(STATUS) else status}"
                      f" problems={problems or 'none'}")
                data = resp[6:]
            obj, text = extract_json(data)
            print(f"    text: {text!r}")
            if obj is not None:
                print(f"    json: {obj}  -> {name} = {obj.get(str(key))!r}")
    finally:
        usb.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--list", action="store_true", help="only list matching devices (no USB I/O)")
    ap.add_argument("--vid", type=lambda s: int(s, 16))
    ap.add_argument("--pid", type=lambda s: int(s, 16))
    ap.add_argument("--interface", type=int, help="HID interface number to use")
    a = ap.parse_args()
    devs = find_devices(a.vid, a.pid)
    if not devs:
        print("no matching HiBy device found (is it in USB DAC mode?)")
        return 1
    for d in devs:
        if a.list:
            print(f"{d['sysname']} {d['vid']:04x}:{d['pid']:04x} {d['product']!r} node={d['node']} "
                  f"ifaces={[(i['num'], hex(i['cls']), i['eps'], i['driver']) for i in d['ifaces']]}")
            continue
        try:
            probe(d, a.interface)
        except PermissionError:
            print(f"permission denied on {d['node']}: run with sudo or install 70-hiby.rules")
            return 2
        except OSError as e:
            print(f"USB error on {d['node']}: {e.strerror or e}")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

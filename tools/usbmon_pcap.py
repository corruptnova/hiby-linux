#!/usr/bin/env python3
"""Minimal reader for Linux usbmon pcap files (LINKTYPE_USB_LINUX_MMAPPED = 220, or 189).

    usbmon_pcap.py summary FILE           USB ID of each device, then per-device traffic totals
    usbmon_pcap.py filter FILE OUT DEVS   copy only these devices (comma-separated numbers) to OUT
    usbmon_pcap.py scsi FILE DEVNUM       mass-storage CBW/CSW log (bulk-only transport)
    usbmon_pcap.py control FILE DEVNUM    control transfers (setup + data)

A usbmon recording holds everything on that USB bus, keyboards included. Before sharing one, use
summary to find the device numbers of the HiBy device (it gets a new number each time it restarts,
e.g. DAC, then bootloader, then DAC again) and filter to keep only those.
"""
import struct
import sys
from collections import defaultdict

XFER = {0: "iso", 1: "intr", 2: "ctrl", 3: "bulk"}


def records(path):
    with open(path, "rb") as f:
        gh = f.read(24)
        magic = struct.unpack("<I", gh[:4])[0]
        if magic not in (0xA1B2C3D4, 0xA1B23C4D):
            raise SystemExit("not a little-endian pcap file")
        linktype = struct.unpack("<I", gh[20:24])[0]
        hdr_len = 64 if linktype == 220 else 48
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                return
            _, _, incl, _ = struct.unpack("<IIII", rh)
            pkt = f.read(incl)
            if len(pkt) < incl:
                return                                   # file still being written
            if len(pkt) < hdr_len:
                continue
            (urb_id, ev, xt, ep, dev, bus, fsetup, fdata, ts_s, ts_us, status, length,
             len_cap) = struct.unpack_from("<QBBBBHbbqiiII", pkt, 0)
            setup = pkt[40:48]
            yield dict(id=urb_id, ev=chr(ev), xfer=xt, ep=ep, dev=dev, bus=bus,
                       setup_ok=fsetup == 0, ts=ts_s + ts_us / 1e6, status=status,
                       length=length, setup=setup, data=pkt[hdr_len:hdr_len + len_cap])


def summary(path):
    tot = defaultdict(lambda: [0, 0, None, None])
    ids = {}
    for r in records(path):
        d = r["data"]
        if r["xfer"] == 2 and r["ev"] == "C" and len(d) >= 18 and d[0] == 18 and d[1] == 1:
            ids[r["dev"]] = "%04x:%04x" % struct.unpack_from("<HH", d, 8)
        k = (r["dev"], XFER.get(r["xfer"], r["xfer"]), "in" if r["ep"] & 0x80 else "out")
        t = tot[k]
        t[0] += 1
        t[1] += len(r["data"])
        t[2] = r["ts"] if t[2] is None else t[2]
        t[3] = r["ts"]
    for dev in sorted({k[0] for k in tot} | set(ids)):
        print(f"dev {dev:3d}  {ids.get(dev, 'unknown ID (enumerated before the recording started)')}")
    for (dev, xt, d), (n, b, t0, t1) in sorted(tot.items()):
        print(f"dev {dev:3d} {xt:5s} {d:3s} events={n:8d} bytes={b:11d}  t={t0:.1f}..{t1:.1f}")


def scsi(path, devnum, limit=None):
    devnum = int(devnum)
    n = 0
    for r in records(path):
        if r["dev"] != devnum or r["xfer"] != 3:
            continue
        d = r["data"]
        if r["ev"] == "S" and not (r["ep"] & 0x80) and len(d) == 31 and d[:4] == b"USBC":
            tag, dlen, flags, lun, cblen = struct.unpack_from("<IIBBB", d, 4)
            cdb = d[15:15 + cblen]
            print(f"{r['ts']:.6f} CBW tag={tag:08x} {'IN ' if flags & 0x80 else 'OUT'} "
                  f"len={dlen:6d} cdb={cdb.hex(' ')}")
        elif r["ev"] == "C" and (r["ep"] & 0x80) and len(d) == 13 and d[:4] == b"USBS":
            tag, residue, st = struct.unpack_from("<IIB", d, 4)
            print(f"{r['ts']:.6f} CSW tag={tag:08x} residue={residue} status={st}")
        elif d:
            kind = "data-in " if (r["ep"] & 0x80) else "data-out"
            if (r["ep"] & 0x80 and r["ev"] == "C") or (not r["ep"] & 0x80 and r["ev"] == "S"):
                print(f"{r['ts']:.6f}   {kind} {len(d):6d} B: {d[:32].hex(' ')}{' ...' if len(d) > 32 else ''}")
        n += 1
        if limit and n >= limit:
            break


def control(path, devnum):
    devnum = int(devnum)
    for r in records(path):
        if r["dev"] != devnum or r["xfer"] != 2:
            continue
        if r["ev"] == "S" and r["setup_ok"]:
            print(f"{r['ts']:.6f} SETUP {r['setup'].hex(' ')} data={r['data'].hex(' ')}")
        elif r["ev"] == "C" and r["data"]:
            print(f"{r['ts']:.6f}   <- {r['data'].hex(' ')}")


def filter_devices(path, out_path, devnums):
    """Copy only the packets of the given device numbers into a new pcap."""
    keep = {int(d) for d in devnums.split(",")}
    n = 0
    with open(path, "rb") as f, open(out_path, "wb") as out:
        out.write(f.read(24))
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            incl = struct.unpack_from("<I", rh, 8)[0]
            pkt = f.read(incl)
            if len(pkt) < incl:
                break
            if len(pkt) >= 12 and pkt[11] in keep:
                out.write(rh + pkt)
                n += 1
    print(f"wrote {n} packets to {out_path}")


if __name__ == "__main__":
    cmd, path = sys.argv[1], sys.argv[2]
    {"summary": lambda: summary(path),
     "filter": lambda: filter_devices(path, sys.argv[3], sys.argv[4]),
     "scsi": lambda: scsi(path, sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else None),
     "control": lambda: control(path, sys.argv[3])}[cmd]()

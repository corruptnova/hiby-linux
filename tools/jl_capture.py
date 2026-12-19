#!/usr/bin/env python3
"""Decode a usbmon capture of a JieLi UBOOT (USB mass-storage) session.

    jl_capture.py FILE.pcap DEVNUM [--dump-dir DIR]

Pairs each bulk-only-transport command (CBW) with its data stage and status (CSW), unscrambles
JieLi vendor CDBs (CRC-8/Maxim checksum in byte 15, bytes 1..14 XOR'd with the JieLi LFSR keystream
seeded with (chk << 8) | (~chk & 0xFF)), and prints one line per command. With --dump-dir, writes
the RAM image assembled from FB 06 writes and the flash image assembled from FB 04 writes.
"""
import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from usbmon_pcap import records  # noqa: E402


def crc8_maxim(data):
    c = 0
    for x in data:
        c ^= x
        for _ in range(8):
            c = (c >> 1) ^ 0x8C if c & 1 else c >> 1
    return c


def unscramble(cdb):
    """Return (plain_cdb, True) if cdb is a valid scrambled JieLi CDB, else (cdb, False)."""
    if len(cdb) != 16:
        return cdb, False
    chk = cdb[15]
    k = (chk << 8) | (~chk & 0xFF)
    out = bytearray(cdb)
    for i in range(1, 15):
        out[i] ^= k & 0xFF
        k = ((k << 1) ^ (0x1021 if k & 0x8000 else 0)) & 0xFFFF
    return (bytes(out), True) if crc8_maxim(out[:15]) == chk else (cdb, False)


def commands(path, devnum):
    """Yield dicts: ts, dir, length, cdb, plain, scrambled, data, status."""
    cur = None
    rom_stage = False          # between a loader upload to 0x103000 and its FB 08 jump: plain CDBs
    for r in records(path):
        if r["dev"] != devnum or r["xfer"] != 3:
            continue
        d = r["data"]
        out_ep = not (r["ep"] & 0x80)
        if r["ev"] == "S" and out_ep and len(d) == 31 and d[:4] == b"USBC":
            tag, dlen, flags, lun, cblen = struct.unpack_from("<IIBBB", d, 4)
            cdb = d[15:15 + cblen]
            if cdb[:6] == bytes.fromhex("fb0600103000"):
                rom_stage = True
            if rom_stage or not cdb or cdb[0] < 0xC0:
                plain, scrambled = cdb, False
            else:
                plain, scrambled = unscramble(cdb)
            if rom_stage and cdb[:2] == b"\xfb\x08":
                rom_stage = False
            cur = dict(ts=r["ts"], dir="in" if flags & 0x80 else "out", length=dlen, cdb=cdb,
                       plain=plain, scrambled=scrambled, data=bytearray(), status=None)
        elif cur is None:
            continue
        elif r["ev"] == "C" and not out_ep and len(d) == 13 and d[:4] == b"USBS":
            cur["status"] = d[12]
            yield cur
            cur = None
        elif d and ((out_ep and r["ev"] == "S") or (not out_ep and r["ev"] == "C")):
            cur["data"] += d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("devnum", type=int)
    ap.add_argument("--dump-dir")
    ap.add_argument("--all", action="store_true", help="also print standard SCSI commands")
    a = ap.parse_args()
    ram, flash = {}, {}
    import time
    for c in commands(a.pcap, a.devnum):
        p = c["plain"]
        vendor = p and p[0] >= 0xC0
        if vendor and p[0] == 0xFB and p[1] == 0x06 and c["dir"] == "out":
            ram[int.from_bytes(p[2:6], "big")] = bytes(c["data"])
        if vendor and p[0] == 0xFB and p[1] == 0x04 and c["dir"] == "out":
            flash[int.from_bytes(p[2:6], "big")] = bytes(c["data"])
        if not vendor and not a.all:
            continue
        t = time.strftime("%H:%M:%S", time.localtime(c["ts"])) + f".{int(c['ts'] % 1 * 1000):03d}"
        mode = "S" if c["scrambled"] else "P"
        data = bytes(c["data"])
        preview = data[:24].hex(" ") + (" ..." if len(data) > 24 else "")
        print(f"{t} {mode} {c['dir']:3s} len={c['length']:6d} st={c['status']} "
              f"cdb={p.hex(' ')}  data={preview}")
    if a.dump_dir:
        os.makedirs(a.dump_dir, exist_ok=True)
        for name, chunks in (("ram", ram), ("flash", flash)):
            if not chunks:
                continue
            base = min(chunks)
            end = max(addr + len(b) for addr, b in chunks.items())
            img = bytearray(b"\xff" * (end - base))
            for addr, b in chunks.items():
                img[addr - base:addr - base + len(b)] = b
            path = os.path.join(a.dump_dir, f"{name}_{base:08x}.bin")
            with open(path, "wb") as f:
                f.write(img)
            print(f"wrote {path}: {len(chunks)} writes, span {base:#x}..{end:#x}", file=sys.stderr)


if __name__ == "__main__":
    main()

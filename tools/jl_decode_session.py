#!/usr/bin/env python3
"""Fully decode a captured JieLi UBOOT session: plain ROM stage, then session-decrypted commands,
payloads and replies.

    jl_decode_session.py CAPTURE.pcap DEVNUM [--from N] [--count N]
"""
import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from jl_capture import commands                       # noqa: E402
from jl_session_test import Session, decode_no_session  # noqa: E402


def decoded(path, dev):
    sess = None
    for c in commands(path, dev):
        p = c["plain"]
        data = bytes(c["data"])
        note = ""
        if c["scrambled"] and p[:2] == b"\xf5\x01":
            r = decode_no_session(data)
            sess = Session(p[2:10] + r[0x80:0x88])
            data, note = r, "session established"
        elif c["scrambled"] and sess and data and len(data) % 16 == 0:
            addr = int.from_bytes(p[2:6], "big") if p[:2] in (b"\xfb\x04",) else 0
            data = sess.decrypt(data, addr)
        yield c, p, data, note


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("dev", type=int)
    ap.add_argument("--from", dest="start", type=int, default=0)
    ap.add_argument("--count", type=int, default=60)
    ap.add_argument("--full", action="store_true", help="print whole payloads")
    a = ap.parse_args()
    for i, (c, p, data, note) in enumerate(decoded(a.pcap, a.dev)):
        if i < a.start:
            continue
        if i >= a.start + a.count:
            break
        if not p or p[0] < 0xC0:
            continue
        t = time.strftime("%H:%M:%S", time.localtime(c["ts"])) + f".{int(c['ts'] % 1 * 1000):03d}"
        shown = data if a.full else data[:32]
        print(f"#{i:5d} {t} {'S' if c['scrambled'] else 'P'} {c['dir']:3s} len={c['length']:6d} "
              f"cdb={p.hex(' ')}\n        data={shown.hex(' ')}{' ...' if len(data) > len(shown) else ''} {note}")


if __name__ == "__main__":
    main()

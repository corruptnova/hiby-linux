#!/usr/bin/env python3
"""Reproduce the JieLi UBOOT session crypto (from jl_firmware_upgrade_x86.dll) on a recorded capture.

    jl_session_test.py CAPTURE.pcap DEVNUM

DLL functions mirrored here:
  FUN_1010b420  reply decode without session: LFSR keyed by the reply's last byte
  FUN_10134e80  F5 01 handshake: seed = host nonce (cdb[2:10]) + reply[0x80:0x88]
  FUN_1010b870  session keys from seed (AES-128 with 'jielikeji2010ipo', LFSR 0x1124 @ 0x2020)
  FUN_1010b760  per-block IV from address, CRC-16 chain XOR 0x20201124
  FUN_1010b170  reply decrypt: AES-CBC decrypt, then LFSR(crc16(seed) ^ addr>>2)
"""
import os
import sys

from Crypto.Cipher import AES

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from jl_capture import commands  # noqa: E402

MASTER_KEY = b"jielikeji2010ipo"
IV_SALT = 0x20201124


def lfsr_xor(data, key, addr=0):
    """FUN_100e5420: JieLi LFSR keystream XOR; key ^= addr >> 2 when addr != 0."""
    if addr:
        key ^= (addr >> 2) & 0xFFFF
    out = bytearray(data)
    k = key & 0xFFFF
    for i in range(len(out)):
        out[i] ^= k & 0xFF
        k = ((k << 1) ^ (0x1021 if k & 0x8000 else 0)) & 0xFFFF
    return bytes(out)


def crc16_xmodem(data, crc=0):
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def decode_no_session(buf):
    """FUN_1010b420: key from last byte, XOR all but the last byte."""
    b = buf[-1]
    return lfsr_xor(buf[:-1], (b << 8) | (~b & 0xFF)) + buf[-1:]


class Session:
    def __init__(self, seed):
        assert len(seed) == 16
        self.seed = seed
        self.crc_key = crc16_xmodem(seed)
        k = AES.new(MASTER_KEY, AES.MODE_ECB).encrypt(seed)
        self.key = lfsr_xor(k, 0x1124, 0x2020)

    @staticmethod
    def iv(addr):
        v = addr & 0xFFFFFFFF
        out = b""
        for _ in range(4):
            c = crc16_xmodem(v.to_bytes(4, "little"))
            v = ((c << 16) | c) ^ IV_SALT
            out += v.to_bytes(4, "little")
        return out

    def decrypt(self, buf, addr=0):
        out = b""
        for off in range(0, len(buf), 16):
            a = addr + off
            blk = AES.new(self.key, AES.MODE_CBC, self.iv(a)).decrypt(buf[off:off + 16])
            out += lfsr_xor(blk, self.crc_key, a)
        return out

    def encrypt(self, buf, addr=0):
        out = b""
        for off in range(0, len(buf), 16):
            a = addr + off
            blk = lfsr_xor(buf[off:off + 16], self.crc_key, a)
            out += AES.new(self.key, AES.MODE_CBC, self.iv(a)).encrypt(blk)
        return out


def main():
    path, dev = sys.argv[1], int(sys.argv[2])
    sess = None
    shown = 0
    for c in commands(path, dev):
        p = c["plain"]
        if not c["scrambled"]:
            continue
        data = bytes(c["data"])
        if p[:2] == b"\xf5\x01":
            r = decode_no_session(data)
            ok = r[:2] == b"\xf5\x01"
            print(f"F5 01 reply decoded: starts {r[:4].hex(' ')} -> {'OK' if ok else 'BAD'}")
            if ok:
                sess = Session(p[2:10] + r[0x80:0x88])
                print(f"   seed {sess.seed.hex()}  crc_key {sess.crc_key:04x}  session key {sess.key.hex()}")
                shown = 0
            continue
        if sess and c["dir"] == "in" and len(data) == 16 and shown < 6:
            d = sess.decrypt(data, 0)
            print(f"   {p[:2].hex(' ')} reply -> {d.hex(' ')}  {'echo OK' if d[:2] == p[:2] else ''}")
            shown += 1


if __name__ == "__main__":
    main()

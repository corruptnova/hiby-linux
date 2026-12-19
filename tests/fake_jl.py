"""Simulated JieLi UBOOT ROM + RAM loader, speaking the protocol as the W4 CYAN did in the capture.

Implements the transport interface of jldfu.transport: execute(cdb, data_out, data_in_len, timeout).
"""
import random
import struct

from jldfu import crypto
from jldfu.transport import CommandFailed, TransportError

FLASH_SIZE = 16 << 20
KEY_MAC = 0xFFF000
LOAD_ADDR = 0x103000
SENSE_INVALID_FIELD = bytes.fromhex("700005000000000a000000002400000000000000")


def old_firmware(product, size=0x40000, seed=99):
    """Something that looks like an installed firmware: header with product ID, random body."""
    rnd = random.Random(seed)
    img = bytearray(rnd.randbytes(size))
    img[4:8] = b"0.01"
    img[0x10:0x20] = product.encode().ljust(16, b"\xff")
    return bytes(img)


class FakeJl:
    def __init__(self, product="AC792N_TEST", flash_id=0xEF4018, flash_type=3, buffer_size=0x8000,
                 state="rom", seed=7):
        self.rng = random.Random(seed)
        self.flash = bytearray(b"\xff" * FLASH_SIZE)
        old = old_firmware(product)
        self.flash[:len(old)] = old
        self.key_mac = self.rng.randbytes(FLASH_SIZE - KEY_MAC)
        self.flash[KEY_MAC:] = self.key_mac
        self.flash_id, self.flash_type, self.buffer_size = flash_id, flash_type, buffer_size
        self.state = state                       # rom | loader | gone
        self.ram = bytearray(0x10000)
        self.session = None
        self.counter = None
        self.config = None
        self.log = []                            # (opcode name, addr, length)
        self.corrupt_write_at = None             # flip a bit in the write covering this address
        self.corrupt_readback = False
        self.rebooted_with = None

    # ---- helpers ----
    def _reply(self, plain16):
        return self.session.encrypt(plain16.ljust(16, b"\0"))

    def _fail(self):
        raise CommandFailed(1, SENSE_INVALID_FIELD)

    def execute(self, cdb, data_out=None, data_in_len=0, timeout=None):
        if self.state == "gone":
            raise TransportError("no such device")
        if len(cdb) != 16:
            self._fail()
        if cdb[:6] == bytes.fromhex("fb0600103000") or self.state == "rom":
            return self._plain(cdb, data_out, data_in_len)
        try:
            p = crypto.unscramble_cdb(cdb)
        except ValueError:
            if cdb[:2] in (b"\xfb\x06", b"\xfd\x07", b"\xfb\x08"):
                return self._plain(cdb, data_out, data_in_len)
            self._fail()
        ctr = int.from_bytes(p[11:15], "big")
        if self.counter is not None and ctr != self.counter + 1:
            raise AssertionError(f"command counter jumped from {self.counter:#x} to {ctr:#x}")
        self.counter = ctr
        return self._loader(p, data_out, data_in_len)

    # ---- ROM stage: plain command blocks ----
    def _plain(self, cdb, data_out, data_in_len):
        op = cdb[:2]
        addr = int.from_bytes(cdb[2:6], "big")
        if op == b"\xfb\x06":
            n = int.from_bytes(cdb[6:8], "big")
            assert data_out is not None and len(data_out) == n, "FB 06 length mismatch"
            assert struct.unpack_from("<H", cdb, 9)[0] == crypto.crc16(data_out), "FB 06 crc"
            self.state = "rom" if self.state != "gone" else self.state
            self.ram[addr - LOAD_ADDR:addr - LOAD_ADDR + n] = data_out
            self.log.append(("ram_write", addr, n))
            return b""
        if op == b"\xfd\x07":
            n = int.from_bytes(cdb[6:8], "big")
            data = bytearray(self.ram[addr - LOAD_ADDR:addr - LOAD_ADDR + n])
            if self.corrupt_readback:
                data[0] ^= 1
            self.log.append(("ram_read", addr, n))
            return bytes(data)
        if op == b"\xfb\x08":
            self.log.append(("jump", addr, int.from_bytes(cdb[6:8], "big")))
            self.state, self.session, self.counter = "loader", None, None
            return b"\xfb\x08" + bytes(14)
        self._fail()

    # ---- loader stage: scrambled command blocks, session crypto ----
    def _loader(self, p, data_out, data_in_len):
        op = p[:2]
        addr = int.from_bytes(p[2:6], "big")
        n = int.from_bytes(p[6:8], "big")
        if op == b"\xf5\x01":
            half = self.rng.randbytes(8)
            body = bytearray(self.rng.randbytes(256))
            body[0:2] = b"\xf5\x01"
            body[0x80:0x88] = half
            self.session = crypto.Session(p[2:10] + half)
            self.log.append(("handshake", 0, 0))
            return crypto.encode_plain_reply(bytes(body))
        if self.session is None:
            self._fail()
        if op == b"\xfc\x0a":
            self.log.append(("flash_id", 0, 0))
            return self._reply(b"\xfc\x0a" + bytes([self.flash_type, 0x42]) +
                               self.flash_id.to_bytes(3, "little"))
        if op == b"\xfc\x14":
            self.log.append(("buffer_size", 0, 0))
            return self._reply(b"\xfc\x14" + self.buffer_size.to_bytes(4, "big"))
        if op == b"\xfc\x85":
            d = self.session.decrypt(data_out)
            assert struct.unpack_from("<H", d)[0] == crypto.crc16(d[2:34]), "FC 85 crc"
            self.config = d[2:34]
            self.log.append(("config", 0, len(data_out)))
            return b""
        if op == b"\xfc\x86":
            self.log.append(("info", 0, data_in_len))
            return self.session.encrypt(b"\x3f\x5c\x00\x00" + bytes(self.flash[:data_in_len - 4]))
        if op == b"\xfd\x05":
            self.log.append(("read", addr, n))
            return self.session.encrypt(bytes(self.flash[addr:addr + n]), addr)
        if op in (b"\xfb\x01", b"\xfb\x00"):
            size = 0x1000 if op == b"\xfb\x01" else 0x10000
            assert addr % size == 0, f"unaligned erase {addr:#x}"
            assert addr + size <= KEY_MAC, f"erase reaches key_mac: {addr:#x}"
            self.flash[addr:addr + size] = b"\xff" * size
            self.log.append(("erase", addr, size))
            return self._reply(op + b"\x00")
        if op == b"\xfb\x04":
            assert len(data_out) == n, "FB 04 length mismatch"
            d = self.session.decrypt(data_out, addr) if n % 16 == 0 else data_out
            assert int.from_bytes(p[9:11], "big") == crypto.crc16(d), "FB 04 crc"
            assert addr + n <= KEY_MAC, f"write reaches key_mac: {addr:#x}"
            d = bytearray(d)
            if self.corrupt_write_at is not None and addr <= self.corrupt_write_at < addr + n:
                d[self.corrupt_write_at - addr] ^= 0x01
            for i, b in enumerate(d):
                self.flash[addr + i] &= b
            self.log.append(("write", addr, n))
            return b""
        if op == b"\xfc\x13":
            self.log.append(("crc", addr, n))
            return self._reply(b"\xfc\x13" + crypto.crc16(bytes(self.flash[addr:addr + n])).to_bytes(2, "big"))
        if op == b"\xfc\x0c":
            self.rebooted_with = addr
            self.log.append(("run_app", addr, 0))
            self.state = "gone"
            raise TransportError("device disconnected")
        self._fail()

    def ops(self, name):
        return [e for e in self.log if e[0] == name]

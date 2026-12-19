"""JieLi UBOOT vendor commands (16-byte SCSI CDBs; FB = write, FC = control, FD = read).

ROM stage (before the loader runs), plain CDBs, byte 15 random:
  FB 06 <addr BE32> <len BE16> 00 <crc16 LE>   write RAM          (data out)
  FD 07 <addr BE32> <len BE16>                 read RAM           (data in)
  FB 08 <addr BE32> <arg BE16>                 run loader         (16 bytes in, starts "fb 08")
Loader stage, scrambled CDBs (crypto.scramble_cdb), bytes 11..14 = command counter (BE32):
  F5 01 <nonce 8>                    handshake, 256 bytes in, decode_plain_reply
  FC 0A                              flash type and JEDEC ID
  FC 14                              transfer buffer size
  FC 85                              256 bytes out: crc16 LE + isd_config.ini[:32] + zeros
  FC 86                              512 bytes in: 4 bytes + flash header + file table
  FC 84                              16 bytes in; the W4 loader rejects it (sent anyway, as HiBy's tool does)
  FD 05 <addr> <len>                 read flash
  FB 01 <addr> / FB 00 <addr>        erase 4 KB sector / 64 KB block
  FB 04 <addr> <len> 00 <crc16 BE>   write flash (data out; ciphered unless len % 16)
  FC 13 <addr> <len>                 CRC16 of flash, reply "fc 13" + crc BE
  FC 0C <delay ms BE32>              run the application; the device disconnects
Replies to loader commands are session-ciphered (address 0); FD 05 data at the read address.
"""
import random
import struct

from . import crypto
from .transport import CommandFailed, TransportError

TIMEOUT = 5.0
ERASE_TIMEOUT = 15.0


class JlError(RuntimeError):
    pass


def _full(raw, n, what):
    if len(raw) != n:
        raise JlError(f"short reply to {what}: {len(raw)} of {n} bytes")
    return raw


class Device:
    def __init__(self, transport, rng=None):
        self.t = transport
        self.rng = rng or random.SystemRandom()
        self.session = None
        self.counter = None

    def inquiry(self):
        """Standard SCSI INQUIRY: (vendor, product), e.g. ("WL83", "UBOOT1.00")."""
        r = self.t.execute(bytes([0x12, 0, 0, 0, 36, 0]) + bytes(10), None, 36, TIMEOUT)
        return r[8:16].decode("ascii", "replace").strip(), r[16:32].decode("ascii", "replace").strip()

    # ---- ROM stage ----
    def _plain(self, body, data_out=None, data_in_len=0, timeout=TIMEOUT):
        cdb = bytearray(16)
        cdb[:len(body)] = body
        cdb[15] = self.rng.randrange(256)
        return self.t.execute(bytes(cdb), data_out, data_in_len, timeout)

    def ram_write(self, addr, data):
        self._plain(struct.pack(">2sIHx", b"\xfb\x06", addr, len(data)) + struct.pack("<H", crypto.crc16(data)),
                    data_out=data)

    def ram_read(self, addr, n):
        return _full(self._plain(struct.pack(">2sIH", b"\xfd\x07", addr, n), data_in_len=n), n, "fd 07")

    def jump(self, addr, arg):
        r = self._plain(struct.pack(">2sIH", b"\xfb\x08", addr, arg), data_in_len=16)
        if r[:2] != b"\xfb\x08":
            raise JlError(f"loader did not start (reply {r[:16].hex(' ')})")
        self.session, self.counter = None, None

    # ---- loader stage ----
    def _cmd(self, body, data_out=None, data_in_len=0, timeout=TIMEOUT):
        if self.counter is None:
            self.counter = self.rng.randrange(256)
        cdb = bytearray(15)
        cdb[:len(body)] = body
        cdb[11:15] = self.counter.to_bytes(4, "big")
        self.counter = (self.counter + 1) & 0xFFFFFFFF
        return self.t.execute(crypto.scramble_cdb(bytes(cdb)), data_out, data_in_len, timeout)

    def _need_session(self):
        if self.session is None:
            raise JlError("no session with the loader (handshake first)")

    def _query(self, op, body=b"", timeout=TIMEOUT):
        self._need_session()
        raw = _full(self._cmd(op + body, data_in_len=16, timeout=timeout), 16, op.hex(" "))
        r = self.session.decrypt(raw)
        if r[:2] != op:
            raise JlError(f"unexpected reply to {op.hex(' ')}: {r.hex(' ')}")
        return r

    def handshake(self):
        nonce = self.rng.randbytes(8)
        raw = _full(self._cmd(b"\xf5\x01" + nonce, data_in_len=256), 256, "f5 01")
        r = crypto.decode_plain_reply(raw)
        if r[:2] != b"\xf5\x01":
            raise JlError("loader handshake failed")
        self.session = crypto.Session.from_handshake(nonce, r)
        return self.session

    def flash_id(self):
        r = self._query(b"\xfc\x0a")
        return r[2], int.from_bytes(r[4:7], "little")

    def buffer_size(self):
        return int.from_bytes(self._query(b"\xfc\x14")[2:6], "big")

    def send_config(self, key32):
        self._need_session()
        if len(key32) != 32:
            raise ValueError("FC 85 carries 32 bytes")
        payload = struct.pack("<H", crypto.crc16(key32)) + key32
        self._cmd(b"\xfc\x85", data_out=self.session.encrypt(payload.ljust(256, b"\0")))

    def read_info(self):
        self._need_session()
        return self.session.decrypt(_full(self._cmd(b"\xfc\x86", data_in_len=512), 512, "fc 86"))

    def fc84(self):
        """Sent by HiBy's tool after FC 86; the W4 loader answers CHECK CONDITION (invalid field)."""
        self._need_session()
        try:
            self._cmd(b"\xfc\x84", data_in_len=16)
        except CommandFailed:
            pass

    def read_flash_raw(self, addr, n):
        """FD 05 without deciphering (verified only at address 0, where the IV address is 0)."""
        self._need_session()
        return _full(self._cmd(struct.pack(">2sIH", b"\xfd\x05", addr, n), data_in_len=n), n, "fd 05")

    def read_flash(self, addr, n):
        return self.session.decrypt(self.read_flash_raw(addr, n), addr)

    def erase(self, addr, size):
        op = {0x1000: b"\xfb\x01", 0x10000: b"\xfb\x00"}.get(size)
        if op is None:
            raise ValueError(f"erase size {size:#x} is not 4 KB or 64 KB")
        r = self._query(op, struct.pack(">I", addr), timeout=ERASE_TIMEOUT)
        if r[2] != 0:
            raise JlError(f"erase at {addr:#x} failed (status {r[2]})")

    def write(self, addr, data):
        self._need_session()
        out = self.session.encrypt(data, addr) if len(data) % 16 == 0 else data
        self._cmd(struct.pack(">2sIHxH", b"\xfb\x04", addr, len(data), crypto.crc16(data)), data_out=out)

    def crc(self, addr, n):
        return int.from_bytes(self._query(b"\xfc\x13", struct.pack(">IH", addr, n))[2:4], "big")

    def run_app(self, delay_ms=2000):
        """FC 0C: the device restarts into the new firmware without answering."""
        self._need_session()
        try:
            self._cmd(b"\xfc\x0c" + struct.pack(">I", delay_ms), data_in_len=16)
        except TransportError as e:
            if not e.delivered:
                raise

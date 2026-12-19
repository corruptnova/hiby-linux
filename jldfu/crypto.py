"""Checksums and ciphers of the JieLi UBOOT protocol (from jl_firmware_upgrade_x86.dll).

  crc16                 CRC-16/XMODEM (FUN_100e3ad0); binascii.crc_hqx is the same CRC
  crc8_maxim            CRC-8/Maxim, the scrambled-CDB checksum
  lfsr_xor              JieLi LFSR keystream (FUN_100e5420), also used by .ufw files and the loader
  scramble_cdb          loader-stage command blocks (FUN_1010b4b0)
  decode_plain_reply    reply decoding before a session exists (FUN_1010b420)
  Session               F5 01 session keys (FUN_1010b870), per-address IVs (FUN_1010b760),
                        payload/reply cipher (FUN_1010b170)

The session cipher is obfuscation for interoperability, not secrecy: the key comes from a master
key in the vendor DLL plus values both sides exchange in the clear.
"""
import binascii
import importlib


def _load_aes(import_module=importlib.import_module):
    """PyCryptodome's AES module. It is "Crypto" when installed by pip as pycryptodome or on Arch,
    and "Cryptodome" for Debian/Ubuntu's python3-pycryptodome and pip's pycryptodomex."""
    for name in ("Crypto.Cipher.AES", "Cryptodome.Cipher.AES"):
        try:
            return import_module(name)
        except ImportError:
            continue
    return None


AES = _load_aes()

MASTER_KEY = b"jielikeji2010ipo"
IV_SALT = 0x20201124
SESSION_LFSR_KEY = 0x1124
SESSION_LFSR_ADDR = 0x2020


def crc16(data, crc=0):
    return binascii.crc_hqx(data, crc)


def crc8_maxim(data):
    c = 0
    for x in data:
        c ^= x
        for _ in range(8):
            c = (c >> 1) ^ 0x8C if c & 1 else c >> 1
    return c


_KEYSTREAM = {}


def _keystream(key, n):
    """n bytes of the LFSR keystream for a 16-bit key (cached for the 16-byte case)."""
    if n == 16:
        ks = _KEYSTREAM.get(key)
        if ks is not None:
            return ks
    out = bytearray(n)
    k = key
    for i in range(n):
        out[i] = k & 0xFF
        k = ((k << 1) ^ 0x1021) & 0xFFFF if k & 0x8000 else (k << 1) & 0xFFFF
    out = bytes(out)
    if n == 16:
        _KEYSTREAM[key] = out
    return out


def _xor(a, b):
    if len(a) != len(b):
        raise ValueError(f"xor of {len(a)} and {len(b)} bytes")
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


def lfsr_xor(data, key, addr=0):
    """XOR data with the JieLi LFSR keystream; the key is tweaked by addr >> 2."""
    key = (key ^ (addr >> 2)) & 0xFFFF
    if not data:
        return b""
    return _xor(data, _keystream(key, len(data)))


def _cdb_key(chk):
    return (chk << 8) | (~chk & 0xFF)


def scramble_cdb(plain):
    """Loader-stage CDB: byte 15 = CRC-8/Maxim of bytes 0..14, bytes 1..14 XOR'd with the LFSR."""
    body = bytes(plain[:15])
    if len(body) != 15:
        raise ValueError("a command block needs 15 bytes before the checksum")
    chk = crc8_maxim(body)
    return body[:1] + lfsr_xor(body[1:], _cdb_key(chk)) + bytes([chk])


def unscramble_cdb(raw):
    if len(raw) != 16:
        raise ValueError("command blocks are 16 bytes")
    chk = raw[15]
    plain = raw[:1] + lfsr_xor(raw[1:15], _cdb_key(chk)) + raw[15:]
    if crc8_maxim(plain[:15]) != chk:
        raise ValueError("command block checksum mismatch")
    return plain


def decode_plain_reply(buf):
    """Reply without a session: all but the last byte XOR'd with an LFSR keyed by the last byte."""
    if not buf:
        raise ValueError("empty reply")
    return lfsr_xor(buf[:-1], _cdb_key(buf[-1])) + buf[-1:]


encode_plain_reply = decode_plain_reply      # the XOR is its own inverse; the key byte stays clear


def block_ivs(addr, nblocks):
    """Concatenated 16-byte IVs for consecutive blocks starting at addr (CRC-16 chain)."""
    out = bytearray()
    for i in range(nblocks):
        v = (addr + 16 * i) & 0xFFFFFFFF
        for _ in range(4):
            c = binascii.crc_hqx(v.to_bytes(4, "little"), 0)
            v = ((c << 16) | c) ^ IV_SALT
            out += v.to_bytes(4, "little")
    return bytes(out)


class Session:
    """Keys agreed in the F5 01 handshake. Each 16-byte block at address A is ciphered on its own:
    AES-128-ECB(key, block XOR LFSR(crc_key, A) XOR IV(A)). The DLL does this as a one-block CBC
    with IV(A); nothing chains from one block to the next, so it is not CBC over the whole buffer."""

    def __init__(self, seed):
        if AES is None:
            raise RuntimeError("pycryptodome is required (Arch: python-pycryptodome, "
                               "Debian/Ubuntu: python3-pycryptodome, pip: pycryptodome)")
        if len(seed) != 16:
            raise ValueError("session seed is 16 bytes")
        self.seed = bytes(seed)
        self.crc_key = crc16(self.seed)
        k = AES.new(MASTER_KEY, AES.MODE_ECB).encrypt(self.seed)
        self.key = lfsr_xor(k, SESSION_LFSR_KEY, SESSION_LFSR_ADDR)
        self._ecb = AES.new(self.key, AES.MODE_ECB)

    @classmethod
    def from_handshake(cls, host_nonce, reply):
        """seed = 8-byte host nonce (F5 01 cdb[2:10]) + reply[0x80:0x88]. reply must already be
        decoded with decode_plain_reply, not the raw bytes from the device."""
        if len(host_nonce) != 8:
            raise ValueError(f"host nonce is {len(host_nonce)} bytes, expected 8")
        if len(reply) < 0x88:
            raise ValueError(f"handshake reply is {len(reply)} bytes, expected at least 0x88")
        return cls(bytes(host_nonce) + bytes(reply[0x80:0x88]))

    def _lfsr(self, addr, nblocks):
        return b"".join(_keystream((self.crc_key ^ ((addr + 16 * i) >> 2)) & 0xFFFF, 16)
                        for i in range(nblocks))

    @staticmethod
    def _check(data):
        if len(data) % 16:
            raise ValueError("session cipher works on whole 16-byte blocks")
        return len(data) // 16

    def encrypt(self, data, addr=0):
        n = self._check(data)
        if not n:
            return b""
        x = _xor(_xor(data, self._lfsr(addr, n)), block_ivs(addr, n))
        return self._ecb.encrypt(x)

    def decrypt(self, data, addr=0):
        n = self._check(data)
        if not n:
            return b""
        x = _xor(self._ecb.decrypt(bytes(data)), block_ivs(addr, n))
        return _xor(x, self._lfsr(addr, n))

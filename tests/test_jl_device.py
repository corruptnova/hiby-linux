import struct
import unittest

from jldfu import crypto, device
from jldfu.transport import TransportError
from tests.fake_jl import FakeJl
from tests.test_jl_crypto import F5_REPLY_RAW, HOST_NONCE, SEED, SESSION_KEY


class ScriptedRng:
    def __init__(self, nonce=HOST_NONCE, counter=0x7F, byte=0x42):
        self.nonce, self.counter, self.byte = nonce, counter, byte

    def randbytes(self, n):
        assert n == len(self.nonce)
        return self.nonce

    def randrange(self, *a):
        return self.counter if a == (256,) else self.byte


class Recorder:
    """Records commands; replies from a queue (or zeros of the requested length)."""

    def __init__(self, replies=()):
        self.calls, self.replies = [], list(replies)

    def execute(self, cdb, data_out=None, data_in_len=0, timeout=None):
        self.calls.append((bytes(cdb), data_out, data_in_len))
        if self.replies:
            r = self.replies.pop(0)
            if isinstance(r, Exception):
                raise r
            return r
        return bytes(data_in_len)


def plain(call):
    return crypto.unscramble_cdb(call[0])


class RomStage(unittest.TestCase):
    def test_ram_write_cdb(self):
        t = Recorder()
        block = bytes(range(256)) * 2
        device.Device(t, ScriptedRng()).ram_write(0x103200, block)
        cdb, data, _ = t.calls[0]
        self.assertEqual(cdb[:11], bytes.fromhex("fb06001032000200") + b"\0" + struct.pack("<H", crypto.crc16(block)))
        self.assertEqual(cdb[11:15], bytes(4))
        self.assertEqual(data, block)

    def test_ram_read(self):
        t = Recorder([b"x" * 512])
        self.assertEqual(device.Device(t, ScriptedRng()).ram_read(0x103000, 512), b"x" * 512)
        self.assertEqual(t.calls[0][0][:8], bytes.fromhex("fd07001030000200"))
        self.assertEqual(t.calls[0][2], 512)

    def test_jump(self):
        t = Recorder([b"\xfb\x08" + bytes(14)])
        device.Device(t, ScriptedRng()).jump(0x103000, 1)
        self.assertEqual(t.calls[0][0][:8], bytes.fromhex("fb08001030000001"))

    def test_jump_rejected(self):
        t = Recorder([bytes(16)])
        with self.assertRaises(device.JlError):
            device.Device(t, ScriptedRng()).jump(0x103000, 1)


class LoaderStage(unittest.TestCase):
    def test_handshake_derives_recorded_session(self):
        t = Recorder([F5_REPLY_RAW])
        d = device.Device(t, ScriptedRng())
        d.handshake()
        self.assertEqual(d.session.key, SESSION_KEY)
        p = plain(t.calls[0])
        self.assertEqual(p[:10], b"\xf5\x01" + HOST_NONCE)
        self.assertEqual(p[11:15], bytes.fromhex("0000007f"))
        self.assertEqual(t.calls[0][2], 256)

    def test_handshake_rejects_garbage(self):
        with self.assertRaises(device.JlError):
            device.Device(Recorder([bytes(256)]), ScriptedRng()).handshake()

    def _dev(self, replies):
        t = Recorder(replies)
        d = device.Device(t, ScriptedRng(counter=0x80))
        d.session = crypto.Session(SEED)
        return d, t

    def test_flash_id_from_recorded_reply(self):
        d, t = self._dev([bytes.fromhex("20b867e45b29cb099249f9b835e6d502")])
        self.assertEqual(d.flash_id(), (3, 0xEF4018))
        self.assertEqual(plain(t.calls[0]), bytes.fromhex("fc0a00000000000000000000000080a7"))

    def test_counter_increments(self):
        d, t = self._dev([])
        d.session = None
        d.counter = 0x80
        sess = crypto.Session(SEED)
        d.session = sess
        t.replies = [sess.encrypt(b"\xfc\x13\x12\x34".ljust(16, b"\0")),
                     sess.encrypt(b"\xfc\x13\x56\x78".ljust(16, b"\0"))]
        self.assertEqual(d.crc(0x5000, 0x1000), 0x1234)
        self.assertEqual(d.crc(0x6000, 0x1000), 0x5678)
        self.assertEqual([plain(c)[11:15].hex() for c in t.calls], ["00000080", "00000081"])
        self.assertEqual(plain(t.calls[0])[:11], bytes.fromhex("fc130000500010000000 00".replace(" ", "")))

    def test_reply_echo_is_checked(self):
        sess = crypto.Session(SEED)
        d, t = self._dev([sess.encrypt(b"\xfc\x0a".ljust(16, b"\0"))])
        with self.assertRaisesRegex(device.JlError, "fc 13"):
            d.crc(0, 16)

    def test_erase_status(self):
        sess = crypto.Session(SEED)
        d, t = self._dev([sess.encrypt(b"\xfb\x01\x00".ljust(16, b"\0")),
                          sess.encrypt(b"\xfb\x00\x05".ljust(16, b"\0"))])
        d.erase(0x5000, 0x1000)
        self.assertEqual(plain(t.calls[0])[:6], bytes.fromhex("fb0100005000"))
        with self.assertRaisesRegex(device.JlError, "erase"):
            d.erase(0x10000, 0x10000)
        self.assertEqual(plain(t.calls[1])[:6], bytes.fromhex("fb0000010000"))

    def test_erase_size(self):
        d, t = self._dev([])
        with self.assertRaises(ValueError):
            d.erase(0, 0x2000)

    def test_write_marker_goes_plain(self):
        marker = bytes.fromhex("051125200670ffffffffffff000000000010000041433739324e5f57345f4359414e0000"
                               "ffffffffffffffffffffff00ffffffffffffffffffffffffffffffffffffffffffffff"
                               "ffffffffff")
        d, t = self._dev([])
        d.counter = 0x8A
        d.write(0x5080, marker)
        cdb, data, _ = t.calls[0]
        self.assertEqual(crypto.unscramble_cdb(cdb), bytes.fromhex("fb0400005080004c0095110000008a76"))
        self.assertEqual(data, marker)

    def test_write_encrypts_whole_blocks_at_address(self):
        d, t = self._dev([])
        payload = bytes.fromhex("a23355f9a8c9aedece714cf4134b3e6e4dd6001b542dc87608e7086921868d96")
        d.write(0x6000, payload)
        self.assertEqual(t.calls[0][1], bytes.fromhex(
            "9ab8f7c453914a5237a55e897db969b513e212d2e4f707b2995a8221536a20ff"))
        self.assertEqual(plain(t.calls[0])[6:11], b"\x00\x20\x00" + crypto.crc16(payload).to_bytes(2, "big"))

    def test_run_app_tolerates_disconnect(self):
        d, t = self._dev([TransportError("gone")])
        d.run_app(2000)
        self.assertEqual(plain(t.calls[0])[:6], bytes.fromhex("fc0c000007d0"))
        self.assertEqual(t.calls[0][2], 16)

    def test_fc84_rejection_is_tolerated(self):
        from jldfu.transport import CommandFailed
        d, t = self._dev([CommandFailed(1, bytes.fromhex("700005000000000a000000002400"))])
        d.counter = 0x86
        d.fc84()
        self.assertEqual(crypto.unscramble_cdb(t.calls[0][0]), bytes.fromhex("fc840000000000000000000000008634"))
        self.assertEqual(t.calls[0][2], 16)

    def test_commands_need_a_session(self):
        with self.assertRaisesRegex(device.JlError, "session"):
            device.Device(Recorder(), ScriptedRng()).flash_id()


class AgainstFakeLoader(unittest.TestCase):
    def test_roundtrip(self):
        fake = FakeJl(state="loader")
        d = device.Device(fake)
        d.handshake()
        self.assertEqual(d.flash_id(), (3, 0xEF4018))
        self.assertEqual(d.buffer_size(), 0x8000)
        d.erase(0x20000, 0x1000)
        d.write(0x20000, bytes(range(256)) * 4)
        d.write(0x20400, b"odd length!")
        self.assertEqual(d.crc(0x20000, 0x40B), crypto.crc16(bytes(range(256)) * 4 + b"odd length!"))
        self.assertEqual(d.read_flash(0x20000, 0x400), bytes(range(256)) * 4)
        d.send_config(b"k" * 32)
        self.assertEqual(fake.config, b"k" * 32)
        self.assertEqual(d.read_info()[4 + 0x10:4 + 0x1B], b"AC792N_TEST")



class ShortReplies(unittest.TestCase):
    """A reply shorter than requested must be a JlError, never a crash in the cipher code."""

    def _dev(self, replies):
        t = Recorder(replies)
        d = device.Device(t, ScriptedRng(counter=0x80))
        d.session = crypto.Session(SEED)
        return d

    def test_short_query_reply(self):
        with self.assertRaisesRegex(device.JlError, "5 of 16"):
            self._dev([b"\x00" * 5]).crc(0, 0x1000)

    def test_empty_handshake_reply(self):
        d = device.Device(Recorder([b""]), ScriptedRng())
        with self.assertRaisesRegex(device.JlError, "0 of 256"):
            d.handshake()

    def test_short_flash_read(self):
        with self.assertRaisesRegex(device.JlError, "100 of 16384"):
            self._dev([b"\x00" * 100]).read_flash(0, 0x4000)

    def test_short_info_reply(self):
        with self.assertRaisesRegex(device.JlError, "of 512"):
            self._dev([b"\x00" * 500]).read_info()

    def test_short_ram_read(self):
        d = device.Device(Recorder([b"x" * 100]), ScriptedRng())
        with self.assertRaisesRegex(device.JlError, "100 of 512"):
            d.ram_read(0x103000, 512)


class RunApp(unittest.TestCase):
    def test_undelivered_restart_command_is_reported(self):
        t = Recorder([TransportError("pipe stalled", delivered=False)])
        d = device.Device(t, ScriptedRng())
        d.session = crypto.Session(SEED)
        with self.assertRaises(TransportError):
            d.run_app(2000)


if __name__ == "__main__":
    unittest.main()

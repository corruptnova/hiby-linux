"""JieLi UBOOT crypto, checked against bytes recorded from the official HiBy tool flashing a W4 CYAN."""
import unittest

from jldfu import crypto

# Upgrade session of captures/w4-cyan-dac-1.30-upgrade.pcap (device 10, third F5 01 handshake).
F5_REPLY_RAW = bytes.fromhex(
    "28bbbceedcb8c78e1c1913266dda952ae3c61aa2655c9932f272e47ffe4b216350812367efdebc59059caeeb40376e6b"
    "6154a8c68cafc4a9e55c9913266d6d4c98872fe9441e8b37d9e1755dba74e8d081b5ddba747efc6edc2e5cb8afc827f9"
    "f2c51c38e6cc0e3dcdbbe0568d8c3991b4fe6a6350a0d6acefde0b162c5826da52a4ff68d017b8e60a82b3d115bccfbf"
    "5fbeead4a8afe9441e1d1b8123675826fbd78f1eaae35017810225fd6cd8070e3d7a62e5ca02b3d13449b3478e1c38e6"
    "cc2fc8062ded6dfb41149f891224de7e4b96bae273e6edda03062dedda22d2a4fffea871558b8021d4a850364dbb767a"
    "f45f28c68c2b77cf2973e67b60e15422")
HOST_NONCE = bytes.fromhex("02cedf7f9429e182")
SEED = bytes.fromhex("02cedf7f9429e182b56a6371e2735115")
SESSION_KEY = bytes.fromhex("db94771c74a1e649cf73f88f472ebdb1")
MARKER = bytes.fromhex(
    "051125200670ffffffffffff000000000010000041433739324e5f57345f4359414e0000ffffffffffffffffffffff00"
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff")


class Crc(unittest.TestCase):
    def test_crc16_is_xmodem(self):
        self.assertEqual(crypto.crc16(b"123456789"), 0x31C3)

    def test_crc16_of_blank_sector_matches_device_reply(self):
        self.assertEqual(crypto.crc16(b"\xff" * 0x1000), 0xE03E)

    def test_crc16_of_marker_matches_cdb_field(self):
        self.assertEqual(crypto.crc16(MARKER), 0x9511)

    def test_crc8_maxim(self):
        self.assertEqual(crypto.crc8_maxim(b"123456789"), 0xA1)


class Lfsr(unittest.TestCase):
    def test_keystream_ffff_reveals_jlfv_magic(self):
        self.assertEqual(crypto.lfsr_xor(bytes.fromhex("b593d949"), 0xFFFF), b"JLFV")

    def test_address_tweak(self):
        data = bytes(range(40))
        self.assertEqual(crypto.lfsr_xor(data, 0x1234, 0x6000),
                         crypto.lfsr_xor(data, 0x1234 ^ (0x6000 >> 2)))

    def test_is_an_involution(self):
        data = bytes(range(100))
        self.assertEqual(crypto.lfsr_xor(crypto.lfsr_xor(data, 0xF181), 0xF181), data)


class Cdb(unittest.TestCase):
    RAW = bytes.fromhex("fcc39e3c5e43264cb953872f7fd77a30")
    PLAIN = bytes.fromhex("fc0c000007d00000000000000008c430")

    def test_scramble_matches_recorded_run_app_command(self):
        self.assertEqual(crypto.scramble_cdb(self.PLAIN[:15]), self.RAW)

    def test_unscramble(self):
        self.assertEqual(crypto.unscramble_cdb(self.RAW), self.PLAIN)

    def test_unscramble_rejects_bad_checksum(self):
        bad = bytearray(self.RAW)
        bad[5] ^= 1
        with self.assertRaises(ValueError):
            crypto.unscramble_cdb(bytes(bad))

    def test_second_vector(self):
        self.assertEqual(crypto.scramble_cdb(bytes.fromhex("fc1300e080008000000000000008c2")),
                         bytes.fromhex("fc8a32a52b562c58b060e1c28421b166"))


class PlainReply(unittest.TestCase):
    def test_handshake_reply_decodes(self):
        r = crypto.decode_plain_reply(F5_REPLY_RAW)
        self.assertEqual(r[:2], b"\xf5\x01")
        self.assertEqual(r[0x80:0x88], SEED[8:])

    def test_encode_is_inverse(self):
        r = crypto.decode_plain_reply(F5_REPLY_RAW)
        self.assertEqual(crypto.encode_plain_reply(r), F5_REPLY_RAW)


class SessionCrypto(unittest.TestCase):
    def setUp(self):
        self.s = crypto.Session(SEED)

    def test_keys_from_seed(self):
        self.assertEqual(self.s.key, SESSION_KEY)
        self.assertEqual(self.s.crc_key, 0xB52A)

    def test_from_handshake(self):
        s = crypto.Session.from_handshake(HOST_NONCE, crypto.decode_plain_reply(F5_REPLY_RAW))
        self.assertEqual(s.key, SESSION_KEY)

    def test_decrypt_flash_id_reply(self):
        self.assertEqual(self.s.decrypt(bytes.fromhex("20b867e45b29cb099249f9b835e6d502")),
                         bytes.fromhex("fc0a03981840ef00cd9a34df091224ff"))

    def test_decrypt_crc_reply(self):
        self.assertEqual(self.s.decrypt(bytes.fromhex("3293b87e591cde323424d43407d947ff"))[:4],
                         bytes.fromhex("fc139511"))

    def test_decrypt_flash_payload_uses_address(self):
        raw = bytes.fromhex("9ab8f7c453914a5237a55e897db969b513e212d2e4f707b2995a8221536a20ff")
        self.assertEqual(self.s.decrypt(raw, 0x6000),
                         bytes.fromhex("a23355f9a8c9aedece714cf4134b3e6e4dd6001b542dc87608e7086921868d96"))

    def test_encrypt_is_inverse(self):
        data = bytes(range(256)) * 3
        self.assertEqual(self.s.decrypt(self.s.encrypt(data, 0x5020), 0x5020), data)
        raw = bytes.fromhex("9ab8f7c453914a5237a55e897db969b513e212d2e4f707b2995a8221536a20ff")
        self.assertEqual(self.s.encrypt(self.s.decrypt(raw, 0x6000), 0x6000), raw)

    def test_rejects_partial_blocks(self):
        with self.assertRaises(ValueError):
            self.s.encrypt(b"\x00" * 20)



class ReviewFixes(unittest.TestCase):
    def test_aes_found_under_cryptodome_name(self):
        # Debian/Ubuntu python3-pycryptodome and pip pycryptodomex install as "Cryptodome"
        sentinel = object()

        def importer(name):
            if name.startswith("Crypto."):
                raise ImportError(name)
            return sentinel if name == "Cryptodome.Cipher.AES" else None
        self.assertIs(crypto._load_aes(importer), sentinel)

    def test_aes_missing_everywhere(self):
        def importer(name):
            raise ImportError(name)
        self.assertIsNone(crypto._load_aes(importer))

    def test_from_handshake_names_the_bad_input(self):
        reply = crypto.decode_plain_reply(F5_REPLY_RAW)
        with self.assertRaisesRegex(ValueError, "nonce"):
            crypto.Session.from_handshake(HOST_NONCE[:7], reply)
        with self.assertRaisesRegex(ValueError, "reply"):
            crypto.Session.from_handshake(HOST_NONCE, reply[:0x84])

    def test_xor_refuses_mismatched_lengths(self):
        with self.assertRaises(ValueError):
            crypto._xor(bytes(16), bytes(8))


if __name__ == "__main__":
    unittest.main()

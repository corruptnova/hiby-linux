import unittest

from jldfu import ufw
from tests import jl_samples as S


class SyntheticUfw(unittest.TestCase):
    def setUp(self):
        self.logo = bytes(range(256)) * 20
        self.image = S.build_image(product="AC792N_TEST")
        self.data = S.build_ufw(image=self.image, resources=[("LOGOPACKRES", 0x10000, 0x8000, self.logo)],
                                extra=[(0xFB, "version.ver", b"1.0.0")])

    def test_parses_chip_records_and_image(self):
        f = ufw.parse_ufw(self.data)
        self.assertEqual(f.chip, "AC792N")
        self.assertEqual(f.image, self.image)
        self.assertEqual(f.product_id, "AC792N_TEST")
        self.assertEqual([r.filename for r in f.records], ["flash.bin", "LOGOPACKRES", "version.ver", "tail.bin"])

    def test_resources_are_decrypted_and_placed(self):
        f = ufw.parse_ufw(self.data)
        (res,) = f.resources
        self.assertEqual((res.name, res.flash_addr, res.region_size), ("LOGOPACKRES", 0x10000, 0x8000))
        self.assertEqual(res.data, self.logo)
        self.assertTrue(res.encrypted)

    def test_image_file_table(self):
        f = ufw.parse_ufw(self.data)
        self.assertEqual(f.image_files["app_dir_head"].addr, 0x5000)
        self.assertEqual(f.image_files["key_mac"].addr, 0xFFF000)
        self.assertEqual(f.isd_config, self.image[0x1000:0x1000 + 0x2D3])

    def test_header_checksum(self):
        bad = bytearray(self.data)
        bad[0x20] ^= 0x55
        with self.assertRaisesRegex(ufw.UfwError, "header"):
            ufw.parse_ufw(bytes(bad))

    def test_record_checksum(self):
        bad = bytearray(self.data)
        bad[0x400 + 0x3000] ^= 0x01        # inside the image
        with self.assertRaisesRegex(ufw.UfwError, "flash.bin"):
            ufw.parse_ufw(bytes(bad))

    def test_truncated(self):
        with self.assertRaisesRegex(ufw.UfwError, "size"):
            ufw.parse_ufw(self.data[:-10])

    def test_not_a_ufw(self):
        with self.assertRaises(ufw.UfwError):
            ufw.parse_ufw(b"\0" * 0x1000)

    def test_unknown_record_type_is_refused(self):
        data = S.build_ufw(image=self.image, extra=[(0x77, "mystery.bin", b"x" * 16)])
        with self.assertRaisesRegex(ufw.UfwError, "0x77"):
            ufw.parse_ufw(data)

    def test_missing_image_files_refused(self):
        img = bytearray(self.image)
        img[0x60:0x80] = b"\x01" * 32               # wipe 'app_dir_head' entry and end the table
        with self.assertRaisesRegex(ufw.UfwError, "app_dir_head"):
            ufw.parse_ufw(S.build_ufw(image=bytes(img)))


@unittest.skipUnless(S.have(S.CYAN_UFW), "W4 CYAN V1.30 firmware not found")
class RealCyanUfw(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f = ufw.parse_ufw(S.read(S.CYAN_UFW))

    def test_identity(self):
        self.assertEqual(self.f.chip, "AC792N")
        self.assertEqual(self.f.product_id, "AC792N_W4_CYAN")
        self.assertEqual(len(self.f.image), 0x34D000)
        self.assertEqual(len(self.f.records), 12)

    def test_resource_packs(self):
        got = [(r.name, r.flash_addr, len(r.data)) for r in self.f.resources]
        self.assertEqual(got, [("LOGOPACKRES", 0xDCD000, 0xB5E0), ("UIPACKRES", 0xDFF000, 0x18D90)])

    def test_isd_config_and_layout(self):
        self.assertEqual(len(self.f.isd_config), 0x2D3)
        self.assertEqual(self.f.image_files["isd_config.ini"].addr, 0x4630)
        self.assertEqual(self.f.image_files["app_dir_head"].addr, 0x5000)
        self.assertEqual(self.f.image_files["key_mac"].addr, 0xFFF000)


@unittest.skipUnless(S.have(S.STD_UFW), "W4 standard V1.30 firmware not found")
class RealStandardUfw(unittest.TestCase):
    def test_product_id_differs_from_cyan(self):
        f = ufw.parse_ufw(S.read(S.STD_UFW))
        self.assertEqual(f.product_id, "AC792N_STORY")
        self.assertEqual(f.chip, "AC792N")



class IsdConfigSize(unittest.TestCase):
    def test_isd_config_shorter_than_32_bytes_refused(self):
        img = S.build_image(product="AC792N_TEST", isd_len=16)
        with self.assertRaisesRegex(ufw.UfwError, "isd_config"):
            ufw.parse_ufw(S.build_ufw(image=img))


if __name__ == "__main__":
    unittest.main()

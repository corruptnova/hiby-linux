import hashlib
from unittest import mock
import unittest

from jldfu import loader
from tests import jl_samples as S


class Jlfv(unittest.TestCase):
    def test_decodes_container(self):
        data = bytes(range(256)) * 8
        got = loader.decode_loader_resource(S.build_jlfv(data, b"loader-$-@20990101-$test"))
        self.assertEqual(got.data, data)
        self.assertEqual(got.version, "loader-$-@20990101-$test")

    def test_rejects_damaged_data(self):
        blob = bytearray(S.build_jlfv(bytes(range(256)) * 8))
        blob[0x100] ^= 1
        with self.assertRaisesRegex(loader.LoaderError, "CRC"):
            loader.decode_loader_resource(bytes(blob))

    def test_rejects_non_jlfv(self):
        with self.assertRaisesRegex(loader.LoaderError, "JLFV"):
            loader.decode_loader_resource(b"\0" * 0x200)


class PeResources(unittest.TestCase):
    def test_finds_named_type_and_numeric_id(self):
        pe = S.build_pe_with_resource("LOADER", 0x7A, b"payload!")
        self.assertEqual(loader.pe_resource(pe, "LOADER", 0x7A), b"payload!")

    def test_missing_resource(self):
        pe = S.build_pe_with_resource("LOADER", 0x7A, b"payload!")
        with self.assertRaises(loader.LoaderError):
            loader.pe_resource(pe, "LOADER", 0x7B)

    def test_not_a_pe(self):
        with self.assertRaises(loader.LoaderError):
            loader.pe_resource(b"hello", "LOADER", 1)


class Upload(unittest.TestCase):
    def test_upload_is_loader_plus_isd_config_padded_to_512(self):
        blob = loader.upload_image(b"L" * 0x7800, b"I" * 0x2D3)
        self.assertEqual(len(blob), 0x7C00)
        self.assertEqual(blob[:0x7800], b"L" * 0x7800)
        self.assertEqual(blob[0x7800:0x7800 + 0x2D3], b"I" * 0x2D3)
        self.assertEqual(set(blob[0x7800 + 0x2D3:]), {0})


class ForChip(unittest.TestCase):
    def test_unknown_chip(self):
        pe = S.build_pe_with_resource("LOADER", 0x7A, S.build_jlfv(b"x" * 512))
        with self.assertRaisesRegex(loader.LoaderError, "BR99"):
            loader.loader_for_chip(pe, "BR99")

    def test_unpinned_loader_refused_by_default(self):
        pe = S.build_pe_with_resource("LOADER", 0x7A, S.build_jlfv(b"x" * 512))
        with self.assertRaisesRegex(loader.LoaderError, "not the one"):
            loader.loader_for_chip(pe, "AC792N")
        sha = loader.Loader(b"x" * 512, "").sha256
        with mock.patch.dict(loader.KNOWN_LOADERS, {sha: "test"}):
            self.assertEqual(loader.loader_for_chip(pe, "AC792N").data, b"x" * 512)

    def test_no_way_to_bypass_the_pin(self):
        pe = S.build_pe_with_resource("LOADER", 0x7A, S.build_jlfv(b"x" * 512))
        with self.assertRaises(TypeError):
            loader.loader_for_chip(pe, "AC792N", allow_unknown=True)


@unittest.skipUnless(S.have(S.DLL), "HiBy jl_firmware_upgrade_x86.dll not found")
class RealDll(unittest.TestCase):
    def test_wl83_loader(self):
        got = loader.loader_for_chip(S.read(S.DLL), "AC792N")
        self.assertEqual(len(got.data), 0x7800)
        self.assertEqual(got.version, "loader-$-@20251202-$7033eef")
        self.assertIn(hashlib.sha256(got.data).hexdigest(), loader.KNOWN_LOADERS)



class LoaderFiles(unittest.TestCase):
    """Loaders given as files, e.g. wl83loader.bin from JieLi's SDK (a bare JLFV container)."""

    def test_bare_container(self):
        data = bytes(range(256)) * 8
        got = loader.decode_loader_file(S.build_jlfv(data, b"loader-$-@20990101-$sdk", outer=False))
        self.assertEqual((got.data, got.version), (data, "loader-$-@20990101-$sdk"))

    def test_dll_resource_form_also_accepted(self):
        data = bytes(range(256)) * 8
        self.assertEqual(loader.decode_loader_file(S.build_jlfv(data)).data, data)

    def test_unknown_loader_file_refused(self):
        with self.assertRaisesRegex(loader.LoaderError, "not one this tool knows"):
            loader.experimental_loader(S.build_jlfv(b"z" * 512, outer=False))

    def test_pinned_experimental_loader_accepted(self):
        blob = S.build_jlfv(b"z" * 512, outer=False)
        sha = loader.decode_loader_file(blob).sha256
        with mock.patch.dict(loader.EXPERIMENTAL_LOADERS, {sha: "test"}):
            self.assertEqual(loader.experimental_loader(blob).data, b"z" * 512)

    def test_upload_must_fit_loader_ram(self):
        with self.assertRaisesRegex(loader.LoaderError, "RAM"):
            loader.upload_image(b"L" * loader.MAX_UPLOAD, b"I" * 0x2D3)


@unittest.skipUnless(S.have(S.SDK_LOADER), "wl83loader.bin from JieLi's AC792N SDK not found")
class RealSdkLoader(unittest.TestCase):
    def test_sdk_loader_is_pinned_as_experimental(self):
        got = loader.experimental_loader(S.read(S.SDK_LOADER))
        self.assertEqual(got.version, "loader-$-@20260402-$6d2be1e")
        self.assertEqual(len(got.data), 0x8C00)
        self.assertIn(got.sha256, loader.EXPERIMENTAL_LOADERS)
        self.assertNotIn(got.sha256, loader.KNOWN_LOADERS)


class Robustness(unittest.TestCase):
    def test_truncated_bare_container_is_a_loader_error(self):
        blob = S.build_jlfv(b"x" * 512, outer=False)
        for n in (8, 20, 40, 70):
            with self.subTest(n=n), self.assertRaises(loader.LoaderError):
                loader.decode_loader_file(blob[:n])

    def test_too_many_entries_refused(self):
        from jldfu.crypto import lfsr_xor
        blob = bytearray(S.build_jlfv(b"x" * 512, outer=False))
        hdr = bytearray(lfsr_xor(bytes(blob[:32]), 0xFFFF))
        hdr[12:16] = (17).to_bytes(4, "little")
        blob[:32] = lfsr_xor(bytes(hdr), 0xFFFF)
        with self.assertRaisesRegex(loader.LoaderError, "17"):
            loader.decode_loader_file(bytes(blob))

    def test_resource_past_end_of_dll(self):
        pe = bytearray(S.build_pe_with_resource("LOADER", 0x7A, b"payload!"))
        pe[0x200 + 0x48 + 4:0x200 + 0x48 + 8] = (0x100000).to_bytes(4, "little")   # data entry size
        with self.assertRaisesRegex(loader.LoaderError, "past the end"):
            loader.pe_resource(bytes(pe), "LOADER", 0x7A)


if __name__ == "__main__":
    unittest.main()

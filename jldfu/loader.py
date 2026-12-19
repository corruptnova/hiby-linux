"""The RAM loader that the UBOOT ROM runs during an update, taken from HiBy's own DLL.

jl_firmware_upgrade_x86.dll keeps one loader per chip family as resource type "LOADER". A resource
is XOR'd per 32-byte chunk with the LFSR key 0x7117 ^ ((0x7117 + offset) >> 2); inside is a JLFV
container: a 32-byte header and 32-byte entries (each XOR'd with key 0xFFFF): u16 type, u16 CRC16,
u32 offset, u32 length, u32 flags, char name[16]. Entry "data" is the loader code, "version" its
version string. The update uploads the loader followed by the firmware's isd_config.ini.

The loader is not shipped with this tool; it is read from the user's copy of HiBy USB DFU Tool.
"""
import hashlib
import struct
from dataclasses import dataclass

from .crypto import crc16, lfsr_xor

# chip name in the .ufw header -> (JieLi family code, LOADER resource id in the DLL)
CHIP_LOADERS = {"AC792N": ("wl83", 0x7A)}
# Loaders this tool will flash with: sha256 of the decoded 'data' entry -> version and source.
# To add one (for example after a new HiBy USB DFU Tool release rebuilds it):
#   1. record a USB capture of HiBy's own tool updating a real device (capture_usb.sh),
#   2. confirm the RAM blocks it uploads (FB 06) equal the decoded 'data' entry plus isd_config.ini,
#   3. make the replay test (tests/test_jl_oracle.py) pass against that capture,
#   4. only then add the hash here with the loader version and the tool version it came from.
KNOWN_LOADERS = {
    "2c07e0d624cf81bcad76d2682fcc250d51f582f621da2c4aebcc3c2fedde17aa":
        "loader-$-@20251202-$7033eef, HiBy USB DFU Tool 1.3.9 JL/jl_firmware_upgrade_x86.dll, "
        "byte-identical to what that tool uploaded in the W4 CYAN capture",
}
# Loaders that may only be tried with the read-only `jl_update.py info --loader FILE`, never for flashing.
EXPERIMENTAL_LOADERS = {
    "56bc163b733843206ab9523dcaee365d3253646d96eda854277dafafdebe72e2":
        "loader-$-@20260402-$6d2be1e, wl83loader.bin in JieLi's AC792N SDK (release/AC792N_SDK_V3)",
}
LOAD_ADDR = 0x103000
UPLOAD_BLOCK = 0x200
MAX_JLFV_ENTRIES = 16
VERSION_PREFIX = 4        # the 'version' entry starts with 4 bytes of unknown meaning, then the text
MAX_UPLOAD = 0x11F100 - LOAD_ADDR     # loader RAM area, from the SDK's maskrom_stubs.ld


class LoaderError(ValueError):
    pass


@dataclass(frozen=True)
class Loader:
    data: bytes
    version: str

    @property
    def sha256(self):
        return hashlib.sha256(self.data).hexdigest()


def _u16(d, o):
    return struct.unpack_from("<H", d, o)[0]


def _u32(d, o):
    return struct.unpack_from("<I", d, o)[0]


def pe_resource(pe, type_name, res_id):
    """Bytes of resource type_name/res_id (first language) in a PE file."""
    try:
        if pe[:2] != b"MZ":
            raise LoaderError("not a Windows DLL")
        nt = _u32(pe, 0x3C)
        if pe[nt:nt + 4] != b"PE\0\0":
            raise LoaderError("not a Windows DLL")
        nsec, optsz = _u16(pe, nt + 6), _u16(pe, nt + 20)
        opt = nt + 24
        dirs = opt + (96 if _u16(pe, opt) == 0x10B else 112)
        rsrc_rva = _u32(pe, dirs + 2 * 8)
        secs = []
        for i in range(nsec):
            s = opt + optsz + 40 * i
            vsize, va, rsize, roff = struct.unpack_from("<IIII", pe, s + 8)
            secs.append((va, max(vsize, rsize), roff))

        def off(rva):
            for va, size, roff in secs:
                if va <= rva < va + size:
                    return roff + rva - va
            raise LoaderError(f"bad RVA {rva:#x} in DLL")

        base = off(rsrc_rva)

        def lookup(dir_off, want):
            named, ids = struct.unpack_from("<HH", pe, base + dir_off + 12)
            for i in range(named + ids):
                name, target = struct.unpack_from("<II", pe, base + dir_off + 16 + 8 * i)
                if name & 0x80000000:
                    p = base + (name & 0x7FFFFFFF)
                    key = pe[p + 2:p + 2 + 2 * _u16(pe, p)].decode("utf-16le")
                else:
                    key = name
                if want is None or key == want:
                    return target
            return None

        t = lookup(0, type_name)
        n = lookup(t & 0x7FFFFFFF, res_id) if t is not None and t & 0x80000000 else None
        lang = lookup(n & 0x7FFFFFFF, None) if n is not None and n & 0x80000000 else None
        if lang is None or lang & 0x80000000:
            raise LoaderError(f"DLL has no {type_name} resource {res_id:#x}")
        rva, size = struct.unpack_from("<II", pe, base + lang)
        o = off(rva)
        if o + size > len(pe):
            raise LoaderError(f"{type_name} resource {res_id:#x} runs past the end of the DLL")
        return bytes(pe[o:o + size])
    except (struct.error, IndexError, UnicodeDecodeError):
        raise LoaderError("damaged or unsupported DLL") from None


def decode_loader_resource(blob):
    """A LOADER resource from the DLL: per-32-byte outer layer, then a JLFV container."""
    inner = b"".join(lfsr_xor(blob[o:o + 32], 0x7117 ^ ((0x7117 + o) >> 2)) for o in range(0, len(blob), 32))
    return _decode_jlfv(inner)


def decode_loader_file(blob):
    """A loader file: a bare JLFV container (wl83loader.bin in JieLi's SDK) or a DLL LOADER resource."""
    if lfsr_xor(blob[:4], 0xFFFF) == b"JLFV":
        return _decode_jlfv(blob)
    return decode_loader_resource(blob)


def experimental_loader(blob):
    ld = decode_loader_file(blob)
    if ld.sha256 not in KNOWN_LOADERS and ld.sha256 not in EXPERIMENTAL_LOADERS:
        raise LoaderError(f"loader {ld.version or '?'} is not one this tool knows; refusing to upload it")
    return ld


def _decode_jlfv(inner):
    try:
        return _decode_jlfv_entries(inner)
    except (struct.error, IndexError):
        raise LoaderError("loader container is truncated or damaged") from None


def _decode_jlfv_entries(inner):
    hdr = lfsr_xor(inner[:32], 0xFFFF)
    if hdr[:4] != b"JLFV":
        raise LoaderError("LOADER resource is not a JLFV container")
    count = _u32(hdr, 12)
    if count > MAX_JLFV_ENTRIES:
        raise LoaderError(f"loader container claims {count} entries; refusing a format this tool doesn't know")
    entries = {}
    for i in range(count):
        e = lfsr_xor(inner[32 + 32 * i:64 + 32 * i], 0xFFFF)
        _, crc, o, length, _ = struct.unpack_from("<HHIII", e)
        name = e[16:].split(b"\0", 1)[0].decode("ascii", "replace")
        body = inner[o:o + length]
        if len(body) != length or crc16(body) != crc:
            raise LoaderError(f"loader entry '{name}' fails its CRC check")
        entries[name] = body
    if "data" not in entries:
        raise LoaderError("loader container has no 'data' entry")
    version = entries.get("version", b"")[VERSION_PREFIX:].split(b"\0", 1)[0].decode("ascii", "replace")
    return Loader(entries["data"], version)


def loader_for_chip(dll, chip):
    if chip not in CHIP_LOADERS:
        raise LoaderError(f"chip {chip} is not supported (known: {', '.join(CHIP_LOADERS)})")
    _, res_id = CHIP_LOADERS[chip]
    ld = decode_loader_resource(pe_resource(dll, "LOADER", res_id))
    if ld.sha256 not in KNOWN_LOADERS:
        raise LoaderError(f"the {chip} loader in this DLL ({ld.version}) is not the one this tool was "
                          f"checked against; refusing to use it")
    return ld


def upload_image(loader_data, isd_config):
    """What goes to RAM at LOAD_ADDR: loader + isd_config.ini, zero-padded to whole 512-byte blocks."""
    blob = loader_data + isd_config
    blob += b"\0" * (-len(blob) % UPLOAD_BLOCK)
    if len(blob) > MAX_UPLOAD:
        raise LoaderError(f"loader upload of {len(blob):#x} bytes does not fit the chip's loader RAM "
                          f"({MAX_UPLOAD:#x} bytes)")
    return blob

"""Synthetic JieLi inputs for tests, plus paths of the real files when they exist on this machine."""
import os
import random
import struct

from unittest import mock

from jldfu import loader as _loader
from jldfu.crypto import crc16, lfsr_xor

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
CAPTURE = os.path.join(REPO, "captures", "w4-cyan-dac-1.30-upgrade.pcap")
FW_DIR = os.path.expanduser(os.environ.get("JL_TEST_FW_DIR", "~/Downloads/V1.30"))
CYAN_UFW = os.path.join(FW_DIR, "V1.30 for CYAN color only", "HiBy_W4_CYAN_1_30_RELEASE_20261013.ufw")
STD_UFW = os.path.join(FW_DIR, "V1.30 for standard 5 colors", "HiBy_W4_1_30_RELEASE_20261013.ufw")
_DLL_CANDIDATES = [os.path.join(os.path.dirname(REPO), "JL", "jl_firmware_upgrade_x86.dll"),
                   os.path.expanduser("~/.wine/drive_c/Program Files (x86)/HiBy/HiBy USB DFU Tool/JL/"
                                      "jl_firmware_upgrade_x86.dll")]
SDK_LOADER = os.environ.get("JL_TEST_SDK_LOADER", os.path.join(REPO, "local", "wl83loader.bin"))
DLL = os.environ.get("JL_TEST_DLL") or next((p for p in _DLL_CANDIDATES if os.path.exists(p)), _DLL_CANDIDATES[0])


def have(*paths):
    return all(os.path.exists(p) for p in paths)


def read(path):
    with open(path, "rb") as f:
        return f.read()


def _file_entry(name, addr, length, attr=0):
    e = struct.pack("<HHIII", 0, 0, addr, length, attr) + name.encode().ljust(16, b"\0")
    return lfsr_xor(e, 0xFFFF)


def build_image(product="AC792N_TEST", size=0x8000, seed=1, isd_off=0x1000, isd_len=0x2D3, key_mac=0xFFF000,
                head=0x5000):
    """A flash.bin-like image: header with product ID, file table, isd_config, trailer."""
    rnd = random.Random(seed)
    img = bytearray(rnd.randbytes(size))
    img[0:4] = rnd.randbytes(4)
    img[4:8] = b"0.01"
    img[0x10:0x20] = product.encode().ljust(16, b"\xff")
    table = [("uboot.boot", 0xA0, 0x400), ("isd_config.ini", isd_off, isd_len),
             ("app_dir_head", head, 0xFFFFFFFF), ("key_mac", key_mac, 0x1000)]
    for i, (name, addr, length) in enumerate(table):
        img[0x20 + 32 * i:0x40 + 32 * i] = _file_entry(name, addr, length)
    img[0xA0:0xC0] = b"\x01" * 32            # not a valid entry name: ends the table
    img[-16:] = b"\xff" * 8 + rnd.randbytes(6) + b"\xff\xff"
    return bytes(img)


def _encrypt_record(data, file_off):
    out = b""
    for o in range(0, len(data), 32):
        a = file_off + o
        out += lfsr_xor(data[o:o + 32], 0xF181 ^ (a >> 2))
    return out


def build_ufw(chip="AC792N", image=None, resources=(), extra=(), encrypt_resources=True):
    """resources: (name, flash_addr, region_size, data); extra: (type, filename, data) not flashed."""
    image = image if image is not None else build_image()
    items = [(0x00, "flash.bin", image, 0, 0, "", False)]
    for name, addr, region, data in resources:
        items.append((0x32, name, data, addr, region, name, encrypt_resources))
    for typ, filename, data in extra:
        items.append((typ, filename, data, 0, 0, "", True))
    items.append((0xFF, "tail.bin", b"\x00" * 0x40, 0, 0, "", False))
    n = len(items)
    off = 0x400
    entries, blobs = [], []
    for idx, (typ, filename, data, addr, region, name, enc) in enumerate(items):
        stored = _encrypt_record(data, off) if enc else data
        e = struct.pack("<HHHHIIIIIII", typ, idx, crc16(data), 0, off, len(data), len(data), 0,
                        len(data), addr, region)
        e += name.encode().ljust(28, b"\0") + filename.encode().ljust(16, b"\0")
        assert len(e) == 0x50
        entries.append(lfsr_xor(e, 0xFFFF))
        blobs.append(stored)
        off += len(stored)
    hdr = bytearray(0x40)
    struct.pack_into("<HIHHI", hdr, 2, 0, off, n, 4, 0x200)
    hdr[0x10:0x10 + len(chip)] = chip.encode()
    struct.pack_into("<H", hdr, 0, crc16(bytes(hdr[2:])))
    body = lfsr_xor(bytes(hdr), 0xFFFF) + b"".join(entries)
    body = body.ljust(0x400, b"\0")
    return body + b"".join(blobs)


def build_jlfv(data, version=b"loader-$-@20990101-$test", outer=True):
    """JLFV container as found inside the DLL's LOADER resources, then the per-chunk outer layer.
    outer=False gives the bare container, the form of wl83loader.bin in JieLi's SDK."""
    ver = (b"\0" * 4 + version).ljust(0x60, b"\0")
    hdr = struct.pack("<4sHHIII", b"JLFV", 0, 0, 0xC0 + len(data), 2, 3).ljust(32, b"\0")
    e_ver = struct.pack("<HHIII", 0, crc16(ver), 0x60, len(ver), 0) + b"version".ljust(16, b"\0")
    e_dat = struct.pack("<HHIII", 1, crc16(data), 0xC0, len(data), 1) + b"data".ljust(16, b"\0")
    inner = lfsr_xor(hdr, 0xFFFF) + lfsr_xor(e_ver, 0xFFFF) + lfsr_xor(e_dat, 0xFFFF) + ver + data
    if not outer:
        return inner
    out = b""
    for off in range(0, len(inner), 32):
        out += lfsr_xor(inner[off:off + 32], 0x7117 ^ ((0x7117 + off) >> 2))
    return out


def build_pe_with_resource(type_name, res_id, payload):
    """Smallest PE32 the loader reader accepts: one .rsrc section with TYPE/ID/LANG -> payload."""
    rsrc_rva, raw_off = 0x1000, 0x200
    name_utf16 = type_name.encode("utf-16le")
    # layout inside .rsrc: root dir, type dir, id dir, data entry, name string, payload
    root, tdir, idir, dentry = 0, 0x18, 0x30, 0x48
    name_off = 0x58
    data_off = (name_off + 2 + len(name_utf16) + 15) & ~15
    rs = bytearray(data_off + len(payload))
    struct.pack_into("<IIHHHH", rs, root, 0, 0, 0, 0, 1, 0)
    struct.pack_into("<II", rs, root + 16, 0x80000000 | name_off, 0x80000000 | tdir)
    struct.pack_into("<IIHHHH", rs, tdir, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", rs, tdir + 16, res_id, 0x80000000 | idir)
    struct.pack_into("<IIHHHH", rs, idir, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", rs, idir + 16, 0x409, dentry)
    struct.pack_into("<IIII", rs, dentry, rsrc_rva + data_off, len(payload), 0, 0)
    struct.pack_into("<H", rs, name_off, len(type_name))
    rs[name_off + 2:name_off + 2 + len(name_utf16)] = name_utf16
    rs[data_off:] = payload
    pe = bytearray(raw_off)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x40)
    pe[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", pe, 0x44, 0x14C, 1, 0, 0, 0, 0xE0, 0x2102)
    opt = 0x58
    struct.pack_into("<H", pe, opt, 0x10B)
    struct.pack_into("<II", pe, opt + 96 + 2 * 8, rsrc_rva, len(rs))
    sec = opt + 0xE0
    pe[sec:sec + 8] = b".rsrc\0\0\0"
    struct.pack_into("<IIII", pe, sec + 8, len(rs), rsrc_rva, len(rs), raw_off)
    return bytes(pe) + bytes(rs)


TEST_LOADER = _loader.Loader(bytes(range(256)) * 0x78, "loader-$-@20990101-$test")


def pin_test_loader():
    """Treat TEST_LOADER as a known loader, the way HiBy's real one is pinned."""
    return mock.patch.dict(_loader.KNOWN_LOADERS, {TEST_LOADER.sha256: "test loader"})

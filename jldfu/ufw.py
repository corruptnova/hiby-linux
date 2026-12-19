"""JieLi .ufw firmware files.

Layout (every structure XOR'd with a fresh LFSR keystream, key 0xFFFF):
  0x000  header, 0x40 bytes: u16 CRC16(header[2:0x40]), u16 ?, u32 file size, u16 record count,
         u16 4, u32 0x200, chip name at 0x10 ("AC792N")
  0x040  record table, 0x50 bytes each: u16 type, u16 index, u16 CRC16(data), u16 0, u32 file offset,
         u32 length, u32 aligned length, u32 0, u32 ?, u32 flash address, u32 region size,
         char name[28], char filename[16]
  data   raw, or XOR'd per 32-byte chunk with key 0xF181 ^ (file offset >> 2); the CRC says which.

Record type 0x00 (flash.bin) is the flash image written at address 0; type 0x32 records are resource
packs written at their flash address. The image starts with a header (product ID at 0x10) and a
table of 32-byte entries at 0x20 naming files inside the flash (isd_config.ini, app_dir_head, ...).
"""
import struct
from dataclasses import dataclass

from .crypto import crc16, lfsr_xor

HEADER_LEN = 0x40
ENTRY_LEN = 0x50
RECORD_KEY = 0xF181
TYPE_IMAGE = 0x00
TYPE_RESOURCE = 0x32
# Seen in HiBy's W4 and JLdfuInit files. Only TYPE_IMAGE and TYPE_RESOURCE are written to flash.
KNOWN_TYPES = {0x00, 0x02, 0x32, 0x34, 0x37, 0x64, 0xA1, 0xFB, 0xFF}
REQUIRED_IMAGE_FILES = ("isd_config.ini", "app_dir_head", "key_mac")
_NAME_CHARS = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")


class UfwError(ValueError):
    pass


@dataclass(frozen=True)
class Record:
    type: int
    index: int
    crc: int
    offset: int
    length: int
    flash_addr: int
    region_size: int
    name: str
    filename: str
    data: bytes
    encrypted: bool


@dataclass(frozen=True)
class ImageFile:
    name: str
    addr: int
    length: int


@dataclass(frozen=True)
class Ufw:
    chip: str
    records: tuple
    image: bytes
    product_id: str
    image_files: dict
    isd_config: bytes

    @property
    def resources(self):
        return [r for r in self.records if r.type == TYPE_RESOURCE]


def _cstr(b):
    return b.split(b"\0", 1)[0].decode("ascii", "replace")


def _decrypt_record(stored, file_off):
    out = bytearray()
    for o in range(0, len(stored), 32):
        a = file_off + o
        out += lfsr_xor(stored[o:o + 32], RECORD_KEY ^ (a >> 2))
    return bytes(out)


def _record(data, i):
    e = lfsr_xor(data[HEADER_LEN + i * ENTRY_LEN:HEADER_LEN + (i + 1) * ENTRY_LEN], 0xFFFF)
    typ, idx, crc, _, off, length, _, _, _, addr, region = struct.unpack_from("<HHHHIIIIIII", e)
    name, filename = _cstr(e[0x24:0x40]), _cstr(e[0x40:0x50])
    label = filename or f"record {i}"
    if typ not in KNOWN_TYPES:
        raise UfwError(f"{label}: unknown record type {typ:#x}; refusing a file this tool doesn't know")
    if off + length > len(data):
        raise UfwError(f"{label}: data runs past the end of the file")
    stored = data[off:off + length]
    if crc16(stored) == crc:
        plain, enc = stored, False
    else:
        plain, enc = _decrypt_record(stored, off), True
        if crc16(plain) != crc:
            raise UfwError(f"{label}: CRC mismatch, file is damaged")
    return Record(typ, idx, crc, off, length, addr, region, name or filename, filename, plain, enc)


def _image_files(image):
    files = {}
    for i in range(16):
        e = lfsr_xor(image[0x20 + 32 * i:0x40 + 32 * i], 0xFFFF)
        raw = e[16:].split(b"\0", 1)[0]
        if not raw or not set(raw) <= _NAME_CHARS:
            break
        _, _, addr, length, _ = struct.unpack_from("<HHIII", e)
        files[raw.decode()] = ImageFile(raw.decode(), addr, length)
    for name in REQUIRED_IMAGE_FILES:
        if name not in files:
            raise UfwError(f"flash image has no '{name}' entry; unsupported image layout")
    return files


def product_text(raw):
    """A product or version field as text: any trailing mix of 0xFF and NUL is padding.
    Unreadable or empty fields give "". Used for both the .ufw and the device's flash."""
    raw = bytes(raw).rstrip(b"\xff\x00")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return ""
    return text if text.isprintable() else ""


def _product_id(image):
    pid = product_text(image[0x10:0x20])
    if not pid:
        raise UfwError("flash image header has no readable product ID")
    return pid


def parse_ufw(data):
    if len(data) < 0x400:
        raise UfwError("file too small to be a .ufw")
    hdr = lfsr_xor(data[:HEADER_LEN], 0xFFFF)
    if struct.unpack_from("<H", hdr)[0] != crc16(hdr[2:]):
        raise UfwError("header checksum mismatch: not a JieLi .ufw file, or damaged")
    size, count = struct.unpack_from("<IH", hdr, 4)
    if size != len(data):
        raise UfwError(f"file size {len(data)} != {size} recorded in the header (truncated?)")
    if not 1 <= count <= (0x400 - HEADER_LEN) // ENTRY_LEN:
        raise UfwError(f"implausible record count {count}")
    chip = _cstr(hdr[0x10:])
    records = tuple(_record(data, i) for i in range(count))
    images = [r for r in records if r.type == TYPE_IMAGE]
    if len(images) != 1:
        raise UfwError(f"expected one flash image record, found {len(images)}")
    image = images[0].data
    files = _image_files(image)
    isd = files["isd_config.ini"]
    if isd.addr + isd.length > len(image):
        raise UfwError("isd_config.ini lies outside the flash image")
    if isd.length < 32:
        raise UfwError(f"isd_config.ini is {isd.length} bytes; the loader needs its first 32")
    return Ufw(chip, records, image, _product_id(image), files, image[isd.addr:isd.addr + isd.length])

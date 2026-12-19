"""What gets erased, written and checked, in the order HiBy's tool does it (W4 CYAN capture).

Flash contents ("layout"): the .ufw image at address 0, resource packs at their flash addresses,
0xFF everywhere else, up to the end of the last resource rounded up to 4 KB. The per-device
key_mac sector (0xFFF000 on the W4) and everything past the end are never touched.

Order of operations (app_dir_head at H = 0x5000 on the W4; S = 4 KB sector):
 1. "update in progress" markers: for sectors H, 0, S, ... H-S, H: erase, blank check, write a
    76-byte marker at +0x80, check it. An interrupted update then still boots the bootloader.
 2. erase H+S .. end (4 KB sectors up to a 64 KB boundary, 64 KB blocks, 4 KB tail), blank checks
 3. write H+S .. end in buffer-sized chunks
 4. boot area: erase and blank-check 0 .. H, write it; erase sector H, write H+0x20 .. H+S
 5. check 0 .. H and H+0x20 .. end
 6. write app_dir_head (H, 32 bytes): from here on the new firmware is complete
 7. check H .. H+0x20 and 0 .. end
"""
import binascii
import struct
from collections import namedtuple
from dataclasses import dataclass

SECTOR = 0x1000
BLOCK = 0x10000
HEAD_LEN = 0x20
MARKER_OFFSET = 0x80
MARKER_LEN = 0x4C
MARKER_MAGIC = 0x20251105
# app_dir_head decides where the markers and the boot area go; only this value was seen in a capture
VERIFIED_HEAD = 0x5000
# 8 bytes the DLL writes over the image trailer (image end - 16); a constant built when the DLL loads
TOOL_STAMP = b"dll\x0020\x00\xff"

Erase = namedtuple("Erase", "addr size")
Write = namedtuple("Write", "addr data")
Check = namedtuple("Check", "addr length crc")


class PlanError(ValueError):
    pass


@dataclass(frozen=True)
class Layout:
    content: bytes
    end: int
    head: int
    key_mac: int
    product_id: str


def _crc(data):
    return binascii.crc_hqx(data, 0)


def _align_up(x, a):
    return (x + a - 1) // a * a


def marker(product_id):
    """FUN_10121ef7 area: magic, CRC16 of the rest, 0, sector size, 28-byte product field."""
    pid = product_id.encode("ascii")
    if len(pid) > 16:
        raise PlanError(f"product ID {product_id!r} is longer than 16 bytes")
    m = bytearray(b"\xff" * MARKER_LEN)
    struct.pack_into("<I", m, 0, MARKER_MAGIC)
    struct.pack_into("<II", m, 0x0C, 0, SECTOR)
    m[0x14:0x24] = pid.ljust(16, b"\0")
    m[0x14 + 27] = 0
    struct.pack_into("<H", m, 4, _crc(bytes(m[6:])))
    return bytes(m)


def build_layout(ufw):
    image = bytearray(ufw.image)
    if len(image) < 32 or image[-16:-8] != b"\xff" * 8:
        raise PlanError("image trailer is not in the expected format (stamp area not blank)")
    image[-16:-8] = TOOL_STAMP
    head = ufw.image_files["app_dir_head"].addr
    key_mac = ufw.image_files["key_mac"].addr
    if head != VERIFIED_HEAD or head + SECTOR > len(image):
        raise PlanError(f"app_dir_head at {head:#x}; this tool was only verified with {VERIFIED_HEAD:#x}")
    spans = [(0, len(image), "flash image")]
    for r in ufw.resources:
        if len(r.data) > r.region_size:
            raise PlanError(f"{r.name}: {len(r.data):#x} bytes do not fit its region of {r.region_size:#x}")
        spans.append((r.flash_addr, r.flash_addr + len(r.data), r.name))
    spans.sort()
    for (a0, a1, n0), (b0, b1, n1) in zip(spans, spans[1:]):
        if b0 < a1:
            raise PlanError(f"{n1} at {b0:#x} would overlap {n0}")
    end = _align_up(spans[-1][1], SECTOR)
    if end > key_mac:
        raise PlanError(f"firmware would reach the key_mac sector at {key_mac:#x}; refusing")
    content = bytearray(b"\xff" * end)
    content[:len(image)] = image
    for r in ufw.resources:
        content[r.flash_addr:r.flash_addr + len(r.data)] = r.data
    return Layout(bytes(content), end, head, key_mac, ufw.product_id)


def _chunks(start, stop, size):
    a = start
    while a < stop:
        n = min(size, stop - a)
        yield a, n
        a += n


def flash_ops(layout, buffer_size):
    c, end, head = layout.content, layout.end, layout.head
    main = head + SECTOR
    blank = {}

    def blank_crc(n):
        if n not in blank:
            blank[n] = _crc(b"\xff" * n)
        return blank[n]

    def erase(addr, size):
        yield Erase(addr, size)
        for a, n in _chunks(addr, addr + size, buffer_size):
            yield Check(a, n, blank_crc(n))

    def write(start, stop):
        for a, n in _chunks(start, stop, buffer_size):
            yield Write(a, c[a:a + n])

    def check(start, stop):
        for a, n in _chunks(start, stop, buffer_size):
            yield Check(a, n, _crc(c[a:a + n]))

    ops = []
    m = marker(layout.product_id)
    for s in [head] + list(range(0, head, SECTOR)) + [head]:
        ops += erase(s, SECTOR)
        ops.append(Write(s + MARKER_OFFSET, m))
        ops.append(Check(s + MARKER_OFFSET, len(m), _crc(m)))
    a = main
    while a < end and a % BLOCK:
        ops += erase(a, SECTOR)
        a += SECTOR
    while a + BLOCK <= end:
        ops += erase(a, BLOCK)
        a += BLOCK
    while a < end:
        ops += erase(a, SECTOR)
        a += SECTOR
    ops += write(main, end)
    for s in range(0, head, SECTOR):
        ops += erase(s, SECTOR)
    ops += write(0, head)
    ops += erase(head, SECTOR)
    ops += write(head + HEAD_LEN, main)
    ops += check(0, head)
    ops += check(head + HEAD_LEN, end)
    ops += write(head, head + HEAD_LEN)
    ops += check(head, head + HEAD_LEN)
    ops += check(0, end)
    return ops

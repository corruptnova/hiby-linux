"""Whole update, in the order of HiBy's tool, with the checks that keep the wrong firmware out.

Before anything is erased:
  * the loader read back from RAM must match what was uploaded,
  * the loader handshake must succeed and the flash chip / buffer size must be the ones this tool
    was verified with (W25Q128, 32 KB),
  * the product ID on the device (flash header, or the update marker an interrupted update leaves
    behind) must equal the product ID in the .ufw (e.g. AC792N_W4_CYAN vs AC792N_STORY).
After writing, every byte is CRC-checked by the device before the update is committed.
"""
import struct
from dataclasses import dataclass

from . import plan
from .crypto import crc16
from .ufw import product_text
from .loader import CHIP_LOADERS, EXPERIMENTAL_LOADERS, KNOWN_LOADERS, LOAD_ADDR, UPLOAD_BLOCK, LoaderError, upload_image
from .device import JlError
from .transport import CommandFailed, TransportError

SUPPORTED_FLASH = {(3, 0xEF4018): ("Winbond W25Q128 (16 MB)", 16 << 20)}
BUFFER_SIZE = 0x8000
BOOT_READ = 0x4000
MARKER_READ = 0x2000        # recovery only: sectors 0x4000 and 0x5000, past the official 16 KB read
RUN_APP_DELAY_MS = 2000


class FlashError(RuntimeError):
    """flash_changed is False when the device's flash was not touched (refused before the first
    erase), True once erasing started: the update is then incomplete until a run succeeds."""

    def __init__(self, message, flash_changed=False):
        super().__init__(message)
        self.flash_changed = flash_changed


class RestartFailed(FlashError):
    """Everything was written and verified, but the run-app command did not reach the device."""

    def __init__(self, message):
        super().__init__(message, flash_changed=True)


@dataclass(frozen=True)
class DeviceInfo:
    flash_type: int
    flash_id: int
    flash_name: str
    flash_size: int
    buffer_size: int
    product_id: str
    product_source: str     # "header", "update marker" or "" if unknown
    vid: str


def _say(log, msg):
    if log:
        log(msg)


_ascii = product_text


def marker_product(data):
    """Product ID from the first valid update marker at +0x80 of any 4 KB sector in data."""
    for s in range(0, len(data), plan.SECTOR):
        m = data[s + plan.MARKER_OFFSET:s + plan.MARKER_OFFSET + plan.MARKER_LEN]
        if len(m) == plan.MARKER_LEN and struct.unpack_from("<I", m)[0] == plan.MARKER_MAGIC \
                and struct.unpack_from("<H", m, 4)[0] == crc16(m[6:]):
            pid = _ascii(m[0x14:0x24])
            if pid:
                return pid
    return ""


def identify(boot):
    """Product ID from the start of flash: the image header, else an update marker. Markers are
    written at +0x80 of sectors 0x5000, 0x0..0x4000, 0x5000 and erased again sector by sector."""
    pid = _ascii(boot[0x10:0x20])
    if pid:
        return pid, "header", _ascii(boot[4:8])
    pid = marker_product(boot)
    return (pid, "update marker", "") if pid else ("", "", "")


def _identify_rest(dev):
    """Interrupted late in the boot-area rewrite, only the markers at 0x4080/0x5080 may be left.
    FD 05 away from address 0 was never captured, so accept a marker deciphered either way: its
    magic and CRC cannot pass by accident."""
    raw = dev.read_flash_raw(BOOT_READ, MARKER_READ)
    for cipher_addr in (BOOT_READ, 0):
        pid = marker_product(dev.session.decrypt(raw, cipher_addr))
        if pid:
            return pid
    return ""


def _start(dev, upload, isd_config, log):
    _say(log, f"uploading loader to RAM ({len(upload)} bytes)")
    blocks = [(LOAD_ADDR + o, upload[o:o + UPLOAD_BLOCK]) for o in range(0, len(upload), UPLOAD_BLOCK)]
    for addr, blk in blocks:
        dev.ram_write(addr, blk)
    for addr, blk in blocks:
        if dev.ram_read(addr, len(blk)) != blk:
            raise FlashError(f"loader read-back mismatch at {addr:#x}; nothing was written to flash")
    dev.jump(LOAD_ADDR, 1)
    # Same sequence as HiBy's tool, including its repeated queries and the rejected FC 84.
    dev.handshake()
    ftype, fid = dev.flash_id()
    bsize = dev.buffer_size()
    dev.send_config(isd_config[:32])
    dev.read_info()
    if dev.flash_id() != (ftype, fid) or dev.buffer_size() != bsize:
        raise FlashError("loader gave inconsistent answers about the flash chip; nothing was written")
    dev.fc84()
    boot = dev.read_flash(0, BOOT_READ)
    pid, source, vid = identify(boot)
    if not pid:
        pid = _identify_rest(dev)
        source = "update marker" if pid else ""
    name, size = SUPPORTED_FLASH.get((ftype, fid), (f"unknown flash type {ftype} id {fid:06x}", 0))
    info = DeviceInfo(ftype, fid, name, size, bsize, pid, source, vid)
    _say(log, f"loader running: flash {name}, buffer {bsize:#x}, product {pid or '?'} ({source or 'unknown'})")
    return info


def _upload_for(ld, isd_config, allowed, what):
    if ld.sha256 not in allowed:
        raise FlashError(f"loader {ld.version or '?'} is not one this tool may use for {what}")
    try:
        return upload_image(ld.data, isd_config)
    except LoaderError as e:
        raise FlashError(str(e)) from None


def probe(dev, ld, isd_config, log=None):
    """Start the loader and read what is on the device. Writes nothing to flash. Experimental
    loaders are allowed here, and only here."""
    upload = _upload_for(ld, isd_config, {**KNOWN_LOADERS, **EXPERIMENTAL_LOADERS}, "info")
    try:
        return _start(dev, upload, isd_config, log)
    except JlError as e:
        raise FlashError(str(e)) from None


def _weight(op):
    if isinstance(op, plan.Erase):
        return 5 if op.size == plan.SECTOR else 23
    if isinstance(op, plan.Write):
        return max(1, len(op.data) * 17 // 0x8000)
    return 1


def flash(dev, ufw, ld, progress=None, log=None):
    """Write ufw to the device using loader ld, which must be one of KNOWN_LOADERS."""
    if ufw.chip not in CHIP_LOADERS:
        raise FlashError(f"firmware is for chip {ufw.chip}; only {', '.join(CHIP_LOADERS)} is supported")
    upload = _upload_for(ld, ufw.isd_config, KNOWN_LOADERS, "flashing")
    layout = plan.build_layout(ufw)
    changed = False
    try:
        info = _start(dev, upload, ufw.isd_config, log)
        if info.flash_size == 0:
            raise FlashError(f"device reports {info.flash_name}; this tool was only verified with "
                             f"{', '.join(n for n, _ in SUPPORTED_FLASH.values())}")
        if info.buffer_size != BUFFER_SIZE:
            raise FlashError(f"device buffer size {info.buffer_size:#x}, expected {BUFFER_SIZE:#x}")
        if not info.product_id:
            raise FlashError("cannot identify the firmware variant on the device (no product ID in "
                             "flash); use HiBy's own tool for this one")
        if info.product_id != ufw.product_id:
            raise FlashError(f"this firmware is for {ufw.product_id}, but the device is "
                             f"{info.product_id}; refusing (nothing was written)")
        if layout.end > info.flash_size:
            raise FlashError("firmware is larger than the device's flash")
        ops = plan.flash_ops(layout, info.buffer_size)
        _guard_protected(ops, layout, info)
        total = sum(_weight(op) for op in ops)
        done = 0
        _say(log, f"writing {layout.end:#x} bytes of flash ({len(ops)} steps)")
        for op in ops:
            if isinstance(op, plan.Erase):
                changed = True
                dev.erase(op.addr, op.size)
            elif isinstance(op, plan.Write):
                dev.write(op.addr, op.data)
            else:
                got = dev.crc(op.addr, op.length)
                if got != op.crc:
                    raise FlashError(f"verify failed at {op.addr:#x}+{op.length:#x}: device CRC {got:04x}, "
                                     f"expected {op.crc:04x}", flash_changed=True)
            done += _weight(op)
            if progress:
                progress(done, total, type(op).__name__.lower())
        _say(log, "all data verified; restarting the device")
        try:
            dev.run_app(RUN_APP_DELAY_MS)
        except (TransportError, CommandFailed) as e:
            raise RestartFailed(f"all data was written and verified, but the restart command failed "
                                f"({e})") from None
        return info
    except FlashError:
        raise
    except (JlError, TransportError, CommandFailed) as e:
        raise FlashError(str(e) or type(e).__name__, flash_changed=changed) from None


def _op_end(op):
    if isinstance(op, plan.Erase):
        return op.addr + op.size
    if isinstance(op, plan.Write):
        return op.addr + len(op.data)
    return op.addr + op.length


def _guard_protected(ops, layout, info):
    """Last line of defence for the per-device key_mac sector: whatever the .ufw claims, no erase
    or write may reach the file's key_mac address or the flash's last 4 KB sector."""
    limit = min(layout.key_mac, info.flash_size - plan.SECTOR)
    for op in ops:
        if isinstance(op, (plan.Erase, plan.Write)) and (op.addr < 0 or _op_end(op) > limit):
            raise FlashError(f"refusing: the plan would touch {op.addr:#x}..{_op_end(op):#x}, at or past "
                             f"{limit:#x} where the per-device key_mac sector starts")

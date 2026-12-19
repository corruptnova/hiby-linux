"""The official HiBy tool's W4 CYAN DAC upgrade, read back from captures/w4-cyan-dac-1.30-upgrade.pcap.

Device 10 is the UBOOT bootloader. The tool ran three sessions; the last one (third loader upload,
from its first FB 06 to the final FC 0C) is the actual upgrade.
"""
import functools
import os
import struct
import sys

from jldfu import crypto
from tests.jl_samples import CAPTURE, REPO

sys.path.insert(0, os.path.join(REPO, "tools"))
from usbmon_pcap import records  # noqa: E402

BOOT_DEVNUM = 10


def bot_commands(path, devnum):
    """Bulk-only-transport commands: dict(cdb, dir, length, data, status); status None if no CSW."""
    cur = None
    for r in records(path):
        if r["dev"] != devnum or r["xfer"] != 3:
            continue
        d = r["data"]
        out_ep = not (r["ep"] & 0x80)
        if r["ev"] == "S" and out_ep and len(d) == 31 and d[:4] == b"USBC":
            if cur is not None:
                yield cur
            _, dlen, flags, _, cblen = struct.unpack_from("<IIBBB", d, 4)
            cur = dict(cdb=bytes(d[15:15 + cblen]), dir="in" if flags & 0x80 else "out", length=dlen,
                       data=bytearray(), status=None)
        elif cur is None:
            continue
        elif r["ev"] == "C" and not out_ep and len(d) == 13 and d[:4] == b"USBS":
            cur["status"] = d[12]
            yield cur
            cur = None
        elif d and ((out_ep and r["ev"] == "S") or (not out_ep and r["ev"] == "C")):
            cur["data"] += d
    if cur is not None:
        yield cur


@functools.lru_cache(maxsize=1)
def upgrade_session():
    """Commands of the upgrade session, each with 'plain' (unscrambled CDB), 'scrambled' and, once the
    F5 01 handshake is seen, 'session' (crypto.Session)."""
    cmds = list(bot_commands(CAPTURE, BOOT_DEVNUM))
    # each loader upload starts with a plain FB 06 to 0x103000; take the third one
    starts = [i for i, c in enumerate(cmds) if c["cdb"][:6] == bytes.fromhex("fb0600103000")]
    assert len(starts) == 3, starts
    cmds = cmds[starts[2]:]
    jumped, session = False, None
    for c in cmds:
        c["data"] = bytes(c["data"])
        raw = c["cdb"]
        if jumped and raw and raw[0] >= 0xC0:
            c["plain"], c["scrambled"] = crypto.unscramble_cdb(raw), True
        else:
            c["plain"], c["scrambled"] = raw, False
        if c["plain"][:2] == b"\xfb\x08":
            jumped = True
        if c["plain"][:2] == b"\xf5\x01":
            reply = crypto.decode_plain_reply(c["data"])
            session = crypto.Session.from_handshake(c["plain"][2:10], reply)
        c["session"] = session
    return cmds


def vendor(cmds):
    return [c for c in cmds if c["plain"] and c["plain"][0] >= 0xC0]

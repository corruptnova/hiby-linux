"""Wire-level check: our flasher against the official tool's recorded W4 CYAN upgrade.

The recorded device replies are played back. Our host nonce and first command counter are set to the
recorded ones, so the session keys match and every encrypted payload must be byte-identical on the
wire. Command blocks must match after unscrambling, and our command counter must line up with the
recorded one. The recording has two counter gaps (the official tool skipped a value twice, both times
right after a Windows TEST UNIT READY: apparently a retry); there our counter may fall behind by one.
Only the random last byte of ROM-stage CDBs is ignored.
"""
import unittest

from jldfu import crypto, device, flasher, loader, ufw
from jldfu.transport import CommandFailed, TransportError
from tests import jl_samples as S

# Recorded commands we do not send: only standard SCSI (Windows' TEST UNIT READY polling, and the
# REQUEST SENSE after FC 84, which our USB transport layer issues below this replay).


class ScriptedRng:
    def __init__(self, nonce, counter):
        self.nonce, self.counter = nonce, counter

    def randbytes(self, n):
        return self.nonce

    def randrange(self, *a):
        return self.counter if a == (256,) else 0xA5


class Replay:
    def __init__(self, cmds):
        self.cmds, self.i, self.sent, self.skipped = cmds, 0, 0, []
        self.last_ctr, self.lag = None, 0    # last recorded counter; recorded gaps so far

    @staticmethod
    def _masked(cdb, scrambled):
        c = bytearray(cdb)
        if not scrambled:
            c[15] = 0                       # random byte in ROM-stage command blocks
        return bytes(c)

    def _matches(self, exp, cdb, data_out, data_in_len):
        want_dir = "out" if data_out is not None else "in"
        n = len(data_out) if data_out is not None else data_in_len
        if exp["dir"] != want_dir or exp["length"] != n:
            return False
        if exp["scrambled"]:
            try:
                mine = crypto.unscramble_cdb(cdb)
            except ValueError:
                return False
            want = exp["plain"]
            if mine[:11] != want[:11]:
                return False
            rec = int.from_bytes(want[11:15], "big")
            lag = self.lag + (rec - self.last_ctr - 1 if self.last_ctr is not None else 0)
            if int.from_bytes(mine[11:15], "big") != rec - lag:
                raise AssertionError(f"command #{self.sent}: counter {mine[11:15].hex()}, recorded {rec:#x} "
                                     f"(lag {lag})")
            self.last_ctr, self.lag = rec, lag
        elif self._masked(cdb, False) != self._masked(exp["cdb"], False):
            return False
        return data_out is None or bytes(data_out) == exp["data"]

    @staticmethod
    def _skippable(exp):
        return exp["plain"][0] < 0xC0

    def execute(self, cdb, data_out=None, data_in_len=0, timeout=None):
        while True:
            if self.i >= len(self.cmds):
                raise AssertionError(f"command #{self.sent} {cdb.hex()} sent after the recording ended")
            exp = self.cmds[self.i]
            if self._matches(exp, cdb, data_out, data_in_len):
                break
            if not self._skippable(exp):
                raise AssertionError(f"command #{self.sent}: sent cdb {cdb.hex()} "
                                     f"({'out' if data_out is not None else 'in'} "
                                     f"{len(data_out) if data_out is not None else data_in_len}), recorded "
                                     f"{exp['plain'].hex()} ({exp['dir']} {exp['length']})")
            self.skipped.append(exp)
            self.i += 1
        self.i += 1
        self.sent += 1
        if exp["status"] is None:
            raise TransportError("device restarted")
        if exp["status"]:
            raise CommandFailed(exp["status"])
        return exp["data"] if exp["dir"] == "in" else b""


@unittest.skipUnless(S.have(S.CAPTURE, S.CYAN_UFW, S.DLL), "capture, W4 CYAN firmware or HiBy DLL not found")
class OfficialUpgradeReplay(unittest.TestCase):
    def test_flasher_reproduces_recorded_session(self):
        from tests import jl_capture_data as C
        cmds = C.upgrade_session()
        f5 = next(c for c in cmds if c["plain"][:2] == b"\xf5\x01")
        rng = ScriptedRng(f5["plain"][2:10], int.from_bytes(f5["plain"][11:15], "big"))
        replay = Replay(cmds)
        fw = ufw.parse_ufw(S.read(S.CYAN_UFW))
        ld = loader.loader_for_chip(S.read(S.DLL), fw.chip)
        info = flasher.flash(device.Device(replay, rng), fw, loader.upload_image(ld.data, fw.isd_config))

        self.assertEqual(info.product_id, "AC792N_W4_CYAN")
        self.assertEqual((info.flash_type, info.flash_id, info.buffer_size), (3, 0xEF4018, 0x8000))
        self.assertEqual(replay.i, len(cmds), "every recorded command was matched or skipped")
        vendor_skips = sorted(c["plain"][:2].hex() for c in replay.skipped if c["plain"][0] >= 0xC0)
        self.assertEqual(vendor_skips, [])
        self.assertEqual(replay.sent, len(C.vendor(cmds)), "every recorded vendor command was sent")
        self.assertEqual(replay.lag, 2)


if __name__ == "__main__":
    unittest.main()

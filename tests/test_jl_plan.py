import unittest

from jldfu import plan, ufw
from jldfu.crypto import crc16
from tests import jl_samples as S

MARKER_W4_CYAN = bytes.fromhex(
    "051125200670ffffffffffff000000000010000041433739324e5f57345f4359414e0000ffffffffffffffffffffff00"
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff")


def run_on_nor(ops, size):
    """Execute ops on a NOR flash model; return (flash, failed checks)."""
    flash = bytearray(b"\x5a" * size)          # not blank: erases must happen before writes
    bad = []
    for op in ops:
        if isinstance(op, plan.Erase):
            assert op.addr % op.size == 0
            flash[op.addr:op.addr + op.size] = b"\xff" * op.size
        elif isinstance(op, plan.Write):
            for i, b in enumerate(op.data):
                flash[op.addr + i] &= b
        elif isinstance(op, plan.Check):
            if crc16(bytes(flash[op.addr:op.addr + op.length])) != op.crc:
                bad.append(op)
    return flash, bad


def synthetic(resources=((0x20000, 0x8000, bytes(range(256)) * 35),), image=None):
    image = image or S.build_image(product="AC792N_TEST", size=0x8000)
    res = [(f"RES{i}", a, region, d) for i, (a, region, d) in enumerate(resources)]
    return ufw.parse_ufw(S.build_ufw(image=image, resources=res))


class Marker(unittest.TestCase):
    def test_matches_official_tool(self):
        self.assertEqual(plan.marker("AC792N_W4_CYAN"), MARKER_W4_CYAN)

    def test_rejects_long_product_id(self):
        with self.assertRaises(plan.PlanError):
            plan.marker("X" * 17)


class LayoutTests(unittest.TestCase):
    def test_places_image_and_resources(self):
        f = synthetic()
        lay = plan.build_layout(f)
        n = len(f.image)
        self.assertEqual(lay.content[:n - 16], f.image[:n - 16])
        self.assertEqual(lay.content[n - 16:n - 8], plan.TOOL_STAMP)
        self.assertEqual(lay.content[n - 8:n], f.image[n - 8:])
        res = f.resources[0]
        self.assertEqual(lay.content[0x20000:0x20000 + len(res.data)], res.data)
        self.assertEqual(lay.end, 0x23000)
        self.assertEqual(set(lay.content[n:0x20000]), {0xFF})
        self.assertEqual(set(lay.content[0x20000 + len(res.data):]), {0xFF})
        self.assertEqual(lay.head, 0x5000)

    def test_resource_overlapping_image(self):
        with self.assertRaisesRegex(plan.PlanError, "overlap"):
            plan.build_layout(synthetic(resources=[(0x7000, 0x8000, b"x" * 0x100)]))

    def test_resource_larger_than_region(self):
        with self.assertRaisesRegex(plan.PlanError, "region"):
            plan.build_layout(synthetic(resources=[(0x20000, 0x100, b"x" * 0x200)]))

    def test_resource_reaching_key_mac(self):
        with self.assertRaisesRegex(plan.PlanError, "key_mac"):
            plan.build_layout(synthetic(resources=[(0xFFE000, 0x2000, b"x" * 0x1800)]))

    def test_stamp_area_must_be_blank(self):
        img = bytearray(S.build_image(size=0x8000))
        img[-16] = 0x00
        with self.assertRaisesRegex(plan.PlanError, "trailer"):
            plan.build_layout(synthetic(image=bytes(img)))


class Ops(unittest.TestCase):
    def setUp(self):
        self.lay = plan.build_layout(synthetic())
        self.ops = plan.flash_ops(self.lay, buffer_size=0x8000)

    def test_nor_model_ends_with_the_layout_and_every_check_passes(self):
        flash, bad = run_on_nor(self.ops, 0x100000)
        self.assertEqual(bad, [])
        self.assertEqual(bytes(flash[:self.lay.end]), self.lay.content)
        self.assertEqual(set(flash[self.lay.end:]), {0x5A}, "nothing past the end is touched")

    def test_markers_first(self):
        writes = [op for op in self.ops if isinstance(op, plan.Write)]
        self.assertEqual([w.addr for w in writes[:7]],
                         [0x5080, 0x0080, 0x1080, 0x2080, 0x3080, 0x4080, 0x5080])
        self.assertTrue(all(w.data == plan.marker("AC792N_TEST") for w in writes[:7]))

    def test_app_dir_head_written_last(self):
        writes = [op for op in self.ops if isinstance(op, plan.Write)]
        self.assertEqual((writes[-1].addr, len(writes[-1].data)), (0x5000, 0x20))
        self.assertEqual(writes[-2].addr, 0x5020)
        self.assertEqual(writes[-3].addr, 0x0000)

    def test_transfers_respect_buffer_size(self):
        ops = plan.flash_ops(self.lay, buffer_size=0x2000)
        self.assertTrue(all(len(op.data) <= 0x2000 for op in ops if isinstance(op, plan.Write)))
        self.assertTrue(all(op.length <= 0x2000 for op in ops if isinstance(op, plan.Check)))
        _, bad = run_on_nor(ops, 0x100000)
        self.assertEqual(bad, [])

    def test_ends_with_full_verify(self):
        checks = []
        for op in reversed(self.ops):
            if not isinstance(op, plan.Check):
                break
            checks.append(op)
        covered = sorted((c.addr, c.addr + c.length) for c in checks)
        self.assertEqual(covered[0][0], 0)
        self.assertEqual(max(e for _, e in covered), self.lay.end)


@unittest.skipUnless(S.have(S.CYAN_UFW, S.CAPTURE), "W4 CYAN firmware or capture not found")
class MatchesOfficialTool(unittest.TestCase):
    """Every erase, write (decrypted) and CRC check of the official upgrade, in order."""

    def test_same_operations_as_capture(self):
        from tests import jl_capture_data as C
        want = []
        for c in C.vendor(C.upgrade_session()):
            p, s = c["plain"], c["session"]
            addr = int.from_bytes(p[2:6], "big")
            if p[:2] == b"\xfb\x01":
                want.append(("erase", addr, 0x1000))
            elif p[:2] == b"\xfb\x00":
                want.append(("erase", addr, 0x10000))
            elif p[:2] == b"\xfb\x04":
                d = c["data"]
                want.append(("write", addr, s.decrypt(d, addr) if len(d) % 16 == 0 else d))
            elif p[:2] == b"\xfc\x13":
                n = int.from_bytes(p[6:8], "big")
                want.append(("check", addr, n, int.from_bytes(s.decrypt(c["data"])[2:4], "big")))
        lay = plan.build_layout(ufw.parse_ufw(S.read(S.CYAN_UFW)))
        got = []
        for op in plan.flash_ops(lay, buffer_size=0x8000):
            if isinstance(op, plan.Erase):
                got.append(("erase", op.addr, op.size))
            elif isinstance(op, plan.Write):
                got.append(("write", op.addr, op.data))
            else:
                got.append(("check", op.addr, op.length, op.crc))
        self.assertEqual(len(got), len(want))
        for i, (g, w) in enumerate(zip(got, want)):
            self.assertEqual(g, w, f"operation {i}")



class VerifiedLayoutOnly(unittest.TestCase):
    def test_app_dir_head_other_than_verified_is_refused(self):
        img = S.build_image(product="AC792N_TEST", size=0x9000, head=0x6000)
        with self.assertRaisesRegex(plan.PlanError, "app_dir_head"):
            plan.build_layout(ufw.parse_ufw(S.build_ufw(image=img)))


if __name__ == "__main__":
    unittest.main()

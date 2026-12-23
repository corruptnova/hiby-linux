#!/usr/bin/env python3
"""List / extract resources from a PE file (no third-party modules).

    pe_resources.py FILE.dll                 list type/name/lang/size
    pe_resources.py FILE.dll TYPE OUTDIR     extract every resource of TYPE (e.g. LOADER)
"""
import os
import struct
import sys


def sections(d):
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    nsec = struct.unpack_from("<H", d, pe + 6)[0]
    optsz = struct.unpack_from("<H", d, pe + 20)[0]
    magic = struct.unpack_from("<H", d, pe + 24)[0]
    dd = pe + 24 + (96 if magic == 0x10B else 112)
    rsrc_rva, rsrc_size = struct.unpack_from("<II", d, dd + 2 * 8)
    o = pe + 24 + optsz
    secs = []
    for _ in range(nsec):
        vs, va, rs, ro = struct.unpack_from("<IIII", d, o + 8)
        secs.append((va, max(vs, rs), ro))
        o += 40
    return rsrc_rva, secs


def rva2off(secs, rva):
    for va, size, ro in secs:
        if va <= rva < va + size:
            return ro + rva - va
    raise ValueError(hex(rva))


def resources(path):
    with open(path, "rb") as f:
        d = f.read()
    rsrc_rva, secs = sections(d)
    base = rva2off(secs, rsrc_rva)

    def name_of(entry_name):
        if entry_name & 0x80000000:
            o = base + (entry_name & 0x7FFFFFFF)
            n = struct.unpack_from("<H", d, o)[0]
            return d[o + 2:o + 2 + 2 * n].decode("utf-16le")
        return entry_name

    def walk(off, path_):
        named, ids = struct.unpack_from("<HH", d, base + off + 12)
        for i in range(named + ids):
            name, target = struct.unpack_from("<II", d, base + off + 16 + 8 * i)
            p = path_ + [name_of(name)]
            if target & 0x80000000:
                yield from walk(target & 0x7FFFFFFF, p)
            else:
                data_rva, size = struct.unpack_from("<II", d, base + target)
                o = rva2off(secs, data_rva)
                yield p, d[o:o + size]

    yield from walk(0, [])


if __name__ == "__main__":
    path = sys.argv[1]
    if len(sys.argv) == 2:
        for p, data in resources(path):
            print(p, len(data))
    else:
        want, outdir = sys.argv[2], sys.argv[3]
        os.makedirs(outdir, exist_ok=True)
        for (typ, name, lang), data in resources(path):
            if str(typ) == want:
                fn = os.path.join(outdir, f"{typ}_{name:#x}.bin" if isinstance(name, int) else f"{typ}_{name}.bin")
                with open(fn, "wb") as f:
                    f.write(data)
                print(fn, len(data))

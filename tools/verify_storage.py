"""Compare the compiled kernel storage routines to the Python GPT reader on synthetic data."""
import ctypes as c
import random
import struct
import sys
import zlib

from storage_fixture import SECTOR, synthetic_luns, synthetic_gpt
from package import check
from wiring import require

U32, U64 = c.c_uint32, c.c_uint64


class Gpt(c.Structure):
    _fields_ = [("primary", c.c_void_p), ("backup", c.c_void_p), ("a_bytes", c.c_size_t),
                ("b_bytes", c.c_size_t), ("generation", U64), ("last", U64), ("lun", U32), ("block", U32)]


class Layout(c.Structure):
    _fields_ = [("generation", U64), ("first", U64), ("last", U64), ("block", U32), ("index", U32)]


class Page(c.Structure):
    _fields_ = [("lba", U64), ("blocks", U32), ("length", U32)]


def refresh(header, table):
    struct.pack_into("<I", header, 88, zlib.crc32(table))
    struct.pack_into("<I", header, 16, 0)
    struct.pack_into("<I", header, 16, zlib.crc32(header[:92]))


def records(lun, a, b, rng):
    # Fully independent mutations, including changes with both checksums
    # recomputed. This also covers otherwise unused GPT rows and UTF-16.
    for copy in (0, 1):
        for pos in (*range(0, 92, 2), 91, SECTOR, SECTOR+4095, len(a)-1):
            pair = [a.copy(), b.copy()]
            offset = pos if not copy else (pos - SECTOR) % len(a)
            pair[copy][offset] ^= 1
            yield pair
    for _ in range(96):
        table = a[SECTOR:]
        where = rng.choice((35, 6, 64) if not lun else (124, 3, 4, 2, 17, 5))
        table[where*128+rng.randrange(128)] ^= 1 << rng.randrange(8)
        head, tail = a[:SECTOR], b[-SECTOR:]
        for h in (head, tail):
            refresh(h, table)
        yield head + table, table + tail
    for count, stride in ((0, 128), (128, 0), (129, 128), (128, 127), (128, 256),
                          (0xffffffff, 0x80000000), (0x80000000, 0x80000000)):
        head, tail = a[:SECTOR], b[-SECTOR:]
        for h in (head, tail):
            struct.pack_into("<II", h, 80, count, stride)
            refresh(h, a[SECTOR:])
        yield head + a[SECTOR:], b[:-SECTOR] + tail


def exercise(lib):
    verify = lib.madrid_verify_storage
    verify.argtypes = [U32, U32, c.POINTER(Gpt), c.POINTER(Gpt), c.POINTER(c.c_uint16),
                       c.c_size_t, c.POINTER(Layout)]
    verify.restype = c.c_bool
    plan = lib.madrid_userdata_page
    plan.argtypes = [c.POINTER(Layout), U64, U64, c.POINTER(Page)]
    plan.restype = c.c_bool
    disks = synthetic_luns()
    rng = random.Random(240446)
    epoch = 1 << 40
    scratch = (c.c_uint16 * 128)()
    layout = Layout()
    outcomes = [0, 0]

    def compare(pairs):
        units, keep = [], []
        expected = True
        for lun, (a, b) in zip((0, 4), pairs, strict=True):
            try:
                check.compare_gpt(a, b, lun)
            except ValueError:
                expected = False
            # Exercise unaligned captures and keep the Python buffers alive.
            left, right = [c.create_string_buffer(b"!" + x) for x in (a, b)]
            keep.extend(((left, a), (right, b)))
            units.append(Gpt(c.addressof(left)+1, c.addressof(right)+1, len(a), len(b),
                             epoch, disks[lun][0], lun, SECTOR))
        got = verify(16, 1, units[0], units[1], scratch, len(scratch), layout)
        require(expected == got and all(x.raw[1:-1] == y for x, y in keep), "GPT parity or mutation")
        outcomes[got] += 1
        if got:
            require((layout.generation, layout.first, layout.last, layout.block, layout.index) ==
                    (epoch, 4870151, 257824761, 4096, 36), "userdata result")
        else:
            require(bytes(layout) == bytes(c.sizeof(layout)), "stale GPT result")

    baseline = [disks[k][1:] for k in (0, 4)]
    for idx, lun in enumerate((0, 4)):
        for pair in records(lun, *baseline[idx], rng):
            pairs = baseline.copy()
            pairs[idx] = pair
            compare(pairs)
    # Fill all 128 rows with a nontrivial ordering, including two non-ASCII names.
    rows = [(i, f"test{i}🧪" if i < 3 else f"test{i}", 4096-i, 4096-i)
            for i in range(1, 129) if i != 36] + [(36, "userdata", 4870151, 257824761)]
    compare([synthetic_gpt(rows), baseline[1]])
    compare(baseline)
    require(outcomes[0] > 200 and outcomes[1] > 10, "insufficient valid or invalid storage fixtures")
    page = Page()
    span = layout.last - layout.first + 1
    indices = [0, 1, span//4-1, span//4, span//4+1, (1 << 64)-1]
    indices.extend(rng.randrange((span+3)//4) for _ in range(1024))
    for number in indices:
        ok = plan(layout, epoch, number, page)
        require(ok == (number*4 < span), "page validity")
        if ok:
            blocks = min(4, span-number*4)
            require((page.lba, page.blocks, page.length) ==
                    (layout.first+number*4, blocks, blocks*SECTOR), "userdata page range")
        else:
            require(bytes(page) == bytes(c.sizeof(page)), "stale read")
    print(f"GPT parity: {outcomes[1]} accepted, {outcomes[0]} rejected. {len(indices)} page boundaries verified.")


if __name__ == "__main__":
    exercise(c.CDLL(sys.argv[1]))

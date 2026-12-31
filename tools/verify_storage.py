"""Compare the compiled kernel storage routines to the Python GPT reader on synthetic data."""
import ctypes as c
from hashlib import sha256
import random
import struct
import sys
import zlib

import extents
from storage_fixture import MIB, SECTOR, root_fixture, synthetic_luns, synthetic_gpt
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


class Root(c.Structure):
    _fields_ = [("generation", U64), ("total", U64), ("offset", U64*2), ("length", U64*2)]


class Completion(c.Structure):
    _fields_ = [("generation", U64), ("length", U32), ("lun", U32), ("host", c.c_uint8),
                ("target", c.c_uint8), ("sense", c.c_uint8)]


Receiver = c.CFUNCTYPE(c.c_bool, c.c_void_p, U64, U32, c.c_void_p, c.c_void_p, U32, c.POINTER(Completion))


class Port(c.Structure):
    _fields_ = [("generation", U64), ("receive", Receiver), ("context", c.c_void_p)]


class FileMap(c.Structure):
    _fields_ = [("rows", c.c_void_p), ("count", U32), ("blocks", U32)]


class Volume(c.Structure):
    _fields_ = [("port", Port), ("layout", Layout), ("root", Root), ("file", FileMap),
                ("busy", c.c_bool), ("failed", c.c_bool)]


def roots(lib, layout):
    decode = lib.madrid_root_decode
    decode.argtypes = [c.POINTER(Layout), U64, c.c_void_p, c.c_size_t, c.c_void_p, c.c_void_p, c.POINTER(Root)]
    decode.restype = c.c_bool
    read = lib.madrid_root_read
    read.argtypes = [c.POINTER(Volume), U64, U32, U64, c.c_void_p, c.c_size_t, c.c_void_p, c.c_size_t]
    read.restype = c.c_bool
    epoch, page = layout.generation, 16384
    good, disks = root_fixture()
    pins = b"".join(sha256(raw).digest() for raw in disks)
    counts = [0, 0]

    def check_header(blob, ok, expected=pins, generation=epoch):
        out = Root(generation, 11)
        actual = decode(layout, generation, blob, len(blob), sha256(blob[:4064]).digest(), expected, out)
        require(actual == ok, "Madrid root header")
        if actual:
            require(out.generation == epoch and list(out.offset) == [MIB, 2*MIB] and
                    list(out.length) == list(map(len, disks)) and out.total == struct.unpack_from("<Q", blob, 16)[0],
                    "published disk bounds")
        else:
            require(bytes(out) == bytes(c.sizeof(out)), "stale root map")
        counts[actual] += 1
        return out

    valid = check_header(good, True)
    check_header(good, False, generation=epoch+1)
    check_header(good, False, expected=pins[32:]+pins[:32])
    check_header(good[:-1], False)
    private, _ = root_fixture(((b"OS.hashes", b"Hash table fixture"), (b"SystemOS.hashes", b"Second fixture")))
    check_header(private, True)
    check_header(root_fixture(((b"OS", b"no"),))[0], False)
    check_header(root_fixture(((b"x", b"a"), (b"x", b"b")))[0], False)
    for data in (good, private):
        for pos in (*range(24), *range(24, 280, 3), 280, 4063, 4064, 4095):
            corrupt = bytearray(data)
            corrupt[pos] ^= 1
            check_header(bytes(corrupt), False)
        # Recompute the header checksum so wrong geometry, flags, and component
        # identities must be rejected independently of the damaged checksum case.
        for offset, width in [(8, 4), (12, 4), (16, 8)] + [
                (24+i*128+at, w) for i in range(2 if data == good else 4)
                for at, w in ((32, 8), (40, 8), (48, 4), (52, 4), (88, 8))]:
            for value in (0, (1 << (width*8))-1):
                if value == int.from_bytes(data[offset:offset+width], "little"):
                    continue
                bad = bytearray(data[:4064])
                bad[offset:offset+width] = value.to_bytes(width, "little")
                check_header(bytes(bad)+sha256(bad).digest(), False)
        for offset in (0, 24, 26, 55, 64, 80, 151, 152, 161, 189, 215, 239, 4063):
            bad = bytearray(data[:4064])
            bad[offset] ^= 1
            check_header(bytes(bad)+sha256(bad).digest(), False)

    calls, fail = [], 0

    @Receiver
    def receive(ctx, generation, lun, command, target, length, result):
        cmd = c.string_at(command, 16)
        lba, = struct.unpack_from(">Q", cmd, 2)
        calls.append(lba)
        if (not v.busy or generation != epoch or lun or length != page or
                cmd != struct.pack(">BBQIBB", 0x88, 0, lba, 4, 0, 0)):
            return False
        offset = (lba-layout.first)*SECTOR
        for i, disk in enumerate(disks, 1):
            at = offset-i*MIB
            if 0 <= at < len(disk) and not at % page:
                c.memmove(target, disk[at:at+page].ljust(page, b"\xfe"), page)
                result[0] = Completion(epoch, page, 0, 0, 0, 0)
                return len(calls) != fail
        return False

    v = Volume(Port(epoch, receive, None), layout, valid)
    dst, work = c.create_string_buffer(page+2), c.create_string_buffer(page)
    accepted, refused = 0, 0

    def request(index, first, count, generation=epoch):
        calls.clear()
        c.memset(dst, 0x55, page+2)
        c.memset(work, 0x77, page)
        ok = read(v, generation, index, first, c.addressof(dst)+1, count*512, work, page)
        require(not v.busy and bytes(work) == bytes(page) and dst.raw[:1] == b"U"
                and dst.raw[count*512+1:] == b"U"*(page+1-count*512), "root read overrun")
        if not ok:
            require(dst.raw[1:1+count*512] == bytes(count*512), "partial root read escaped")
        return ok

    for i, disk in enumerate(disks):
        for block in range(len(disk)//512+1):
            for n in range(1, 33):
                want = disk[block*512:(block+n)*512]
                ok = request(i, block, n)
                require(ok == (len(want) == n*512), "512-byte root range")
                if ok:
                    accepted += 1
                    require(dst.raw[1:1+n*512] == want, "wrong volume or sector")
                    expected = [layout.first + (i+1)*256 + j*4 for j in range(block//32, (block+n-1)//32+1)]
                    require(calls == expected, "unexpected UFS page selection")
                else:
                    refused += 1
                    require(not calls, "out-of-bounds SCSI request")
    for args in ((2, 0, 1), (0, 0, 1, epoch-1), (1, (1 << 64)-1, 1)):
        require(not request(*args) and not calls, "unknown window, generation or overflow")
    for fail in (1, 2):
        v = Volume(Port(epoch, receive, None), layout, valid)
        require(not request(0, 31, 2) and v.failed and len(calls) == fail, "root transport fault isolation")
        require(not request(0, 0, 1) and not calls, "failed root device reused")
    print(f"SHNGROOT: {counts[1]} accepted, {counts[0]} rejected. {accepted} reads, {refused} boundary refusals.")


def scatter(sizes, rng, reserve=()):
    """Place consecutive file extents at random, disjoint and unsorted userdata blocks."""
    used, rows, cursor = list(reserve), [], 0
    for size in sizes:
        while True:
            at = rng.randrange(extents.FIRST, extents.span() - size + 1)
            if all(at + size <= a or a + n <= at for a, n in used):
                break
        used.append((at, size))
        rows.append((cursor, at, size))
        cursor += size
    return cursor, rows


def files(lib, layout):
    attach = lib.madrid_file_open
    attach.argtypes = [c.POINTER(Volume), U64, c.c_void_p, c.c_size_t, c.c_void_p, c.c_size_t]
    attach.restype = c.c_bool
    page_read = lib.madrid_scsi_read
    page_read.argtypes = [c.POINTER(Volume), U64, U64, c.c_void_p, c.c_size_t]
    page_read.restype = c.c_bool
    epoch, page, rng = layout.generation, 16384, random.Random(1808)
    order = (c.c_uint16 * extents.LIMIT)()
    outcomes = [0, 0]
    disk, calls, fail = {}, [], 0

    @Receiver
    def receive(ctx, generation, lun, command, target, length, result):
        cmd = c.string_at(command, 16)
        lba, count = struct.unpack_from(">QI", cmd, 2)
        calls.append((lba - layout.first, count))
        if (generation != epoch or lun or not 1 <= count <= 4 or length != count*SECTOR or
                cmd != struct.pack(">BBQIBB", 0x88, 0, lba, count, 0, 0)):
            return False
        data = b"".join(disk.get(lba - layout.first + i, b"\xee"*SECTOR) for i in range(count))
        c.memmove(target, data, length)
        result[0] = Completion(epoch, length, 0, 0, 0, 0)
        return len(calls) != fail

    def volume():
        return Volume(Port(epoch, receive, None), layout)

    def load(table, entries=extents.LIMIT, generation=epoch):
        # An odd address also proves that the kernel makes no alignment assumption.
        held = c.create_string_buffer(b"!" + table)
        v = volume()
        try:
            extents.unpack(table)
            expected = entries >= (len(table) - extents.HEADER.size) // extents.ROW.size and generation == epoch
        except ValueError:
            expected = False
        ok = attach(v, generation, c.addressof(held)+1, len(table), order, entries)
        require(ok == expected and held.raw[1:-1] == table, "extent table parity or mutation")
        require(ok or not (v.file.rows or v.file.count or v.file.blocks), "stale extent table")
        outcomes[ok] += 1
        return v, held

    def fix(raw):
        head, tail = bytes(raw[:16]), bytes(raw[20:])
        return head + struct.pack("<I", zlib.crc32(head + bytes(4) + tail)) + tail

    blocks, rows = scatter([1, 3, 5, 512, 2, 1, 1, 1, 7, 1024, 6], rng)
    good = extents.pack(blocks, rows)
    load(good)
    load(good, len(rows)-1)
    load(good, generation=epoch+1)
    for at in range(len(good)):
        bad = bytearray(good)
        bad[at] ^= 1 << rng.randrange(8)
        load(bytes(bad))
        load(fix(bad))
    for bad in (good[:-1], good[:-12], good + bytes(12), good[:32], b"", fix(good[:-12]), fix(good + bytes(12))):
        load(bad)
    end = extents.span()
    a, b, n = 1000, 5000, 64
    for table, wanted in (
            ((2*n, [(0, a, n), (n, a+n, n)]), True),        # Adjacent rows may touch.
            ((2*n, [(0, a+n, n), (n, a, n)]), True),
            ((2*n, [(0, a, n), (n, a+n-1, n)]), False),
            ((2*n, [(0, a+n-1, n), (n, a, n)]), False),
            ((2*n, [(0, a, n), (n, a, n)]), False),
            ((n+1, [(0, a, n), (n, a+3, 1)]), False),
            ((n, [(0, 2, n)]), True), ((n, [(0, 1, n)]), False), ((n, [(0, 0, n)]), False),
            ((n, [(0, end-n, n)]), True), ((n, [(0, end-n+1, n)]), False),
            ((n, [(0, 0xffffffff, n)]), False), ((0, [(0, a, 0)]), False),
            ((2*n, [(0, a, n), (n+1, b, n-1)]), False), ((2*n, [(0, a, n), (n-1, b, n+1)]), False),
            ((2*n-1, [(0, a, n), (n, b, n)]), False), ((2*n+1, [(0, a, n), (n, b, n)]), False),
            ((2*n, [(n, b, n), (0, a, n)]), False), ((end-2, [(0, 2, end-2)]), True)):
        v, _ = load(extents.pack(*table))
        require(bool(v.file.count) == wanted, "extent boundary")
    many = [(i, 2 + 3*((i*7919) % extents.LIMIT), 1) for i in range(extents.LIMIT)]
    v, _ = load(extents.pack(extents.LIMIT, many))
    require(v.file.count == extents.LIMIT, "largest extent table")
    load(extents.pack(extents.LIMIT+1, many + [(extents.LIMIT, 100000, 1)]))
    require(outcomes[1] >= 6 and outcomes[0] > 300, "insufficient extent tables")

    # Read every page of a fragmented file and compare each command with the listing.
    reads = 0
    for trial in range(24):
        sizes = [rng.choice((1, 1, 2, 3, 4, 5, 7, 8, 31, 512)) for _ in range(rng.randrange(1, 60))]
        blocks, rows = scatter(sizes, rng)
        flat = [at + i for _, at, count in rows for i in range(count)]
        disk = {at: struct.pack("<QI", trial, i) * 341 + b"tail" for i, at in enumerate(flat)}
        v, held = load(extents.pack(blocks, rows))
        out = c.create_string_buffer(page+2)
        for number in range((blocks+3)//4 + 2):
            calls.clear()
            c.memset(out, 0x55, page+2)
            ok = page_read(v, epoch, number, c.addressof(out)+1, page)
            want = flat[number*4:number*4+4]
            require(ok == bool(want) and not v.busy and not v.failed, "file page range")
            require(out.raw[1:-1] == b"".join(disk[at] for at in want).ljust(page, b"\0") and
                    out.raw[:1] + out.raw[-1:] == b"UU", "wrong file contents")
            require([at + i for at, count in calls for i in range(count)] == want, "command outside the file")
            reads += len(calls)
        require(not page_read(v, epoch, (1 << 64) - 1, c.addressof(out)+1, page), "file page overflow")
        require(not page_read(v, epoch, 0, held, page), "extent table used as a buffer")

    # The same root image must read identically when Android scattered its blocks.
    header, disks = root_fixture()
    image = bytearray(4*MIB)
    image[:SECTOR] = header
    for i, raw in enumerate(disks, 1):
        image[i*MIB:i*MIB+len(raw)] = raw
    total, = struct.unpack_from("<Q", header, 16)
    pins = b"".join(sha256(raw).digest() for raw in disks)
    read, work, out = lib.madrid_root_read, c.create_string_buffer(page), c.create_string_buffer(page)
    count = lib.madrid_root_blocks
    count.argtypes, count.restype = [c.POINTER(Volume), U64, U32], U64
    for spare in (0, 1, -1):
        blocks, sizes = total//SECTOR + spare, []
        while sum(sizes) < blocks:
            sizes.append(min(blocks - sum(sizes), rng.choice((1, 2, 3, 5, 9, 33))))
        blocks, rows = scatter(sizes, rng)
        flat = [at + i for _, at, n in rows for i in range(n)]
        disk = {at: bytes(image[i*SECTOR:(i+1)*SECTOR]) for i, at in enumerate(flat)}
        v, held = load(extents.pack(blocks, rows))
        require(page_read(v, epoch, 0, out, page) and out.raw[:SECTOR] == header, "root header in a file")
        require(lib.madrid_root_decode(layout, epoch, out, SECTOR, sha256(header[:4064]).digest(), pins, v.root),
                "root map in a file")
        require(not attach(v, epoch, c.addressof(held)+1, len(held)-2, order, len(order)),
                "table replaced under a root")
        for i, raw in enumerate(disks):
            require(count(v, epoch, i) == (0 if spare < 0 else len(raw)//512), "root image exceeds its file")
            for first in range(len(raw)//512):
                n = min(32, len(raw)//512 - first)
                calls.clear()
                ok = read(v, epoch, i, first, out, n*512, work, page)
                want = raw[first*512:(first+n)*512] if spare >= 0 else bytes(n*512)
                require(ok == (spare >= 0) and out.raw[:n*512] == want, "scattered root sectors")
                require(all(at + j in disk for at, m in calls for j in range(m)), "root command outside the file")
    # Fail each command of one page split over four extents.
    blocks, rows = scatter([1, 1, 1, 1], rng)
    disk = {at: b"x"*SECTOR for _, at, _ in rows}
    for fail in range(1, 5):
        v, held = load(extents.pack(blocks, rows))
        calls.clear()
        require(not page_read(v, epoch, 0, out, page) and v.failed and len(calls) == fail and
                out.raw == bytes(page), "partial file page escaped")
        require(not page_read(v, epoch, 0, out, page) and len(calls) == fail, "failed file volume reused")
        v.file = FileMap()
        require(not attach(v, epoch, c.addressof(held)+1, len(held)-2, order, len(order)),
                "table on a failed volume")
    print(f"File extents: {outcomes[1]} tables accepted, {outcomes[0]} rejected. "
          f"{reads} commands stayed inside the file.")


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
    roots(lib, layout)
    files(lib, layout)


if __name__ == "__main__":
    exercise(c.CDLL(sys.argv[1]))

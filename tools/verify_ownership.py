# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2027, JohnsonGee

"""Run the compiled ownership check against a model of Android reusing F2FS blocks. Synthetic data only."""
import ctypes as c
from hashlib import sha256
import random
import struct
import sys

import extents
import ownership
from verify_storage import U64, Completion, Layout, Port, Receiver, Volume
from wiring import require

BLOCK, PAGE, EPOCH = ownership.BLOCK, ownership.PAGE, 1 << 40
FIRST = extents.check.LAYOUT["reference"]["first_lba"]
LAST = extents.check.LAYOUT["reference"]["last_lba"]


def rows_of(blocks):
    rows = []
    for i, at in enumerate(blocks):
        if rows and rows[-1][1] + rows[-1][2] == at:
            rows[-1][2] += 1
        else:
            rows.append([i, at, 1])
    return [tuple(r) for r in rows]


class Kernel:
    """Call madrid_data_owned on a sparse raw partition and reject anything but bounded READ(16)."""
    def __init__(self, lib):
        self.check, self.attach = lib.madrid_data_owned, lib.madrid_file_open
        self.check.argtypes = [c.POINTER(Volume), U64, c.c_void_p, c.c_size_t, c.c_void_p, c.c_size_t]
        self.attach.argtypes = [c.POINTER(Volume), U64, c.c_void_p, c.c_size_t, c.c_void_p, c.c_size_t]
        self.check.restype = self.attach.restype = c.c_bool
        self.order = (c.c_uint16 * extents.LIMIT)()
        self.work = (c.c_uint8 * (2*PAGE + 4))()
        self.receive = Receiver(self.read)
        self.raw, self.calls, self.fail = {}, [], 0

    def read(self, _, generation, lun, command, target, length, result):
        cmd = c.string_at(command, 16)
        lba, count = struct.unpack_from(">QI", cmd, 2)
        self.calls += range(lba - FIRST, lba - FIRST + count)
        if (generation != EPOCH or lun or not 1 <= count <= 4 or length != count*BLOCK or
                cmd != struct.pack(">BBQIBB", 0x88, 0, lba, count, 0, 0)):
            return False
        c.memmove(target, b"".join(self.raw.get(lba - FIRST + i, bytes(BLOCK)) for i in range(count)), length)
        result[0] = Completion(EPOCH, length, 0, 0, 0, 0)
        return len(self.calls) != self.fail

    def owned(self, raw, table, root, fail=0):
        # An odd table address proves that the kernel makes no alignment assumption.
        held, base = c.create_string_buffer(b"!" + table), c.create_string_buffer(root)
        volume = Volume(Port(EPOCH, self.receive, None), Layout(EPOCH, FIRST, LAST, BLOCK, 36))
        require(self.attach(volume, EPOCH, base, len(root), self.order, len(self.order)), "root file table")
        before = bytes(volume.file)
        self.raw, self.fail = raw, fail
        self.calls.clear()
        c.memset(self.work, 0x55, len(self.work))
        ok = self.check(volume, EPOCH, c.addressof(held)+1, len(table), c.addressof(self.work)+2, 2*PAGE)
        require(bytes(volume.file) == before and not volume.busy and not volume.root.generation and
                held.raw[1:-1] == table, "ownership check changed its inputs")
        require(volume.failed == bool(fail and len(self.calls) >= fail) and not (ok and volume.failed),
                "ownership read failure")
        work = bytes(self.work)
        require(work[:2] + work[-2:] == b"UUUU", "ownership workspace bounds")
        require(work[2:-2] == bytes(2*PAGE), "checkpoint copy left in the workspace")
        return ok


class Android:
    """Enough of F2FS (Linux v6.18, fs/f2fs) to decide who owns a block after any history.

    __next_free_blkoff and get_new_segment: only blocks unused now and in the last checkpoint are allocated.
    do_checkpoint: the version grows and block 0 of the other pack is rewritten before the commit block.
    f2fs_expand_inode_data: a pinned file gets whole segments, and nothing is written to them.
    f2fs_gc_pinned_control: a pinned file can lose its pin and then move.
    Model segments hold 8 blocks instead of 512. The packs keep their real distance."""
    SEGMENT, PACK, MAIN, COUNT = 8, 512, 4096, 40

    def __init__(self, rng, early=False):
        self.rng, self.early, self.raw, self.inode, self.commits = rng, early, {}, 0, 0
        self.format()

    def format(self):
        self.key, self.version, self.pack = self.rng.randbytes(16), self.rng.getrandbits(31), 0
        self.files, self.pinned = {}, set()
        if self.rng.random() < 0.5:
            self.raw.clear()
        self.saved = {}, set()
        self.commit()
        self.raw[self.PACK + 512*self.pack] = self.cipher(self.PACK + 512*self.pack, bytes(BLOCK))

    def cipher(self, block, plain):
        # As with XTS, a changed 16-byte unit changes only its own ciphertext.
        return b"".join(sha256(struct.pack("<16sQH", self.key, block, i) + plain[i:i+16]).digest()[:16]
                        for i in range(0, BLOCK, 16))

    def used(self, files):
        return {b: i for i, blocks in files.items() for b in blocks}

    def commit(self, whole=True, version=1):
        """Write one checkpoint. A torn one replaces block 0 of the pack but never becomes current."""
        self.version += version
        used = self.used(self.files)
        plain = struct.pack("<QQQ", self.version, self.SEGMENT*self.COUNT, len(used))
        plain += sha256(repr(sorted(used)).encode()).digest()
        at = self.PACK + 512*self.pack
        self.raw[at] = self.cipher(at, plain.ljust(BLOCK, b"\0"))
        self.commits += 1
        if whole:
            self.pack ^= 1
            dropped = self.used(self.saved[0]).keys() - used.keys()
            self.saved = dict(self.files), set(self.pinned)
            for block in dropped:
                if self.rng.random() < 0.3:     # Discard may or may not clear freed blocks.
                    self.raw.pop(block, None)

    def crash(self):
        self.files, self.pinned = dict(self.saved[0]), set(self.saved[1])

    def write(self, blocks):
        for at in blocks:
            self.raw[at] = self.rng.randbytes(16) * 256

    def allocate(self, count, whole):
        busy = self.used(self.files).keys() | (set() if self.early else self.used(self.saved[0]).keys())
        segments = [range(self.MAIN + i*self.SEGMENT, self.MAIN + (i+1)*self.SEGMENT) for i in range(self.COUNT)]
        empty = [s for s in segments if not busy.intersection(s)]
        if whole:
            empty = empty[:count // self.SEGMENT] if self.rng.random() < 0.6 else self.rng.sample(
                empty, min(len(empty), count // self.SEGMENT))
            found = [b for s in empty for b in s]
        elif self.rng.random() < 0.5:
            found = [b for s in empty for b in s][:count]
        else:
            found = [b for s in segments for b in s if b not in busy][:count]
        return found if len(found) == count else None

    def create(self, count, pinned=False, written=True):
        blocks = self.allocate(count, pinned)
        if not blocks:
            return None
        self.inode += 1
        self.files[self.inode] = blocks
        if pinned:
            self.pinned.add(self.inode)
        if written:
            self.write(blocks)
        return self.inode

    def remove(self, inode):
        self.files.pop(inode, None)
        self.pinned.discard(inode)

    def step(self, data):
        rng = self.rng
        victim = rng.choice(list(self.files) or [0])
        op = rng.choices(("commit", "torn", "crash", "write", "reserve", "remove", "rewrite", "move", "unpin",
                          "lose", "fsck", "format"), (9, 2, 4, 14, 8, 8, 10, 6, 2, 6, 1, 1))[0]
        if op == "commit":
            self.commit()
        elif op == "torn":
            self.commit(whole=False)
            self.crash()
        elif op == "crash":
            self.crash()
        elif op == "write":
            self.create(rng.randrange(1, 20))
        elif op == "reserve":       # An OTA snapshot from libfiemap: allocated and pinned, never zeroed.
            self.create(self.SEGMENT * rng.randrange(1, 6), pinned=True, written=False)
        elif op in ("remove", "lose"):
            self.remove(data if op == "lose" else victim)
        elif op == "unpin":
            self.pinned.discard(victim)
        elif op in ("rewrite", "move") and victim in self.files:
            blocks = self.files[victim]
            if victim in self.pinned:
                if op == "rewrite":
                    self.write(rng.sample(blocks, 1))
            elif fresh := self.allocate(len(blocks), False):
                self.files[victim] = fresh
                self.write(fresh)
        elif op == "fsck":          # Drops a damaged file and repairs the pack without a new version.
            self.crash()
            if victim in self.files:
                self.remove(victim)
                self.pack ^= 1
                self.commit(version=0)
        elif op == "format":
            self.format()
        return op


def seal(phone, inode, table):
    """The documented order: check, last checkpoint, check, copy both packs, write the seal."""
    blocks = phone.files.get(inode)
    require(inode in phone.pinned and rows_of(blocks) == extents.unpack(table)[1], "sealing a file that moved")
    phone.commit()
    copies = [phone.raw[phone.PACK], phone.raw[phone.PACK + 512]]
    page = ownership.seal(table, phone.PACK, copies)
    for i, at in enumerate(blocks[:4]):
        phone.raw[at] = page[i*BLOCK:(i+1)*BLOCK]


def histories(kernel, seeds, early=False):
    """Boot the kernel after every step. Return accepted, refused, intact-but-lost and wrong answers."""
    counts = dict.fromkeys(("accepted", "refused", "misleading", "wrong"), 0)
    seen = set()
    for number in seeds:
        phone = Android(random.Random(number), early)
        rng = phone.rng
        root = phone.create(24, pinned=True)
        root_rows = rows_of(phone.files[root])
        root_table = extents.pack(24, root_rows)
        known, data = {}, None      # The latest file and seal for each table still held by a loader.

        def boot():
            for table, (inode, total) in list(known.items())[-3:]:
                rows = extents.unpack(table)[1]
                blocks = [at + i for _, at, n in rows for i in range(n)]
                page = b"".join(phone.raw.get(b, bytes(BLOCK)) for b in blocks[:4])
                live = [phone.raw.get(phone.PACK + 512*i, bytes(BLOCK)) for i in range(2)]
                ok = kernel.owned(phone.raw, table, root_table)
                now, saved = phone.used(phone.files), phone.used(phone.saved[0])
                safe = all(saved.get(b) == inode and now.get(b, inode) == inode for b in blocks)
                require(ok == ownership.matches(page, table, live, root_rows), "ownership parity")
                # The content of a lost file can survive, so a marker inside it proves nothing.
                copies = [page[BLOCK:2*BLOCK], page[2*BLOCK:3*BLOCK]]
                counts["misleading"] += not safe and ownership.matches(page, table, copies, root_rows)
                counts["wrong"] += ok and not safe
                counts["accepted" if ok else "refused"] += 1
                require(not ok or phone.commits == total, "accepted after a later checkpoint")

        for _ in range(60):
            if data not in phone.files and rng.random() < 0.5:
                data = phone.create(phone.SEGMENT * rng.randrange(1, 6), pinned=True, written=False)
            if data in phone.pinned and rng.random() < 0.3:
                table = extents.pack(len(phone.files[data]), rows_of(phone.files[data]))
                seal(phone, data, table)
                known.pop(table, None)
                known[table] = data, phone.commits
                free = not {b for _, at, n in root_rows for b in range(at, at+n)}.intersection(phone.files[data])
                require(kernel.owned(phone.raw, table, root_table) == free, "freshly sealed file")
                phone.write(phone.files[data][4:] if free else [])      # iOS uses its own blocks only.
                boot()
            seen.add(phone.step(data))
            boot()
    require(len(seen) == 12, "an Android event was never tried")
    return counts


def boundaries(kernel):
    rng = random.Random(1809)
    copies = [rng.randbytes(BLOCK), rng.randbytes(BLOCK)]
    pack, root = 512, [(0, 90000, 64)]
    base = extents.pack(64, root)
    outcomes = [0, 0]

    def disk(rows, page, at=pack, live=copies):
        flat = [b + i for _, b, n in rows for i in range(n)]
        raw = {b: page[i*BLOCK:(i+1)*BLOCK] for i, b in enumerate(flat[:4])}
        return raw | {at: live[0], at + 512: live[1]}

    def expect(wanted, rows, page, table=None, at=pack, live=copies, root=root):
        table = table or extents.pack(sum(r[2] for r in rows), rows)
        raw = disk(rows, page, at, live)
        held = b"".join(raw.get(b + i, bytes(BLOCK)) for _, b, n in rows for i in range(n))[:PAGE].ljust(PAGE, b"\0")
        named, = struct.unpack_from("<I", held, 28)
        now = [raw.get(named + i, bytes(BLOCK)) for i in (0, 512)]
        got = kernel.owned(raw, table, extents.pack(sum(r[2] for r in root), root))
        require(got == wanted == ownership.matches(held, table, now, root), "ownership boundary")
        outcomes[got] += 1

    def made(rows, at=pack, live=copies):
        return ownership.seal(extents.pack(sum(r[2] for r in rows), rows), at, live)

    def fixed(page):
        return page[:16] + struct.pack("<I", ownership.crc(page)) + page[20:]

    # Four commands read the scattered seal page and two read the packs.
    rows = [(0, 5000, 1), (1, 3000, 1), (2, 7000, 1), (3, 2000, 1), (4, 40000, 60)]
    page, table = made(rows), extents.pack(64, rows)
    expect(True, rows, page)
    require(kernel.calls == [5000, 3000, 7000, 2000, 512, 1024], "ownership commands")
    for fail in range(1, 7):
        require(not kernel.owned(disk(rows, page), table, base, fail) and len(kernel.calls) == fail,
                "ownership continued after a failed read")
    for at in (*range(64), 4095, 4096, 8191, 8192, 12287, 12288, 16383, *rng.sample(range(PAGE), 200)):
        bad = bytearray(page)
        bad[at] ^= 1 << rng.randrange(8)
        expect(False, rows, bytes(bad))
        expect(16 <= at < 20, rows, fixed(bytes(bad)))      # Recomputing the CRC undoes damage to it.
    for i in range(2):
        for at in (0, 7, 4095):
            live = [bytearray(x) for x in copies]
            live[i][at] ^= 1
            expect(False, rows, page, live=[bytes(x) for x in live])
    expect(False, rows, page, live=copies[::-1])
    expect(False, rows, fixed(page[:BLOCK] + copies[0]*2 + bytes(BLOCK)), live=[copies[0]]*2)
    expect(False, rows, bytes(PAGE))
    # The seal of another table never fits, even when both files start in the same blocks.
    for other in (rows[:4] + [(4, 40001, 60)], rows[:4] + [(4, 40000, 59)], rows[:4] + [(4, 40000, 30), (34, 50000, 30)]):
        expect(False, other, page)
        expect(True, other, made(other))
    # Area limits. F2FS places files after both packs, and page 0 holds only the seal.
    for start, at, wanted in ((1536, 512, True), (1535, 512, False), (1026, 2, True), (1026, 3, False)):
        low = [(0, start, 5)]
        table = extents.pack(5, low)
        page = fixed(ownership.HEADER.pack(ownership.MAGIC, 1, struct.unpack_from("<I", table, 16)[0], 0, 5,
                                           extents.span(), at).ljust(BLOCK, b"\0") + b"".join(copies) + bytes(BLOCK))
        expect(wanted, low, page, at=at)
    one = [(0, 5000, 8)]
    expect(False, one, fixed(made(one)[:28] + struct.pack("<I", 1) + made(one)[32:]), at=1)
    expect(False, one, fixed(made(one)[:28] + b"\xff"*4 + made(one)[32:]))
    expect(False, one, made(one), root=[(0, 1535, 4)])
    expect(True, one, made(one), root=[(0, 1536, 4)])
    header = made(one)
    small = [(0, 5000, 4)]
    table = extents.pack(4, small)
    expect(False, small, fixed(header[:12] + table[16:20] + header[16:20] + struct.pack("<I", 4) + header[24:]))
    # The two files may touch but never overlap, in any order.
    for at, n, wanted in ((4999, 1, True), (4999, 2, False), (5008, 1, True), (5007, 1, False), (5003, 1, False),
                          (4000, 1000, True), (4000, 1001, False), (4000, 3000, False), (5000, 8, False)):
        expect(wanted, one, made(one), root=[(0, 9000, 7), (7, at, n)])
        expect(wanted, one, made(one), root=[(0, at, n), (n, 9000, 7)])
    count = extents.LIMIT
    comb = [(i, 4096 + 2*((i*7919) % count), 1) for i in range(count)]
    gaps = [(i, b + 1, 1) for i, b, _ in comb[::-1]]
    gaps = [(i, b, 1) for i, (_, b, _) in enumerate(gaps)]
    expect(True, comb, made(comb), root=gaps)
    for i in (0, count//2, count-1):
        expect(False, comb, made(comb), root=gaps[:i] + [(i, gaps[i][1] - 1, 1)] + gaps[i+1:])
    return outcomes


def arguments(kernel):
    rows, copies = [(0, 5000, 8)], [b"a"*BLOCK, b"b"*BLOCK]
    table = extents.pack(8, rows)
    page = ownership.seal(table, 512, copies)
    kernel.raw = {5000 + i: page[i*BLOCK:(i+1)*BLOCK] for i in range(4)} | {512: copies[0], 1024: copies[1]}
    held = c.create_string_buffer(table)
    root = c.create_string_buffer(extents.pack(8, [(0, 9000, 8)]))
    work = c.addressof(kernel.work) + 2
    fresh = Volume(Port(EPOCH, kernel.receive, None), Layout(EPOCH, FIRST, LAST, BLOCK, 36))
    volume = Volume.from_buffer_copy(fresh)
    require(kernel.attach(volume, EPOCH, root, len(root)-1, kernel.order, len(kernel.order)), "root file table")
    good = [volume, EPOCH, held, len(table), work, 2*PAGE]
    kernel.calls.clear()
    kernel.fail = 0
    require(kernel.check(*good) and len(kernel.calls) == 6, "ownership baseline")
    for index, value in ((0, None), (0, fresh), (1, 0), (1, EPOCH+1), (2, None), (3, len(table)-1), (3, 0),
                         (4, None), (4, work+1), (4, c.addressof(volume)), (4, c.addressof(held)),
                         (4, volume.file.rows), (5, 2*PAGE-1), (5, PAGE), (5, 0)):
        kernel.calls.clear()
        require(not kernel.check(*good[:index], value, *good[index+1:]) and not kernel.calls,
                f"ownership accepted argument {index}")
    for name in ("busy", "failed"):
        setattr(volume, name, True)
        require(not kernel.check(*good) and not kernel.calls, "ownership ignored the volume state")
        setattr(volume, name, False)
    volume.layout.generation += 1
    require(not kernel.check(*good) and not kernel.calls, "ownership used a stale layout")
    volume.layout.generation -= 1
    c.memmove(work + 64, table, len(table))
    require(not kernel.check(volume, EPOCH, work + 64, *good[3:]) and not kernel.calls,
            "extent table inside the ownership workspace")
    require(kernel.check(*good), "ownership state after refusals")


def superblock():
    raw = bytearray(BLOCK)
    struct.pack_into("<I2H4I", raw, 1024, 0xF2F52010, 1, 16, 9, 3, 12, 9)
    struct.pack_into("<Q", raw, 1024+36, extents.span())
    struct.pack_into("<6I", raw, 1024+72, 512, 512, 1536, 20000, 60000, 300000)
    require(ownership.checkpoint(bytes(raw)) == 512, "checkpoint address")
    for at, form, value in ((0, "<I", 0), (16, "<I", 14), (20, "<I", 10), (36, "<Q", extents.span()+1), (72, "<I", 1024),
                            (76, "<I", 1), (80, "<I", 1535), (92, "<I", 1536), (92, "<I", extents.span())):
        bad = raw.copy()
        struct.pack_into(form, bad, 1024+at, value)
        try:
            ownership.checkpoint(bytes(bad))
        except ValueError:
            continue
        require(False, f"accepted a bad superblock field at {at}")


def exercise(lib):
    kernel = Kernel(lib)
    superblock()
    arguments(kernel)
    refused, accepted = boundaries(kernel)
    require(accepted >= 15 and refused > 500, "insufficient ownership boundaries")
    counts = histories(kernel, range(200))
    require(not counts["wrong"], "the kernel claimed blocks that Android had given away")
    require(counts["accepted"] > 1000 and counts["refused"] > 10000 and counts["misleading"] > 100,
            f"insufficient ownership histories {counts}")
    # Without F2FS's rule the same check must be seen to fail, or the model proves nothing.
    broken = histories(kernel, range(1000, 1060), early=True)
    require(broken["wrong"] > 0, "the model cannot detect early reuse")
    print(f"Data file ownership: {accepted} boundaries accepted, {refused} refused. 200 Android histories: "
          f"{counts['accepted']} boots accepted, {counts['refused']} refused, none wrong. In {counts['misleading']} "
          f"refused boots the seal was intact although the file was lost.")


if __name__ == "__main__":
    exercise(c.CDLL(sys.argv[1]))

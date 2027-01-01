# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2027, JohnsonGee

"""Age real F2FS volumes in throwaway Linux guests and check madrid_data_owned after every step and every write.

Needs two Debian packages, which are verified by SHA-256 and only unpacked. Uses generated disks only."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
from hashlib import sha256
import json
import lzma
import os
from pathlib import Path
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/"tools"))
import extents
import ownership
import verify_ownership
from wiring import DEVICE, require

# https://deb.debian.org/debian/pool/main/l/linux-signed-arm64/ and /f/f2fs-tools/
LINUX = ("linux-image-6.18.15+deb13-arm64_6.18.15-1~bpo13+1_arm64.deb",
         "219d3ec8b0ca52ad0da5c0f95e42375ac5bf688800ec327ec8426ed92847ccae")
TOOLS = ("f2fs-tools_1.16.0-1.1+b1_amd64.deb", "2470227305f92e0399147bd5f74a4b1c423d081a61ce705c0e689f2b408ead9e")
MODULES = ("virtio_mmio", "virtio_blk", "aes_ce_blk", "dm_mod", "dm_crypt", "dm_log_writes", "quota_v2", "f2fs")
BLOCK, MIB = 4096, 1 << 20
# Include drivers/md/dm-log-writes.c: one 512-byte entry, then its data.
LOG_MAGIC, DISCARD, MARK = 0x6a736677736872, 4, 8


def unpack(package, expected, out):
    require(sha256(package.read_bytes()).hexdigest() == expected[1], f"{package.name} is not {expected[0]}")
    subprocess.run(["dpkg-deb", "-x", package, out], check=True)


def modules(root):
    found = {p.name.split(".")[0].replace("-", "_"): p for p in root.rglob("*.ko.xz")}
    order = {}

    def need(name):
        if name not in order:
            raw = lzma.decompress(found[name].read_bytes())
            for other in re.search(rb"\0depends=([^\0]*)\0", raw)[1].decode().split(","):
                if other:
                    need(other.replace("-", "_"))
            order[name] = raw
    for name in MODULES:
        need(name)
    return list(order.values())


def archive(files):
    """Write a newc cpio archive."""
    out = bytearray()
    for i, (name, mode, data) in enumerate([*files, ("TRAILER!!!", 0, b"")], 1):
        name = name.encode() + b"\0"
        fields = (i, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name), 0)
        out += b"070701" + b"".join(b"%08x" % x for x in fields) + name
        out += bytes(-len(out) % 4) + data
        out += bytes(-len(out) % 4)
    return bytes(out)


def build(work, linux):
    subprocess.run(["clang", "--target=aarch64-linux-gnu", "-std=c11", "-O2", "-ffreestanding", "-fno-stack-protector",
                    "-static", "-nostdlib", "-fuse-ld=lld", "-Wall", "-Wextra", "-Werror", "-o", work/"init",
                    HERE/"f2fs_guest.c"], check=True)
    files = [("k", 0o40700, b""), ("init", 0o100700, (work/"init").read_bytes())]
    files += [(f"k/{i:02}", 0o100600, raw) for i, raw in enumerate(modules(linux))]
    (work/"initrd").write_bytes(archive(files))
    shutil.copy(next((linux/"boot").glob("vmlinuz-*")), work/"kernel")
    subprocess.run(["clang", "-std=c11", "-O2", "-fPIC", "-shared", DEVICE/"drivers/MadridStorage.c",
                    "-o", work/"storage.so"], check=True)


def guest(work, home, disks, arguments, limit):
    command = ["qemu-system-aarch64", "-machine", "virt", "-cpu", "cortex-a76", "-smp", "2", "-m", "768", "-nodefaults",
               "-no-reboot", "-display", "none", "-nic", "none", "-serial", "stdio", "-kernel", work/"kernel",
               "-initrd", work/"initrd", "-append", "console=ttyAMA0 quiet loglevel=4 panic=-1 " + arguments]
    for i, path in enumerate(disks):
        command += ["-drive", f"file={path},format=raw,if=none,id=d{i},discard=unmap,cache=unsafe",
                    "-device", f"virtio-blk-device,drive=d{i}"]
    # virtio-mmio slots are probed from the last one, so the guest would see the disks in reverse.
    first = command.index("-drive") if disks else len(command)
    pairs = [command[i:i+4] for i in range(first, len(command), 4)]
    command = command[:first] + [x for pair in reversed(pairs) for x in pair]
    log = subprocess.run(command, cwd=home, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                         timeout=limit).stdout.replace("\r", "")
    (home/"uart.log").write_text(log, "utf8")
    require("F2FS END\n" in log and "FAIL" not in log and "Oops" not in log and "BUG" not in log,
            f"guest failed\n{log[-3000:]}")
    return log


def entries(path):
    """Yield (flags, first byte, bytes, file offset or mark) in the order the writes were completed."""
    with path.open("rb") as log:
        magic, version, count, size = struct.unpack("<3QI", log.read(28))
        require((magic, version, size) == (LOG_MAGIC, 1, 512), "write log header")
        at = size
        for _ in range(count):
            log.seek(at)
            sector, sectors, flags, length = struct.unpack("<4Q", log.read(32))
            note = log.read(length).decode() if flags & MARK else at + size
            yield flags, sector*size, sectors*size, note
            at += size + (0 if flags & DISCARD else sectors*size)


def copy(source, target):
    subprocess.run(["cp", "--sparse=always", source, target], check=True)


class Raw:
    """Read-through view of the replayed disk, in the form that verify_ownership.Kernel expects."""
    def __init__(self, fd):
        self.fd = fd

    def get(self, block, default=None):
        return os.pread(self.fd, BLOCK, block*BLOCK) or default


def empty(path, length=extents.span()*BLOCK):
    with path.open("wb") as out:
        out.truncate(length)


def rows_of(text):
    rows, cursor = [], 0
    for at, count in re.findall(r" (\d+):(\d+)", text):
        rows.append((cursor, int(at), int(count)))
        cursor += int(count)
    return cursor, rows


def replay(home, log, lib, base, tools, size, rng, wanted):
    """Cut the power after every single write. Return counts and some images for a real mount."""
    image = home/"replay.img"
    if base:
        copy(base, image)
    else:
        empty(image)
    kernel = verify_ownership.Kernel(lib)
    punch = ctypes.CDLL(None, use_errno=True).fallocate
    punch.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int64, ctypes.c_int64]
    root = extents.pack(*rows_of(re.search(r"F2FS ROOT(.*)\n", log)[1]))
    tables = [rows_of(x) for x in re.findall(r"F2FS TABLE \d+(.*)\n", log)]
    counts = dict.fromkeys(("writes", "accepted", "refused", "foreign", "cautious", "repaired"), 0)
    table = rows = None
    own = foreign = False
    saved = []
    fd, source = os.open(image, os.O_RDWR), os.open(home/"log.img", os.O_RDONLY)
    try:
        for flags, start, length, note in entries(home/"log.img"):
            if flags & MARK:
                own = note[:3] in ("new", "ios")
                if note.startswith("new"):
                    _, rows = tables[int(note[3:]) - 1]
                    table, foreign = extents.pack(*tables[int(note[3:]) - 1]), False
                continue
            if not length:
                continue
            if flags & DISCARD:
                require(not punch(fd, 3, start, length), "discard")     # PUNCH_HOLE | KEEP_SIZE
            else:
                os.pwrite(fd, os.pread(source, length, note), start)
            counts["writes"] += 1
            if table is None:
                continue
            foreign |= not own and any(start < (at+n)*BLOCK and at*BLOCK < start+length for _, at, n in rows)
            raw = Raw(fd)
            ok = kernel.owned(raw, table, root)
            page = b"".join(raw.get(b) for b in [at + i for _, at, n in rows for i in range(n)][:4])
            pack, = struct.unpack_from("<I", page, 28)
            live = [raw.get(pack + i, bytes(BLOCK)) for i in (0, 512)] if pack + 512 < extents.span() else [b"", b""]
            require(ok == ownership.matches(page, table, live, extents.unpack(root)[1]), "replay parity")
            require(not ok or not foreign, "Android overwrote a block while the kernel still accepted the file")
            counts["accepted" if ok else "refused"] += 1
            counts["foreign"] += foreign
            copies = [page[BLOCK:2*BLOCK], page[2*BLOCK:3*BLOCK]]
            counts["cautious"] += not ok and not foreign and ownership.matches(page, table, copies)
            if len(saved) < wanted and not own and rng.random() < (0.06 if ok else 0.005):
                name = home/f"crash{len(saved)}.img"
                copy(image, name)
                if base and rng.random() < 0.5:     # Android checks the volume before it mounts it.
                    subprocess.run([tools/"usr/sbin/fsck.f2fs", "-f", "-y", name], stdout=subprocess.PIPE)
                    with name.open("rb") as fixed:
                        ok = kernel.owned(Raw(fixed.fileno()), table, root)
                    counts["repaired"] += 1
                saved.append((name, ok, rows))
        if base and table:      # A factory reset without discard can leave the whole file behind.
            subprocess.run([tools/"usr/sbin/mkfs.f2fs", "-g", "android", "-t", "0", "-f", image,
                            str(size//512)], check=True, stdout=subprocess.PIPE)
            require(not kernel.owned(Raw(fd), table, root), "accepted a file after a format")
    finally:
        os.close(fd)
        os.close(source)
    image.unlink()
    return counts, saved


def trial(work, tools, seed, steps, encrypted, size, crashes, limit):
    with tempfile.TemporaryDirectory(prefix=f"f2fs-{seed}-", dir=work) as tmp:
        home = Path(tmp)
        fresh = home/"fresh.img"
        empty(fresh)
        empty(home/"disk.img")
        empty(home/"log.img", 8 << 30)
        # A small volume at the start of the partition makes Android reuse its blocks soon.
        subprocess.run([tools/"usr/sbin/mkfs.f2fs", "-g", "android", "-f", fresh, str(size//512)],
                       check=True, stdout=subprocess.PIPE)
        with fresh.open("rb") as source:
            pack = ownership.checkpoint(source.read(BLOCK))
        disks = ["disk.img", "log.img"]
        if encrypted:
            disks.append("fresh.img")
        else:
            copy(fresh, home/"disk.img")
        log = guest(work, home, disks, f"madrid.seed={seed} madrid.steps={steps} madrid.crypt={int(encrypted)}", limit)
        result = {k: int(v) for k, v in re.findall(r" (\w+)=(\d+)", re.search(r"F2FS DONE(.*)\n", log)[1])}
        lib = ctypes.CDLL(str(work/"storage.so"))
        counts, saved = replay(home, log, lib, None if encrypted else fresh, tools, size, random.Random(seed),
                               crashes)
        (home/"log.img").unlink()
        survived = 0
        if saved:
            audit = guest(work, home, [p.name for p, *_ in saved],
                          f"madrid.audit={len(saved)} madrid.crypt={int(encrypted)}", limit)
            found = re.findall(r"F2FS AUDIT (\d+) (\d)(.*)\n", audit)
            require(len(found) == len(saved), "missing crash image")
            for (_, ok, rows), (_, pinned, text) in zip(saved, found):
                require(not ok or pinned == "1" and rows_of(text)[1] == rows, "accepted file did not survive the crash")
                survived += ok
        return dict(seed=seed, encrypted=encrypted, size=size, pack=pack, guest=result, replay=counts,
                    crash_mounts=len(saved), accepted_mounts=survived)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--linux", type=Path, required=True, help=LINUX[0])
    cli.add_argument("--f2fs-tools", type=Path, required=True, help=TOOLS[0])
    cli.add_argument("--output", type=Path, required=True, help="New JSON report")
    cli.add_argument("--seeds", type=int, default=24)
    cli.add_argument("--first-seed", type=int, default=1)
    cli.add_argument("--steps", type=int, default=150)
    cli.add_argument("--mib", type=int, default=128, help="F2FS size inside the userdata range")
    cli.add_argument("--full-size", action="store_true", help="Fill the whole userdata range")
    cli.add_argument("--jobs", type=int, default=6)
    cli.add_argument("--limit", type=int, default=120, help="Seconds allowed for one guest")
    args = cli.parse_args()
    require(not args.output.exists(), "the report already exists")
    size = extents.span()*BLOCK if args.full_size else args.mib*MIB
    with tempfile.TemporaryDirectory(prefix="madrid-f2fs-") as tmp:
        work = Path(tmp)
        unpack(args.linux, LINUX, work/"linux")
        unpack(args.f2fs_tools, TOOLS, work/"tools")
        build(work, work/"linux")
        seeds = range(args.first_seed, args.first_seed + args.seeds)
        with ThreadPoolExecutor(args.jobs) as pool:
            # Every third volume is encrypted below F2FS, as dm-default-key does on Android.
            runs = list(pool.map(lambda s: trial(work, work/"tools", s, args.steps, not args.full_size and s % 3 == 0,
                                                 size, 0 if args.full_size else 16, args.limit), seeds))
    total = {}
    for run in runs:
        for group in ("guest", "replay"):
            for k, v in run[group].items():
                total[f"{group}_{k}"] = total.get(f"{group}_{k}", 0) + v
        for k in ("crash_mounts", "accepted_mounts"):
            total[k] = total.get(k, 0) + run[k]
    require(args.full_size or total["guest_misleading"] and total["accepted_mounts"],
            f"Android never reused a sealed block, or no crash kept the file: {total}")
    args.output.write_text(json.dumps(dict(linux=LINUX, f2fs_tools=TOOLS, steps=args.steps, total=total, runs=runs,
                                           hardware_tested=False), indent=2) + "\n", "utf8")
    print(json.dumps(total))


if __name__ == "__main__":
    main()

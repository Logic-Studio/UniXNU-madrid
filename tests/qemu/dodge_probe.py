"""Test one development Data file's content block through two ARM64 EL1 boots.

Only a freshly materialized private copy is writable by QEMU. This does not
mount APFS or exercise filesystem metadata, XNU, or a physical device.
"""
import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import block_events
import dodge_store
from dodge_store import IMAGE_BYTES, PAGE
from qmp import require
import virtio_guest

SEED = b"MADRID-DODGE-DATA-24A446-SEED\n".ljust(PAGE, b"\0")
MARKER = b"MADRID-DODGE-DATA-24A446-COLD-BOOT\n".ljust(PAGE, b"\0")


def build(work):
    return virtio_guest.compile_guest(work, "dodge")


def locate(image, seed_hash):
    """Find the only aligned test page and predict the complete post-write image."""
    before, after = sha256(), sha256()
    offset = None
    with image.open("rb") as stream:
        for start in range(0, IMAGE_BYTES, 1 << 20):
            chunk = stream.read(1 << 20)
            require(len(chunk) == 1 << 20, "Short Data copy")
            before.update(chunk)
            pos = chunk.find(SEED)
            while pos >= 0:
                if pos % PAGE == 0:
                    require(offset is None, "Multiple Data test pages")
                    offset = start + pos
                    chunk = chunk[:pos] + MARKER + chunk[pos + PAGE:]
                pos = chunk.find(SEED, pos + 1)
            after.update(chunk)
    require(offset is not None, "Missing aligned Data test page")
    require(before.hexdigest() == seed_hash, "Working image differs from the seed")
    return offset, after.hexdigest()


def _boot(work, qemu, elf, info, offset, *, cold):
    phase, filename = ("cold", "restored.apfs") if cold else ("write", "session.apfs")
    with (work / (phase + ".bin")).open("xb") as control:
        control.write(struct.pack("<4sIQ", b"MDG1", cold, offset))
    devices = ["-device", f"loader,file={phase}.bin,addr=0x41000000,force-raw=on",
               "-drive", f"file={filename},format=raw,if=none,id=data,readonly={'on' if cold else 'off'}",
               "-device", "virtio-blk-device,drive=data,logical_block_size=4096,physical_block_size=4096",
               *block_events.OPTIONS, "-D", phase + ".trace"]
    # Never forward a user-supplied disk path to QEMU. Check the identity from
    # prepare() immediately before opening the private file in the new directory.
    meta = (work / filename).lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_size == IMAGE_BYTES and
            not getattr(meta, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT and
            info["working_id"] == f"{meta.st_dev:x}-{meta.st_ino:x}", "Foreign Data working file")
    with (work / (phase + ".serial")).open("xb") as serial:
        subprocess.run(virtio_guest.command(qemu, elf, devices), cwd=work, stdin=subprocess.DEVNULL,
                       stdout=serial, check=True, timeout=30)
    line = (work / (phase + ".serial")).read_text(encoding="ascii").strip()
    expected = "PASS cold read" if cold else "PASS seed write flush read"
    require(line == expected, f"{phase} EL1 probe failed: {line}")
    events = block_events.groups((work / (phase + ".trace")).read_text(encoding="ascii"), None)
    operations = ["read"] if cold else ["read", "write", "read"]
    require(events == ([(offset, offset + PAGE, True, operation) for operation in operations],),
            f"{phase} QEMU block trace did not match the requested page")
    return dict(serial=line, block_requests=operations, readonly=cold, image=filename)


def run(work, qemu, elf, seed):
    """Create all writable files inside an exclusively created output directory."""
    work.mkdir(mode=0o777 if os.name == "nt" else 0o700, parents=True, exist_ok=False)
    work = work.resolve()
    elf = elf.resolve(strict=True) if elf else build(work)
    store, session, restored = work / "data.store", work / "session.apfs", work / "restored.apfs"
    initial = dodge_store.prepare(seed, store, session)
    require(initial["generation"] == initial["saved_pages"] == 0, "Expected a new SHNGDATA store")
    # Drain all 512 MiB of host-side seeding before timing the guest page flush.
    with session.open("r+b") as stream:
        os.fsync(stream.fileno())
    offset, expected = locate(session, initial["seed_sha256"])
    first = _boot(work, qemu, elf, initial, offset, cold=False)
    with session.open("rb") as stream:
        require(file_digest(stream, "sha256").hexdigest() == expected, "Unexpected Data changes")
    saved = dodge_store.commit(seed, store, session, initial)
    require(saved["generation"] == saved["saved_pages"] == 1 and saved["snapshot_sha256"] == expected,
            "Expected one saved test page")
    rebuilt = dodge_store.prepare(seed, store, restored)
    require(rebuilt["working_id"] != initial["working_id"] and
            all(rebuilt[k] == saved[k] for k in saved if k != "working_id"), "Data reconstruction mismatch")
    second = _boot(work, qemu, elf, rebuilt, offset, cold=True)
    report = dict(scope="Data test file content block only", apfs_mounted=False, xnu_executed=False,
                  hardware_tested=False, boot_passed=False, dodge_passed=True,
                  qemu=subprocess.check_output([qemu, "--version"], text=True, timeout=10).splitlines()[0],
                  elf_sha256=sha256(elf.read_bytes()).hexdigest(), marker_sha256=sha256(MARKER).hexdigest(),
                  page_offset=offset, page_bytes=PAGE, write=first, cold=second,
                  **{k: v for k, v in rebuilt.items() if k != "working_id"})
    with (work / "dodge.json").open("x", encoding="utf8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    return report


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--seed", required=True, type=Path, help="512 MiB raw development Data seed")
    cli.add_argument("--output", required=True, type=Path, help="New private directory")
    cli.add_argument("--qemu", default="qemu-system-aarch64")
    cli.add_argument("--elf", type=Path, help="Previously compiled dodge_el1.elf")
    args = cli.parse_args()
    executable = shutil.which(args.qemu)
    if not executable:
        cli.error("AArch64 QEMU not found")
    result = run(args.output, Path(executable).resolve(), args.elf, args.seed.absolute())
    print(f"ARM64 EL1 Data block at {result['page_offset']} persisted across two QEMU boots")

"""Exercise writable V57AP disk views across two QEMU processes at EL1, outside XNU."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile
import time
import zlib

import cow_media
import native
import ufs_media
import virtio_read
import virtio_rw
import volumes
from check_board import UPSTREAM
from wiring import require


def vectors(disks):
    """Use distinct, aligned positions inside each guest view, including a 64 KiB boundary."""
    rows = ["struct Sample { unsigned unit; uint64_t sector; uint32_t bytes, original, changed; uint8_t mask; };",
            "static constexpr Sample Samples[] = {"]
    counts = {key: dict(rd_operations=0, rd_bytes=0, wr_operations=0, wr_bytes=0) for key in disks.sizes}
    start = ufs_media.FIRST * ufs_media.SECTOR + ufs_media.MIB if disks.luns else 0
    sources = [(0, start, disks.files[0]),
               (0 if disks.luns else 1, start+volumes.IMAGES[0][1] if disks.luns else 0, disks.files[1])]
    if disks.luns:
        sources.append((1, 0, None))
    for index, (unit, base, file) in enumerate(sources):
        key = tuple(disks.sizes)[unit]
        for i, (at, size) in enumerate(((4194304, 512), (4324864, 16384), (4587520, 65536))):
            require((base+at) % 512 == 0 and base+at+size <= disks.sizes[key], "sample outside disk")
            if file:
                with file.open("rb") as handle:
                    handle.seek(at)
                    original = handle.read(size)
            else:
                original = bytes(size)
            mask = 17+index*32+i
            changed = bytes(c ^ mask for c in original)
            require(len(original) == size and zlib.crc32(original) != zlib.crc32(changed), "invalid sample")
            rows.append(f"  {{{unit}, {(base+at)//512}ULL, {size}, {zlib.crc32(original)}U, "
                        f"{zlib.crc32(changed)}U, {mask}}},")
            for op, n in (("rd", 2), ("wr", 1)):
                counts[key][op+"_operations"] += n
                counts[key][op+"_bytes"] += n*size
    rows += ["};", "static constexpr uint64_t Sectors[] = {" +
             ", ".join(str(size//512)+"ULL" for size in disks.sizes.values())+"};", ""]
    return "\n".join(rows), counts


def probe(work, qemu, disks, restore, code, samples, expected):
    work.mkdir()
    (work/"Queue.inc").write_text(code, encoding="utf8")
    (work/"Media.inc").write_text(samples+"static constexpr bool Restore = "+
                                  ("true" if restore else "false")+";\n", encoding="ascii")
    elf = virtio_read.compile_elf(work, ["-DMADRID_COW_EL1=1"], [])
    cmd = [qemu, "-M", native.MACHINE, "-cpu", "cortex-a710", "-m", "256", "-smp", "1", "-nodefaults",
           "-no-reboot", "-nic", "none", "-display", "none", "-monitor", "none", "-qmp", "stdio", "-S",
           "-serial", "file:uart.log", "-kernel", elf, "-accel", "tcg,thread=single", "-icount", native.ICOUNT,
           *disks.drives()]
    message = "Madrid reopened and restored PASS" if restore else "Madrid wrote and reread PASS"
    with subprocess.Popen(cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as vm:
        try:
            monitor = native.Monitor(vm)
            before = disks.inspect(monitor)
            require(not any(any(x.values()) for x in before.values()), "I/O before guest start")
            monitor.command("cont")
            until, uart = time.monotonic()+25, work/"uart.log"
            while time.monotonic() < until and vm.poll() is None:
                if uart.exists():
                    require(uart.stat().st_size < 4096, "guest log size")
                    if b"\n" in uart.read_bytes():
                        break
                time.sleep(0.05)
            monitor.stop_pc()
            stats = disks.inspect(monitor)
            monitor.command("quit")
            require(vm.wait(10) == 0 and uart.exists(), "write probe did not finish")
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait()
    line = uart.read_text("ascii").strip()
    print(line, stats, flush=True)
    require(line == message and stats == expected, "unexpected queue completion or write statistics")
    return dict(guest_sha256=sha256(elf.read_bytes()).hexdigest(), stats=stats, checked=disks.check())


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--qemu", action="append", required=True)
    for key in ("os-image", "systemos-image", "output"):
        cli.add_argument("--"+key, type=Path, required=True)
    args = cli.parse_args()
    files = args.os_image, args.systemos_image
    records = volumes.verify_pair(*files)
    code = virtio_rw.queue(virtio_read.queue(UPSTREAM/"drivers/VirtioMmioBlock/NativeVirtioBlock.cpp"))
    report = dict(versions={}, guest_queue_sha256=sha256(code.encode()).hexdigest(),
                  xnu_executed=False, hardware_tested=False, boot_passed=False)
    try:
        for exe in args.qemu:
            name = subprocess.check_output([exe, "--version"], text=True).splitlines()[0]
            require(name not in report["versions"], "duplicate QEMU version")
            report["versions"][name] = {}
            for label in ("direct", "luns"):
                with tempfile.TemporaryDirectory(prefix="madrid-write-test-") as tmp:
                    folder = Path(tmp)
                    disks = cow_media.Disks(folder/"disks", exe, files, records, luns=label == "luns")
                    samples, expected = vectors(disks)
                    results = {}
                    for stage in ("write", "reopen"):
                        results[stage] = probe(folder/stage, exe, disks, stage == "reopen", code, samples, expected)
                    report["versions"][name][label] = results
    finally:
        require(volumes.verify_pair(*files) == records, "original disk changed")
    report["originals_rechecked"] = True
    with args.output.open("x", encoding="utf8") as out:
        json.dump(report, out, indent=2, sort_keys=True)
        out.write("\n")


if __name__ == "__main__":
    main()

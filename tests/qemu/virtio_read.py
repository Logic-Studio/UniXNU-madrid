"""Exercise the upstream MMIO queue on both unmodified V57AP images at EL1 without an OS."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import zlib

import native
import ufs
import ufs_media
import virtio_link
import volumes
from check_board import DEVICE, UPSTREAM
from wiring import require

PASS = "V57AP VirtIO read-only PASS"
REJECTED = "Madrid SHNGROOT rejected before publication"


def queue(path):
    text = virtio_link.pinned_source(path, virtio_link.TRANSPORT).decode("utf8")
    def excerpt(begin, end):
        first = text.index(begin)
        return text[first:text.index(end, first)]
    return ("// SPDX-License-Identifier: BSD-2-Clause-Patent\n" +
            excerpt("namespace {\nconstexpr unsigned queueSize", "class NativeVirtioBlock") +
            "struct NativeVirtioBlock {\n" +
            excerpt("  IOBufferMemoryDescriptor *queueMemory", "  IOLock *gate") +
            excerpt("  uintptr_t registers", "#if defined") +
            excerpt("  bool online = false", "public:") + "};\n" +
            excerpt("bool NativeVirtioBlock::reset()", "  return online;\n}") + "  return online;\n}\n" +
            "IOReturn NativeVirtioBlock::readSectors(uint64_t sector, uint32_t bytes)\n" +
            excerpt("{\n  if (!online || !bytes || bytes > transferSize", "bool NativeVirtioBlock::start("))


def expected(files, records):
    rows, counts = [], {}
    for (name, size), f in zip(volumes.IMAGES, files, strict=True):
        device = "v57"+name
        # Exercise every retained APSB, a ring wrap, both ends of the device
        # and the exact maximum transfer. CRCs are test comparisons only.
        windows = [(0, 512), (0, 4096), (0, 16384), (0, 65536), (512, 16384),
                   ((size//32768)*16384, 16384), (size-65536, 65536), (size-4096, 4096), (size-512, 512)]
        windows.extend((p, 4096) for p in records[device]["superblocks"])
        rows.append("static constexpr Window "+name+"[] = {")
        with f.open("rb") as src:
            for start, length in windows:
                src.seek(start)
                raw = src.read(length)
                require(len(raw) == length, "short APFS window")
                rows.append(f"  {{{start//512}, {length}, {zlib.crc32(raw)}}},")
        rows.append("};")
        counts[device] = {"rd_bytes": sum(length for _, length in windows), "rd_operations": len(windows),
                          "wr_bytes": 0, "wr_operations": 0}
    rows.append("static constexpr Medium media[] = {")
    for name, size in volumes.IMAGES:
        rows.append(f"  {{{size//512}, {name}, sizeof({name})/sizeof(Window)}},")
    return "\n".join(rows+["};", ""]), counts


def build(work, driver, files, records, *, luns=False, xnu=None):
    code = queue(driver/"NativeVirtioBlock.cpp")
    (work/"Queue.inc").write_text(code, encoding="utf8")
    extra, objects = [], []
    if luns:
        header, _ = ufs_media.root_header(records)
        checks, log, _, _ = ufs_media.oracle(files, records, header)
        counts = ufs_media.read_counts(log)
        extra = ["-DMADRID_LUNS_EL1=1", "-I", DEVICE/"drivers"]
        objects.append(work/"storage.o")
        if xnu:
            import root_client
            extra += ["-DMADRID_LUN_CLIENT_EL1=1", "-DMADRID_KERNEL=1"]
            objects += root_client.build(work, xnu)
        subprocess.run(["clang", "--target=aarch64-none-elf", "-Oz", "-ffreestanding", "-fno-stack-protector",
                        "-mgeneral-regs-only", "-mstrict-align", "-Wall", "-Wextra", "-Werror", "-std=c11",
                        *extra, "-c", DEVICE/"drivers/MadridStorage.c", "-o", objects[0]], check=True)
    else:
        checks, counts = expected(files, records)
    (work/"Media.inc").write_text(checks, encoding="ascii")
    obj, exe = work/"queue.o", work/"queue.elf"
    source = Path(__file__).with_name("virtio_el1.cpp").resolve()
    subprocess.run(["clang", "--target=aarch64-none-elf", "-Oz", "-ffreestanding", "-fno-stack-protector",
                    "-mgeneral-regs-only", "-mstrict-align", "-Wall", "-Wextra", "-Werror", "-std=c++17",
                    "-fno-rtti", "-fno-exceptions", "-I", work, *extra, "-c", source, "-o", obj], check=True)
    subprocess.run([shutil.which("ld.lld"), "-flavor", "gnu", "--no-undefined", "-Ttext=0x40200000",
                    "-e", "_start", "-o", exe, obj, *objects], check=True)
    return exe, counts


def lun_drives():
    drives = ["-global", "virtio-mmio.force-legacy=false"]
    for n, fmt in ((0, "vmdk"), (4, "qcow2")):
        drives += ["-drive", f"file=lun{n}.{fmt},format={fmt},readonly=on,if=none,id=d{n}",
                   "-device", f"virtio-blk-device,drive=d{n},logical_block_size=512"]
    return drives


def fixture_header(records, fault):
    header, size = ufs_media.root_header(records)
    if fault:
        require(fault in ("digest", "identity"), "unknown synthetic error")
        bad = bytearray(header)
        if fault == "digest":
            bad[4064] ^= 1
        else:
            bad[24+56] ^= 1  # OS image digest in the first entry of the generated manifest
            bad[4064:] = sha256(bad[:4064]).digest()
        header = bytes(bad)
    return header, size


def run(work, qemu, elf, files, records, expected_stats, *, luns=False, client=False, fault=None):
    require(not fault or (luns and client), "negative test requires the root clients")
    if luns:
        capacities = ufs_media.compose(work, files, *fixture_header(records, fault))
        drives = lun_drives()
        expected = {"Madrid root clients and SHNGROOT SHA-256 verified" if client else
                    "Virtual LUNs GPT and SHNGROOT verified", "Virtual LUNs APFS windows verified"}
    else:
        drives = volumes.drives(*files)
        expected = {"OS verified", "SystemOS verified"}

    def inspect(monitor):
        return ufs_media.inspect(monitor, files, capacities) if luns else volumes.inspect(monitor, records)

    cmd = [qemu, "-M", native.MACHINE, "-cpu", "cortex-a710", "-m", "256", "-smp", "1", "-nodefaults",
           "-no-reboot", "-nic", "none", "-display", "none", "-monitor", "none", "-qmp", "stdio", "-S",
           "-serial", "file:uart.log", "-kernel", elf, "-accel", "tcg,thread=single", "-icount", native.ICOUNT,
           *drives]
    with subprocess.Popen(cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as vm:
        try:
            monitor = native.Monitor(vm)
            before = inspect(monitor)
            require(not any(any(r.values()) for r in before.values()), "unexpected initial I/O")
            monitor.command("cont")
            end = time.monotonic()+25
            serial = work/"uart.log"
            while time.monotonic() < end and vm.poll() is None:
                if serial.exists():
                    require(serial.stat().st_size < 4096, "unexpected guest log length")
                    raw = serial.read_bytes().decode("ascii")
                    if "FAIL " in raw or PASS+"\n" in raw or REJECTED+"\n" in raw:
                        break
                time.sleep(0.05)
            monitor.stop_pc()
            stats = inspect(monitor)
            monitor.command("quit")
            require(vm.wait(timeout=10) == 0 and serial.is_file(), "queue guest did not terminate")
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait()
    lines = serial.read_text("ascii").splitlines()
    print(lines, stats, flush=True)
    if fault:
        require(stats == expected_stats and lines == [REJECTED], "invalid SHNGROOT was not rejected cleanly")
        return stats
    require(stats == expected_stats and len(lines) == 3 and lines[-1] == PASS and
            set(lines[:2]) == expected, "queue or APFS window comparison")
    return stats


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--os-image", required=True, type=Path)
    cli.add_argument("--systemos-image", required=True, type=Path)
    cli.add_argument("--qemu", action="append", required=True)
    cli.add_argument("--virtual-luns", action="store_true", help="Use Madrid SCSI and SHNGROOT over the same queue")
    cli.add_argument("--xnu-source", type=Path, help="Use pinned digest sources with Madrid clients and IOKit doubles")
    cli.add_argument("--driver", type=Path, default=UPSTREAM/"drivers/VirtioMmioBlock")
    cli.add_argument("--output", type=Path, required=True)
    args = cli.parse_args()
    require(not args.xnu_source or args.virtual_luns, "root clients require --virtual-luns")
    files = args.os_image, args.systemos_image
    results, rejected = {}, {}
    records = volumes.verify_pair(*files)
    with tempfile.TemporaryDirectory(prefix="madrid-queue-") as tmp:
        work = Path(tmp)
        elf, counts = build(work, args.driver, files, records, luns=args.virtual_luns, xnu=args.xnu_source)
        try:
            for number, exe in enumerate(args.qemu):
                run_dir = work/str(number)
                run_dir.mkdir()
                version = subprocess.check_output([exe, "--version"], text=True).splitlines()[0]
                require(version not in results, "duplicate QEMU version")
                results[version] = run(run_dir, exe, elf, files, records, counts, luns=args.virtual_luns,
                                       client=bool(args.xnu_source))
                if args.xnu_source:
                    fail_stats = ufs_media.read_counts("\n".join(ufs.sequence("header")))
                    rejected[version] = {}
                    for fault in ("digest", "identity"):
                        check_dir = run_dir/fault
                        check_dir.mkdir()
                        rejected[version][fault] = run(check_dir, exe, elf, files, records, fail_stats,
                                                       luns=True, client=True, fault=fault)
        finally:
            require(volumes.verify_pair(*files) == records, "media changed during test")
        evidence = dict(transport_sha256=virtio_link.TRANSPORT, source_guest_sha256=sha256(elf.read_bytes()).hexdigest(),
                        volumes=records, observed=results, hardware_tested=False, xnu_executed=False, boot_passed=False)
        if args.virtual_luns:
            evidence.update(synthetic_gpt=True, scsi_over_virtio=True)
        if args.xnu_source:
            import root_client
            evidence.update(digest_source=root_client.REVISION, iokit_test_doubles=True,
                            root_clients=len(records), rejected_before_publication=rejected,
                            completion_count=sum(5+len(r["superblocks"]) for r in records.values()))
    with args.output.open("x", encoding="utf8") as out:
        json.dump(evidence, out, indent=2, sort_keys=True)
        out.write("\n")


if __name__ == "__main__":
    main()

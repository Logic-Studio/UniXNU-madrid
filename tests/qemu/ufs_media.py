"""Test Madrid's actual read queue against two original files inside a disposable QEMU UFS LUN."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import time
import zlib

import native
import ufs
import volumes
from storage_fixture import MIB, SECTOR, regions, synthetic_luns, virtual_qcow
from wiring import require

FIRST = 4870151
PAGE = 16384


def root_header(records):
    # Same version 1 wire format as UniXNU scripts/unixnu/userdata.py.
    page = bytearray(SECTOR)
    cursor = MIB
    for i, label in enumerate((b"OS", b"SystemOS")):
        item = records["v57"+label.decode().lower()]
        size = item["bytes"]
        require(size == volumes.IMAGES[i][1] and size % MIB == 0, "unaligned V57AP medium")
        struct.pack_into("<32sQQII32s40x", page, 24+128*i, label, cursor, size, 512, 1,
                         bytes.fromhex(item["sha256"]))
        cursor += size
    struct.pack_into("<8sIIQ", page, 0, b"SHNGROOT", 1, 2, cursor)
    page[4064:] = sha256(page[:4064]).digest()
    return bytes(page), cursor


def zero_extent(size):
    """VMDK sparse extent with a zero grain directory. Never allocate the virtual capacity."""
    require(0 < size < 1 << 40 and not size % 512, "invalid gap")
    sectors = size//512
    grain, entries = 128, 512
    covered = grain*entries
    directory = ((sectors+covered-1)//covered)*4
    overhead = ((512+directory+grain*512-1)//(grain*512))*grain
    block = bytearray(overhead*512)
    struct.pack_into("<4sIIQQQQIQQQB4sH", block, 0, b"KDMV", 1, 1, sectors, grain,
                     0, 0, entries, 0, 1, overhead, 0, b"\n \r\n", 0)
    return block


def compose(work, files, header, total):
    last, primary, backup = synthetic_luns()[0]
    prefix = regions(0, last, primary, backup)[0][1]+primary
    capacity = (last+1)*SECTOR
    # QEMU's VMDK grammar recognizes RW extents only. The whole descriptor
    # and each of its children must be read-only in QMP before starting EL1.
    # Do not put blank lines before extents. QEMU's sscanf can read across
    # a newline and add the next extent twice.
    descriptor = ["# Disk DescriptorFile", "version=1", "CID=18a30446", "parentCID=ffffffff",
                  'createType="monolithicFlat"']
    end = 0

    def extent(name, size, raw=None, sparse=False):
        nonlocal end
        require(name.isascii() and len(name) < 512 and all(32 <= ord(c) < 127 and c not in '",'
                for c in name) and size > 0 and size % 512 == 0, "invalid virtual extent")
        if raw is not None:
            with (work/name).open("xb") as f:
                f.write(raw)
        suffix = f'SPARSE "{name}"' if sparse else f'FLAT "{name}" 0'
        descriptor.append(f"RW {size//512} "+suffix)
        end += size

    extent("first.bin", len(prefix), prefix)
    gap = FIRST*SECTOR-end
    extent("leading.vmdk", gap, zero_extent(gap), True)
    extent("header.bin", MIB, header.ljust(MIB, b"\0"))
    for path, (_, size) in zip(files, volumes.IMAGES, strict=True):
        require(path.stat().st_size == size, "wrong virtual medium size")
        extent(path.resolve(strict=True).as_posix(), size)
    require(end == FIRST*SECTOR+total, "wrong root container size")
    gap = capacity-len(backup)-end
    extent("trailing.vmdk", gap, zero_extent(gap), True)
    extent("last.bin", len(backup), backup)
    require(end == capacity, "wrong LUN size")
    (work/"lun0.vmdk").write_text("\n".join(descriptor)+"\n", encoding="ascii", newline="\n")
    (work/"lun4.qcow2").write_bytes(virtual_qcow(4))
    return {"d0": capacity, "d4": (synthetic_luns()[4][0]+1)*SECTOR}


def oracle(files, records, header):
    log = ufs.sequence("header")+[ufs.transfer(0, 257824759, 12288), "MR-UFS V57AP SHNGROOT PASS"]
    rows = ["static const uint8_t TestHeader[4096] = {",
            ",\n".join(",".join(map(str, header[i:i+32])) for i in range(0, len(header), 32))+"};",
            "static const uint64_t Sectors[2] = {"+",".join(str(size//512) for _, size in volumes.IMAGES)+"};",
            "static const struct Window { unsigned disk, first, bytes, crc; } Windows[] = {"]
    base, count = MIB, 0
    for i, (path, (name, size)) in enumerate(zip(files, volumes.IMAGES, strict=True)):
        checks = [(0, 512), (0, PAGE), (31*512, PAGE), (size-PAGE, PAGE), (size-512, 512)]
        checks.extend((p, SECTOR) for p in records["v57"+name]["superblocks"])
        with path.open("rb") as src:
            for offset, length in checks:
                src.seek(offset)
                data = src.read(length)
                require(len(data) == length and offset % 512 == 0, "invalid window")
                rows.append(f"  {{{i}, {offset//512}, {length}, {zlib.crc32(data)}u}},")
                for page in range((base+offset)//PAGE, (base+offset+length-1)//PAGE+1):
                    log.append(ufs.transfer(0, FIRST+page*(PAGE//SECTOR), PAGE))
                count += 1
        base += size
    requests = sum(s.startswith("MR-UFS RX ") for s in log)
    require(12 < requests < 64, "UFS command limit")
    rows.extend(["};", f"enum {{ TestRequests = {requests} }};", ""])
    log.extend(["MR-UFS V57AP APFS windows PASS", ufs.DONE, ""])
    return "\n".join(rows), "\n".join(log), count, requests


def inspect(monitor, files, capacities, *, firmware=None):
    rows = monitor.command("query-block")
    if firmware is not None:
        # virt has a version-dependent set of empty removable drive slots.
        # Every inserted backend must be either the measured ROM or a known LUN.
        rows = [row for row in rows if row.get("inserted") is not None]
        flash = [row["inserted"] for row in rows if row["device"] == "pflash0"]
        require(len(flash) == 1 and flash[0]["ro"] is True and flash[0]["drv"] == "raw"
                and not flash[0].get("backing_file") and flash[0]["image"]["virtual-size"] == 64 << 20
                and Path(flash[0]["file"]).is_absolute() and Path(flash[0]["file"]).samefile(firmware),
                "unexpected firmware backend")
        rows = [row for row in rows if row["device"] != "pflash0"]
    disks = {row["device"]: row["inserted"] for row in rows}
    require(len(rows) == len(capacities) and disks.keys() == capacities.keys(), "unexpected block backend")
    for key, size in capacities.items():
        disk = disks[key]
        require(disk["ro"] is True and disk["image"]["virtual-size"] == size and
                disk["drv"] == ("vmdk" if key == "d0" else "qcow2") and not disk.get("backing_file"),
                f"unexpected LUN {key} {disk['drv']} ro={disk['ro']} size={disk['image']['virtual-size']} "
                f"expected={size} backing={bool(disk.get('backing_file'))}")
    inspect_extents(disks["d0"]["image"], capacities, files)
    nodes = monitor.command("query-named-block-nodes")
    require(nodes and all(row["ro"] is True for row in nodes), "writable node")
    paths = [Path(row["file"]) for row in nodes if row["drv"] == "file"]
    if firmware is not None:
        require(sum(p.is_absolute() and p.samefile(firmware) for p in paths) == 1, "firmware not mapped exactly once")
    for origin in files:
        require(sum(p.is_absolute() and p.samefile(origin) for p in paths) == 1, "original not mapped exactly once")
    return volumes.statistics(monitor, capacities)


def inspect_extents(image, capacities, files):
    extents = image["format-specific"]["data"]["extents"]
    root = FIRST*SECTOR
    first, last = 6*SECTOR, 5*SECTOR
    sizes = [size for _, size in volumes.IMAGES]
    tail = capacities["d0"]-last-root-MIB-sum(sizes)
    require([e["virtual-size"] for e in extents] == [first, root-first, MIB, *sizes, tail, last]
            and [e["format"] for e in extents] == ["FLAT", "SPARSE", "FLAT", "FLAT", "FLAT", "SPARSE", "FLAT"]
            and all(Path(e["filename"]).is_absolute() and Path(e["filename"]).samefile(path)
                    for e, path in zip(extents[3:5], files, strict=True)), "VMDK extent mapping")


def read_counts(log):
    result = {}
    for lun in (0, 4):
        ops = [bytes.fromhex(line.split()[-1]) for line in log.splitlines()
               if line.startswith(f"MR-UFS RX {lun:02x}88")]
        result[f"d{lun}"] = dict(rd_operations=len(ops), wr_bytes=0, wr_operations=0,
                                 rd_bytes=sum(int.from_bytes(op[10:14], "big") for op in ops))
    return result


def run(work, qemu, elf, files, capacities, log):
    cmd = [qemu, "-M", "virt,secure=off,virtualization=off,highmem=off,gic-version=3", "-cpu", "cortex-a710",
           "-m", "256", "-smp", "1", "-nodefaults", "-no-reboot", "-nic", "none", "-display", "none",
           "-monitor", "none", "-qmp", "stdio", "-S", "-serial", "file:uart.log", "-kernel", elf,
           "-accel", "tcg,thread=single", "-icount", native.ICOUNT,
           "-device", "ufs,id=ufs0,serial=MadridSynthetic,addr=4.0"]
    for n, fmt in ((0, "vmdk"), (4, "qcow2")):
        cmd += ["-drive", f"file=lun{n}.{fmt},format={fmt},readonly=on,if=none,id=d{n}",
                "-device", f"ufs-lu,drive=d{n},bus=ufs0,lun={n}"]
    serial = work/"uart.log"
    with subprocess.Popen(cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as vm:
        try:
            monitor = native.Monitor(vm)
            before = inspect(monitor, files, capacities)
            require(not any(any(r.values()) for r in before.values()), "initial UFS I/O")
            monitor.command("cont")
            end = time.monotonic()+30
            while time.monotonic() < end and vm.poll() is None:
                if serial.is_file():
                    require(serial.stat().st_size <= 16384, "UFS serial size")
                    data = serial.read_bytes().decode("ascii")
                    if "FAIL " in data or data.endswith(tuple(s+"\n" for s in (ufs.DONE, ufs.BAD_GPT, ufs.BAD_LENGTH))):
                        break
                time.sleep(0.05)
            monitor.stop_pc()
            result = inspect(monitor, files, capacities)
            monitor.command("quit")
            require(vm.wait(timeout=10) == 0, "UFS exit")
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait()
    actual = serial.read_text("ascii")
    print(actual.splitlines()[-3:], result, flush=True)
    require(actual == log, "UFS commands, data or completion mismatch")
    require(result == read_counts(log), "QMP SCSI read count mismatch")
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for opt in ("os-image", "systemos-image", "qemu", "output"):
        cli.add_argument("--"+opt, required=True, type=Path)
    args = cli.parse_args()
    version = subprocess.check_output([args.qemu, "--version"], text=True).splitlines()[0]
    require(version.startswith("QEMU emulator version 11."), "use QEMU 11 for UFS")
    files = args.os_image, args.systemos_image
    records = volumes.verify_pair(*files)
    try:
        with tempfile.TemporaryDirectory(prefix="madrid-ufs-local-") as tmp:
            work = Path(tmp)
            header, total = root_header(records)
            capacities = compose(work, files, header, total)
            source, log, count, requests = oracle(files, records, header)
            elf = ufs.build(work, media=source)
            stats = run(work, args.qemu, elf, files, capacities, log)
            result = dict(qemu=version, source_guest_sha256=sha256(elf.read_bytes()).hexdigest(),
                          volumes=records, header_sha256=sha256(header).hexdigest(), container_bytes=total,
                          serial_sha256=sha256(log.encode("ascii")).hexdigest(), windows=count, requests=requests,
                          stats=stats, xnu_executed=False, synthetic_gpt=True, hardware_tested=False, boot_passed=False)
    finally:
        require(volumes.verify_pair(*files) == records, "original media changed during UFS test")
    with args.output.open("x", encoding="utf8") as out:
        json.dump(result, out, indent=2, sort_keys=True)
        out.write("\n")


if __name__ == "__main__":
    main()

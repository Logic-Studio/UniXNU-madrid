"""QEMU virt only. Exercise the release EFI loader and portable Madrid code without a donor."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "tools"))
from check_board import UPSTREAM
from adt import adt_nodes
from virtual_window import guest_window, qemu_span
from build_drivers import inputs
from test_drivers import compile_tests
from verify_efi import CASES, PANELS, RAMDISKS, TIMED, TRANSLATED, inspect, irq_window, milestones, recorded_case
from verify_efi import check_roots, release_driver, snapshot_checks, snapshot_record
import hid_trace
from stage_ramdisk import DRIVER
from wiring import DEVICE, index, read_tree, require

PAGE = 16384
BASE = 0xfffffff007004000
TEST = UPSTREAM / "drivers/DarwinBoot/Test"


def padded(n):
    return (n + PAGE - 1) & -PAGE


def synthetic(text, data, end):
    """An arm64 MH_EXECUTE test with only its executable and writable mappings."""
    require(data % PAGE == end % PAGE == 0 and PAGE < data < len(text)+PAGE <= end, "guest segments")

    def segment(name, off, size, file_bytes, prot):
        return struct.pack("<II16sQQQQiiII", 0x19, 72, name, BASE+off, size, off, file_bytes, prot, prot, 0, 0)

    state = bytearray(272)
    struct.pack_into("<Q", state, 256, BASE + PAGE)
    commands = (segment(b"__TEXT", 0, data, data, 5)
                + segment(b"__DATA", data, end-data, len(text)+PAGE-data, 3)
                + struct.pack("<IIII", 5, 288, 6, 68) + state)
    header = struct.pack("<8I", 0xfeedfacf, 0x100000c, 0, 2, 3, len(commands), 0, 0)
    return (header + commands).ljust(PAGE, b"\0") + text


def test_collection(image):
    """Wrap only our two-segment bare-metal test. A skipped file page separates the headers and code."""
    require(len(image) > PAGE and struct.unpack_from("<8I", image) ==
            (0xfeedfacf, 0x100000c, 0, 2, 3, 432, 0, 0), "expected the Madrid EL1 fixture")
    data, = struct.unpack_from("<Q", image, 32+32)
    size, = struct.unpack_from("<Q", image, 32+72+32)
    require(image == synthetic(image[PAGE:], data, data+size), "unexpected input guest layout")
    child = 4096

    def segment(name, va, offset, memory, length, prot):
        return struct.pack("<II16sQQQQiiII", 0x19, 72, name, BASE+va, memory, offset, length, prot, prot, 0, 0)

    def header(kind, count, flags, commands):
        return struct.pack("<8I", 0xfeedfacf, 0x100000c, 0, kind, count, len(commands), flags, 0) + commands

    common = (segment(b"__TEXT_EXEC", PAGE, PAGE*2, data-PAGE, data-PAGE, 5)
              + segment(b"__DATA", data, data+PAGE, size, len(image)-data, 3)
              + image[176:464])
    # DarwinBoot looks for this Mach-O member identifier to select the entry.
    # It contains only our own freestanding guest and has no kernel extensions.
    member = header(2, 4, 0x80000000,
                    segment(b"__TEXT", child, child, PAGE-child, PAGE-child, 1) + common)
    record = struct.pack("<IIQQII24s", 0x80000035, 56, BASE+child, child, 32, 0, b"com.apple.kernel")
    root = header(12, 5, 0, segment(b"__PRELINK_TEXT", 0, 0, PAGE, PAGE, 1) + common + record)
    return (root.ljust(child, b"\0") + member).ljust(PAGE, b"\0") + b"\xa5"*PAGE + image[PAGE:]


def build(work, dtb):
    require(dtb[:4] == bytes.fromhex("d00dfeed") and len(dtb) == int.from_bytes(dtb[4:8], "big")
            and b"xiaomi,madrid\0" in dtb and 0 < len(dtb) < 1 << 20, "Madrid test DTB")
    flags = ["--target=aarch64-none-elf", "-mstrict-align", "-mno-outline-atomics", "-mgeneral-regs-only",
             "-fpie", "-fno-stack-protector", "-ffreestanding", "-fvisibility=hidden", "-DMADRID_QEMU=1"]
    # Use the board archive's size optimization for the portable objects
    # and their fixtures. Keep the existing 1 MiB EL1 mapping bound.
    objects = compile_tests(UPSTREAM, DEVICE.parent/"QcomQshSensors", work, [*flags, "-Oz"])
    include, _ = inputs(UPSTREAM, DEVICE.parent/"QcomQshSensors")
    for source in ("entry.S", "guest.c", "chart.c", "mmu.c", "timer.c"):
        obj = work / (source + ".o")
        subprocess.run(["clang", *flags, "-O2", "-Wall", "-Wextra", "-Werror", *[f"-I{p}" for p in include],
                        f"-DMADRID_DTB_SIZE={len(dtb)}u",
                        f"-DMADRID_DTB_CRC={zlib.crc32(dtb)}u", "-c", HERE/source, "-o", obj], check=True)
        objects.append(obj)
    elf = work / "guest.elf"
    raw = work / "guest.raw"
    subprocess.run([shutil.which("ld.lld"), "-flavor", "gnu", "--no-undefined", "-pie", "--no-dynamic-linker",
                    "-T", HERE/"image.ld", "-o", elf, *objects], check=True)
    subprocess.run(["llvm-objcopy", "-O", "binary", elf, raw], check=True)
    symbols = subprocess.check_output(["llvm-nm", "-n", elf], text=True)
    sym = {fields[2]: int(fields[0], 16) for line in symbols.splitlines()
           if len(fields := line.split()) == 3 and re.fullmatch("[0-9a-fA-F]+", fields[0])}
    code = raw.read_bytes()
    data, end, limit = sym["data_start"], sym["file_end"], sym["memory_end"]
    require(sym["_start"] == PAGE and len(code)+PAGE == end and end < sym["stack_top"] and
            sym["stack_top"] + PAGE == sym["second_stack_top"] <= limit < 1 << 20,
            "fixture layout")
    vectors, sample = sym["madrid_timer_vectors"], sym["madrid_irq_sample"]
    require(PAGE <= vectors < vectors+2048 <= data and vectors % 2048 == 0 and
            end <= sample <= limit-32 and sample % 8 == 0, "EL1 vectors or IRQ result outside guest")
    begin, stop = sym["fixups"], sym["fixups_end"]
    require(PAGE <= begin <= stop <= data and begin % 8 == 0 and (stop-begin) % 24 == 0, "fixup section")
    addresses = set()
    for dst, kind, value in struct.iter_unpack("<QQq", code[begin-PAGE:stop-PAGE]):
        require(kind == 1027 and data <= dst <= end-8 and dst % 8 == 0 and dst not in addresses
                and PAGE <= value < limit, "expected a unique, in-range R_AARCH64_RELATIVE data pointer")
        addresses.add(dst)
    # Extend only the synthetic executable's zero-fill region. Keep the
    # guest itself under the original one MiB budget. No physical address
    # or texture data are stored in a board image.
    reserve = sym["texture_limit"] + PAGE
    require(sym["texture_start"] == limit + PAGE and reserve-limit == (779+2)*PAGE
            and reserve < 15*1024*1024, "guest texture allocation")
    image = synthetic(code, data, reserve)
    print(f"QEMU test guest with {len(objects)} objects, {len(addresses)} data pointers, {len(image)} bytes")
    return image


def memory_case(files, name, original, expected):
    # Only edit the generated test ADT. Fail if an upstream revision changes it.
    path = files / (name + ".macho.adt")
    raw = path.read_bytes()
    before, after = (struct.pack("<Q", x) for x in (original, expected))
    prop = "darwinboot-memory-size"
    nodes = adt_nodes(raw)
    require(nodes["/device-tree/chosen"][prop] == before and raw.count(before) == 1, "window fixture")
    changed = raw.replace(before, after)
    nodes["/device-tree/chosen"][prop] = after
    require(adt_nodes(changed) == nodes, "window fixture changed unrelated data")
    path.write_bytes(changed)


def prepare(work, binaries, validator, image, dtb):
    esp = work / "esp"
    base = esp / "EFI/UniXNU"
    files = base / "Payloads"
    files.mkdir(parents=True)
    boot = esp / "EFI/BOOT"
    boot.mkdir()
    app, driver = binaries / "UniXNU.efi", binaries / "DarwinBoot.efi"
    identities = {app.name: inspect(app.read_bytes(), application=True), driver.name: inspect(driver.read_bytes())}
    shutil.copyfile(app, boot / "BOOTAA64.EFI")
    shutil.copyfile(driver, files / "DarwinBoot.efi")
    # The local CPU-only probe uses published RELEASE files. It cannot
    # produce the release qualification report or run the validation driver.
    fixtures = files if validator else work / "fixtures"
    subprocess.run([sys.executable, TEST/"make-fixtures.py", fixtures, "--memory-size", "0x10000000"], check=True)
    validation = ""
    if validator:
        identities[validator.name] = inspect(validator.read_bytes())
        shutil.copyfile(validator, files / "DarwinBootValidation.efi")
        validation = '[[driver]]\npath = "Payloads/DarwinBootValidation.efi"\n'
        # The upstream negative boundary is 16 GiB, not the generator's 8 GiB.
        subprocess.run(["clang", "-Wall", "-Werror", TEST/"window-size.c", "-o", work/"window-test"], check=True)
        subprocess.run([work/"window-test"], check=True)
        memory_case(files, "large-memory-window", 0x200200000, 0x400200000)
    else:
        prior = json.loads((binaries/"uefi-test.json").read_bytes())
        require(all(prior["efi_sha256"][k] == v for k, v in identities.items())
                and prior["dtb_sha256"] == hashlib.sha256(dtb).hexdigest(), "unmatched published DTB or EFI")
    (files / "madrid-test.macho").write_bytes(image)
    for suffix in (".adt", ".trustcache"):
        shutil.copyfile(fixtures / ("kernel.macho"+suffix), files / ("madrid-test.macho"+suffix))
    (files / "board.dtb").write_bytes(dtb.ljust(padded(len(dtb)), b"\0"))
    subprocess.run([sys.executable, TEST/"packed_ramdisk.py", files/"board.dtb", files/"board.packed"], check=True)
    (base / "unixnu.toml").write_text(f"""version = 1
[boot]
timeout = 2
default = "madrid-test"
[kits]
autoload = false
[[driver]]
path = "Payloads/DarwinBoot.efi"
{validation}[[entry]]
id = "madrid-test"
title = "Madrid QEMU tests"
type = "xnu"
path = "Payloads/madrid-test.macho"
args = "madrid.qemu=1"
initrd = "Payloads/board.packed"
""", encoding="utf8")
    return esp, identities


def translated_guest(esp, log, target, *, firmware_pair=None, cpus=2, shift=1):
    # The pinned runner has no CPU selector. Reuse its stock firmware discovery
    # and serial cleanup, launching this diskless TCG case with TGran16 support.
    runner = runpy.run_path(str(UPSTREAM/"package/Scripts/qemu-run.py"))
    firmware, template = firmware_pair or runner["find_firmware"](None)
    require(cpus in (1, 2) and shift in (1, 2), "unexpected virtual CPU settings")
    cmd = ["qemu-system-aarch64", "-M", "virt,virtualization=off,secure=off,gic-version=3",
           "-accel", "tcg,thread=single", "-icount", f"shift={shift},align=off,sleep=on",
           "-cpu", "cortex-a710", "-smp", str(cpus), "-m", "1024",
           "-drive", f"if=pflash,format=raw,readonly=on,file={firmware}"]
    if template:
        variables = esp.parent / "vars.fd"
        shutil.copyfile(template, variables)
        cmd += ["-drive", f"if=pflash,format=raw,file={variables}"]
    cmd += ["-drive", f"if=none,id=esp,format=raw,readonly=on,file=fat:{esp.resolve()}",
            "-device", "virtio-blk-pci,drive=esp", "-device", "qemu-xhci", "-device", "usb-kbd",
            "-nic", "none", "-display", "none", "-no-reboot", "-monitor", "none", "-serial", f"file:{log}"]
    trace = esp.parent / (log.stem + ".irq")
    events = ("pl011_write", "gicv3_icc_iar1_read", "gicv3_icc_eoir_write", "gicv3_icc_dir_write")
    cmd += ["-d", ",".join("trace:"+e for e in events), "-D", str(trace)]
    observe(cmd, log, target, runner, negative=cpus == 1)
    require(0 < trace.stat().st_size <= 8 << 20, "unexpected virtual timer trace length")
    window = irq_window(trace.read_text("utf8"), negative=cpus == 1)
    log.with_suffix(".gic.clean.log").write_bytes(window)


def readback(monitor, serial, work, board, placement, packed):
    """Copy only the known synthetic QEMU test data into this VM's temporary workspace."""
    from handoff import audit, hob_list

    def read(name, addr, size):
        dest = work / name
        require(not dest.exists(), "QMP output already exists")
        reply = monitor.command("pmemsave", val=addr, size=size, filename=str(dest))
        require("return" in reply and dest.is_file() and dest.stat().st_size == size, "QMP capture")
        return dest.read_bytes()

    addr, size, crc = snapshot_record(serial)
    raw = read("handoff.bin", addr, size)
    require(zlib.crc32(raw) == crc, "snapshot CRC32 mismatch")
    nh, nf, nm, stride, version, tree = struct.unpack_from("<6Q", raw)
    require(64 <= nh <= 1 << 20 and 40 <= nf <= 1 << 20 and 48 + nh + nf + nm == size, "PI extent")
    hobs, fdt, efi = raw[48:48+nh], raw[48+nh:48+nh+nf], raw[48+nh+nf:]
    require(hob_list(hobs)[0] == tree, "FDT address in PI list")
    # Address and length come from the test loader, never from guest input.
    require(48 <= len(packed) < 16 << 20, "QEMU volume extent")
    payload = read("volume.bin", 0x60000000, len(packed))
    require(payload == packed, "guest changed the compressed volume")
    report = audit(board, fdt, hobs, efi, stride, version, placement, payload, armvirt=True)
    report.update(snapshot_crc32=crc, hob_bytes=nh, fdt_bytes=nf)
    print(f"Read back {report['hobs']} HOBs, {report['descriptors']} EFI entries, "
          f"{nf} FDT bytes, {len(payload)} volume bytes, {report['chunks']} chunks")
    return report


def observe(cmd, log, target, runner, *, qmp_path=None, snapshot=None, negative=False):
    log.unlink(missing_ok=True)
    graphics = qmp_path and snapshot is None
    evidence = None
    if graphics:
        menu = log.with_suffix(".png")
        final = log.with_name(log.stem + "-scanout.png")
        menu.unlink(missing_ok=True)
        final.unlink(missing_ok=True)
    if qmp_path:
        cmd += ["-qmp", f"unix:{qmp_path},server=on,wait=off"]
    deadline = time.monotonic() + 75
    with subprocess.Popen(cmd) as vm, ExitStack() as cleanup:
        try:
            if qmp_path:
                monitor = runner["Qmp"](str(qmp_path))
                cleanup.callback(monitor.sock.close)
                cleanup.callback(monitor.file.close)
                monitor.sock.settimeout(10)
                def capture(dest):
                    ppm = qmp_path.with_suffix(".ppm")
                    ppm.unlink(missing_ok=True)
                    reply = monitor.command("screendump", filename=str(ppm))
                    require("return" in reply, f"QMP screendump failed: {reply}")
                    runner["ppm_to_png"](ppm, dest)
            while time.monotonic() < deadline and vm.poll() is None:
                if log.is_file():
                    text = log.read_text("utf8", errors="replace")
                    if graphics and "UNIXNU: menu: shown" in text and not menu.exists():
                        require("exiting boot services" not in text, "missed the EFI menu")
                        capture(menu)
                    if graphics and target in text:
                        require(menu.exists(), "no firmware frame")
                        capture(final)
                    if snapshot and target in text:
                        with tempfile.TemporaryDirectory(dir=qmp_path.parent) as tmp:
                            evidence = readback(monitor, text, Path(tmp), *snapshot)
                    if target in text or "FAIL" in text or "ASSERT" in text:
                        break
                time.sleep(0.2)
        finally:
            if vm.poll() is None:
                vm.terminate()
                try:
                    vm.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    vm.kill()
    clean = runner["ANSI"].sub("", log.read_text("utf8", errors="replace"))
    log.with_suffix(".clean.log").write_text(clean, encoding="utf8")
    if negative:
        require(target == "MADRID-QEMU FAIL 08003" and clean.count(target) == 1 and
                clean.count("FAIL") == 1 and "ASSERT" not in clean and "PSCI HVC CPU1" not in clean and
                "portable drivers PASS" not in clean, "missing CPU1 was not correctly rejected")
    elif target not in clean or "FAIL" in clean or "ASSERT" in clean:
        print(clean[-5500:], file=sys.stderr)
        raise RuntimeError(f"{log.stem} did not complete")
    print("\n".join(s for s in clean.splitlines() if "TGran16" in s or "MADRID-" in s))
    require(not snapshot or evidence is not None, "missing QMP snapshot")
    return evidence


def ufs_guest(esp, output, firmware):
    """Read a private synthetic UFS pair, then launch the same EFI on a separate ESP."""
    from storage_fixture import create_virtual_luns

    work = esp.parent
    folder = work / "ufs-esp"
    shutil.copytree(esp, folder)
    boot = folder / "EFI/BOOT"
    (boot / "BOOTAA64.EFI").rename(boot / "UNIXNU.EFI")
    shutil.copyfile(firmware / "UfsProbe.efi", boot / "BOOTAA64.EFI")
    log = output / "qemu-ufs.log"
    runner = runpy.run_path(str(UPSTREAM / "package/Scripts/qemu-run.py"))
    cmd = ["qemu-system-aarch64", "-M", "virt", "-accel", "tcg", "-cpu", "max",
           "-smp", "1", "-m", "1024", "-drive", f"if=pflash,format=raw,readonly=on,file={firmware/'QEMU_EFI.fd'}",
           "-drive", f"if=none,id=esp,format=raw,readonly=on,file=fat:{folder.resolve()}",
           "-device", "virtio-blk-pci,drive=esp,bootindex=1", *create_virtual_luns(work),
           "-device", "ramfb", "-device", "qemu-xhci", "-device", "usb-kbd", "-nic", "none",
           "-display", "none", "-no-reboot", "-monitor", "none", "-serial", f"file:{log}"]
    observe(cmd, log, milestones("ufs")[-1], runner)
    return recorded_case(output, "ufs")


def reserve_fixture(dtb, board, props):
    from memory import requests, outstanding, fdt_reservations

    # Modify only the disposable QEMU tree. Some Windows fdtput builds
    # translate binary 0x0a to CRLF, including the CDSP pd-type cell.
    raw = dtb.read_bytes()
    before, _ = index(read_tree(raw, UPSTREAM))
    require(set(props) == {"linux,initrd-start", "linux,initrd-end", "madrid,crc32"} and
            not set(props).intersection(before["/chosen"].properties), "unexpected ArmVirt properties")
    source = subprocess.check_output(["dtc", "-q", "-I", "dtb", "-O", "dts", dtb])
    # The PEI owns [0x64000000,0x80000000) above the disk, outside its early
    # heap. The CDSP pair exercises only metadata and has no physical range.
    extra = """
    / {
        soc {
            remoteproc-cdsp@26300000 {
                glink-edge {
                    qcom,fastrpc {
                        compatible = "qcom,fastrpc";
                        #address-cells = <2>; #size-cells = <2>;
                        qcom,dsp-iova-format = <1>;
                        virt_cb: compute-cb@10 {
                            compatible = "qcom,fastrpc-compute-cb";
                            reg = <12>; pd-type = <10>;
                            alloc-size-range = <0 0 3 0xffffffff>;
                            memory-region = <&virt_far>;
                        };
                    };
                };
            };
        };
        reserved-memory {
            #address-cells = <2>; #size-cells = <2>; ranges;
            test@62000000 { reg = <0 0x62000000 0 0x1000>; };
            virt_far: fastrpc_far_region { iommu-addresses = <&virt_cb 0 0 3 0xffffffff>; };
    """
    cursor = 0x64000000
    specs = requests(board)
    require(len(specs) == 12, "virtual DRAM reservation count")
    for name, (size, alignment, low, high) in sorted(specs.items()):
        start = (cursor + alignment - 1) & -alignment
        cursor = start + size
        require(low <= start < cursor <= min(0x80000000, high), "virtual DRAM pool")
        node = name.replace("-", "_") + f"@{start:x}"
        extra += f"{node} {{ reg = <0 {start:#x} 0 {size:#x}>; }};\n"
    extra += "}; chosen {\n"
    for key, data in props.items():
        extra += f"{key} = [{data.hex(' ')}];\n"
    extra += "}; };\n"
    # Use a binary output file even when the host console is in text mode.
    subprocess.run(["dtc", "-q", "-I", "dts", "-O", "dtb", "-o", dtb, "-"],
                   input=source + extra.encode("ascii"), check=True)
    data = dtb.read_bytes()
    fixture = read_tree(data, UPSTREAM)
    nodes, _ = index(fixture)
    protected = fdt_reservations(data)
    require(fdt_reservations(raw) == protected and
            all(p in nodes and nodes[p].properties == (n.properties | (props if p == "/chosen" else {}))
                for p, n in before.items()), "original QEMU FDT changed")
    require(not outstanding(fixture, board, [(0x40000000, 0xa0000000)], protected), "fixture reservation")
    require(nodes["/reserved-memory/test@62000000"].cells("reg") == [0, 0x62000000, 0, 4096]
            and nodes["/memory@40000000"].cells("reg") == [0, 0x40000000, 0, 0x60000000],
            "ArmVirt reservation and DRAM")


def packed_guests(esp, output, firmware, board):
    """Boot the test guest from the packed FAT alone. No host disk or virtio block device."""
    sys.path.insert(0, str(UPSTREAM / "scripts"))
    from unixnu import ramdisk

    work = esp.parent
    boot = esp / "EFI/BOOT"
    (boot / "BOOTAA64.EFI").rename(boot / "UNIXNU.EFI")
    shutil.copyfile(firmware / "VolumeProbe.efi", boot / "BOOTAA64.EFI")
    # Write one nonuniform extent first so the LBA pair spans two different
    # chunks. Compute the reference from the final raw sectors, independent
    # of both the EDK compressor and the in-guest decoder.
    marker = work / "sectors.bin"
    with marker.open("wb") as stream:
        for i in range(4096):
            stream.write(struct.pack("<I", i) * 128)
    fat, packed = work / "test.fat", work / "test.packed"
    with fat.open("wb") as stream:
        stream.truncate(16 << 20)
    subprocess.run(["mformat", "-i", fat, "-v", "MADRID", "-N", "240446", "::"], check=True)
    subprocess.run(["mcopy", "-i", fat, marker, "::/"], check=True)
    subprocess.run(["mcopy", "-s", "-i", fat, esp / "EFI", "::/"], check=True)
    with fat.open("rb") as stream:
        stream.seek(2047*512)
        pair = stream.read(1024)
    require(len(pair) == 1024 and pair[:512] != pair[512:], "nontrivial FAT boundary")
    env_path = os.environ.get("PATH", "")
    try:
        os.environ["PATH"] = str(firmware.resolve()) + os.pathsep + env_path
        require(ramdisk.compressor() == (firmware / "TianoCompress").resolve(), "ArmVirt compressor")
        ramdisk.encode(fat, packed)
    finally:
        os.environ["PATH"] = env_path
    size = packed.stat().st_size
    require(24 < size < 16 << 20 and ramdisk.packed(packed), "packed guest limits")
    runner = runpy.run_path(str(UPSTREAM / "package/Scripts/qemu-run.py"))
    results = []
    # 1.5 GiB starting at 0x40000000. The incompatible fixed page is
    # deliberately outside guest RAM. Both VMs boot only from the payload.
    start = 0x60000000
    placement = work / "placement.bin"
    placement.write_bytes(struct.pack("<QQ", start, start + size))
    captures = {}
    command = ["qemu-system-aarch64", "-M", "virt", "-accel", "tcg", "-cpu", "cortex-a72",
               "-smp", "1", "-m", "1536",
               "-drive", f"if=pflash,format=raw,readonly=on,file={firmware/'QEMU_EFI.fd'}",
               "-device", f"loader,file={packed},addr={start:#x},force-raw=on",
               "-fw_cfg", f"name=opt/madrid/placement,file={placement}",
               "-device", "ramfb", "-device", "qemu-xhci", "-device", "usb-kbd",
               "-nic", "none", "-display", "none", "-no-reboot", "-monitor", "none"]
    for name in RAMDISKS:
        dtb = work / (name + ".dtb")
        command[command.index("-cpu") + 1] = "max" if name in TRANSLATED else "cortex-a72"
        dump = command.copy()
        dump[2] = f"virt,dumpdtb={dtb}"
        subprocess.run([*dump, "-serial", "none"], check=True, timeout=30)
        width = int(name[-2:]) // 8
        props = {"linux,initrd-start": start.to_bytes(width, "big"),
                 "linux,initrd-end": (start + size).to_bytes(width, "big"),
                 "madrid,crc32": zlib.crc32(pair).to_bytes(4, "big")}
        reserve_fixture(dtb, board, props)
        log = output / f"qemu-{name}.log"
        captures[name] = observe([*command, "-dtb", str(dtb), "-serial", f"file:{log}"],
                                 log, milestones(name)[-1], runner, qmp_path=work / (name+".sock"),
                                 snapshot=(board, placement.read_bytes(), packed.read_bytes()))
        results.append(recorded_case(output, name))
    return results, snapshot_checks(results, captures)


def install_collection(esp, collection):
    fixture = esp / "EFI/UniXNU/Payloads/madrid-test.macho"
    fixture.write_bytes(collection)
    tree = fixture.with_suffix(".macho.adt")
    tree.write_bytes(qemu_span(tree.read_bytes(), 256))


def exercise(esp, output, name, panels=None):
    translated = name in TIMED
    if name == "fileset":
        esp = shutil.copytree(esp, esp.parent / "fileset-esp")
        fixture = esp / "EFI/UniXNU/Payloads/madrid-test.macho"
        install_collection(esp, test_collection(fixture.read_bytes()))
    gop = name != "headless" and not translated
    panel = PANELS.get(name)
    # Exercise both valid-but-unavailable sizes on the 1 GiB virtual machine.
    if name == "GOP":
        memory_case(esp/"EFI/UniXNU/Payloads", "unavailable-memory-window", 0x40000000, 0x200200000)
    log = output / f"qemu-{name.lower()}.log"
    expected = milestones(name)
    cmd = [sys.executable, UPSTREAM/"package/Scripts/qemu-run.py", esp, "--log", log,
           "--cpus", "1", "--timeout", "75", "--finish-on-expect", "--reject", "ASSERT",
           "--reject", r"(MADRID-QEMU|DARWINBOOT)[^\n]*FAIL"]
    if not gop:
        cmd.append("--no-gop")
    elif panel:
        # Give each VM a separate read-only ESP. Keep the application, drivers,
        # DTB and synthetic guest identical to the stock firmware control.
        directory = esp.parent / name
        shutil.copytree(esp, directory)
        boot = directory / "EFI/BOOT"
        (boot/"BOOTAA64.EFI").rename(boot / (name.replace("-", "") + ".EFI"))
        shutil.copyfile(panels/"PanelSelect.efi", boot/"BOOTAA64.EFI")
        runner = runpy.run_path(str(UPSTREAM / "package/Scripts/qemu-run.py"))
        command = ["qemu-system-aarch64", "-M", "virt", "-accel", "tcg", "-cpu", "max",
                   "-smp", "1", "-m", "1024",
                   "-drive", f"if=pflash,format=raw,readonly=on,file={panels/'QEMU_EFI.fd'}",
                   "-drive", f"if=none,id=esp,format=raw,readonly=on,file=fat:{directory.resolve()}",
                   "-device", "virtio-blk-pci,drive=esp", "-device", "ramfb", "-device", "qemu-xhci",
                   "-device", "usb-kbd", "-nic", "none", "-display", "none", "-no-reboot",
                   "-monitor", "none", "-serial", f"file:{log}"]
        observe(command, log, expected[-1], runner, qmp_path=esp.parent / (name + ".sock"))
        return recorded_case(output, name)
    source = log.with_suffix(".clean.log")
    if translated:
        translated_guest(esp, log, expected[-1])
    else:
        for marker in expected:
            cmd += ["--expect", re.escape(marker)]
        proc = subprocess.run(cmd)
        if proc.returncode and source.is_file():
            print(source.read_text("utf8", errors="replace")[-5500:], file=sys.stderr)
        proc.check_returncode()
    return recorded_case(output, name)


def timer_checks(args, work, image, dtb):
    """Exercise both virtual timers, then prove that the guest needs a real second CPU."""
    from verify_efi import SECOND
    for path in (args.firmware, args.variables):
        require(path.is_file() and path.stat().st_size == 64 << 20 and "," not in str(path.resolve()),
                "AAVMF code and variable template")
    esp, identities = prepare(work, args.efi, None, image, dtb)
    args.timers.mkdir(parents=True, exist_ok=False)
    report = {"qemu": subprocess.check_output(["qemu-system-aarch64", "--version"], text=True).splitlines()[0],
              "efi_sha256": identities, "firmware_sha256": hashlib.sha256(args.firmware.read_bytes()).hexdigest(),
              "variables_sha256": hashlib.sha256(args.variables.read_bytes()).hexdigest(),
              "guest_sha256": hashlib.sha256(image).hexdigest(), "dtb_sha256": hashlib.sha256(dtb).hexdigest(),
              "hardware_tested": False, "xnu_executed": False, "validation_driver": False,
              "interrupt_delivery_tested": True, "virtual_timer_ppi": 27, "cases": []}
    collection = test_collection(image)
    report["fileset_sha256"] = hashlib.sha256(collection).hexdigest()
    for mode, cpus, shift in (("mmu16k", 2, 1), ("mmu16k", 2, 2), ("mmu16k", 1, 1), ("fileset", 2, 1)):
        positive = [s for s in milestones(mode) if not s.startswith(
            ("DARWINBOOT-VALIDATION:", "DARWINBOOT-VIDEO-VALIDATION:"))]
        if mode == "fileset":
            install_collection(esp, collection)
        expected = (positive if cpus == 2 else
                    positive[:positive.index(SECOND)] + ["MADRID-QEMU FAIL 08003"])
        prefix = "fileset-" if mode == "fileset" else ""
        log = args.timers / f"{prefix}cpu{cpus}-shift{shift}.log"
        translated_guest(esp, log, expected[-1], firmware_pair=(args.firmware, args.variables),
                         cpus=cpus, shift=shift)
        clean = log.with_suffix(".clean.log")
        data = clean.read_text("utf8")
        hid_trace.check_serial(data, executed=cpus == 2)
        check_roots(data, executed=cpus == 2)
        span = guest_window(data, mode == "fileset")
        require(all(data.count(tag) == 1 for tag in expected) and
                [data.index(tag) for tag in expected] == sorted(data.index(tag) for tag in expected),
                "incomplete or reordered CPU test")
        gic = log.with_suffix(".gic.clean.log")
        report["cases"].append({"mode": mode, "smp": cpus, "icount_shift": shift, "negative": cpus == 1,
                                "gic_trace": gic.name, "gic_trace_sha256": hashlib.sha256(gic.read_bytes()).hexdigest(),
                                "irq_count": 2 if cpus == 2 else 0,
                                "markers": expected, "serial": clean.name, "memory": span,
                                "serial_sha256": hashlib.sha256(clean.read_bytes()).hexdigest()})
    (args.timers / "timers.json").write_text(json.dumps(report, indent=2)+"\n", encoding="utf8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dtb", type=Path, required=True)
    parser.add_argument("--efi", type=Path, help="Directory of release binaries. Omit for a build-only test.")
    parser.add_argument("--validation", type=Path, help="DarwinBoot validation driver from the same build.")
    parser.add_argument("--timers", type=Path, help="New directory for local CPU-only results with published EFI")
    parser.add_argument("--firmware", type=Path, help="AAVMF code for --timers")
    parser.add_argument("--variables", type=Path, help="AAVMF blank variable template for --timers")
    parser.add_argument("--panels", type=Path, default=os.getenv("MADRID_QEMU_FIRMWARE"),
                        help="ArmVirtQemu firmware and test selector from firmware.py")
    args = parser.parse_args()
    if args.timers:
        require(args.efi and args.firmware and args.variables and not args.validation and not args.panels,
                "timer tests need published EFI, firmware and variables only")
    else:
        require(not args.firmware and not args.variables and bool(args.efi) == bool(args.validation),
                "supply EFI and validation paths together")
    require(not args.panels or args.efi, "virtual panel tests require EFI inputs")
    dtb = args.dtb.read_bytes()
    with tempfile.TemporaryDirectory(prefix="madrid-virt-") as tmp:
        work = Path(tmp)
        image = build(work, dtb)
        if args.timers:
            return timer_checks(args, work, image, dtb)
        if args.efi:
            esp, identities = prepare(work, args.efi, args.validation, image, dtb)
            cases = [exercise(esp, args.efi, mode) for mode in CASES if mode not in (*PANELS, "ufs", *RAMDISKS)]
            if args.panels:
                cases += [exercise(esp, args.efi, mode, args.panels) for mode in PANELS]
                cases.append(ufs_guest(esp, args.efi, args.panels))
                diskless, handoffs = packed_guests(esp, args.efi, args.panels, read_tree(dtb, UPSTREAM))
                cases += diskless
            report = {"machine": "QEMU virt", "efi_sha256": identities,
                      "guest_sha256": hashlib.sha256(image).hexdigest(), "guest_bytes": len(image),
                      "fileset_sha256": hashlib.sha256(test_collection(image)).hexdigest(),
                      "fileset_bytes": len(test_collection(image)), "fileset_test_only": True,
                      "dtb_sha256": hashlib.sha256(dtb).hexdigest(), "dtb_bytes": len(dtb),
                      "cases": cases, "xnu_executed": False, "hardware_tested": False,
                      "boot_image_created": False}
            if args.panels:
                report["handoffs"] = handoffs
                report["ramdisk"] = json.loads((args.panels / "handoff.json").read_bytes())
                release = release_driver((args.efi / DRIVER).read_bytes(), cases)
                require(release == report["ramdisk"]["release"], "firmware volume release mismatch")
                identities[DRIVER] = release["sha256"]
            (args.efi / "uefi-test.json").write_text(json.dumps(report, indent=2)+"\n", encoding="utf8")


if __name__ == "__main__":
    main()

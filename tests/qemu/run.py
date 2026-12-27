"""QEMU virt only. Exercise the release EFI loader and portable Madrid code without a donor."""
import argparse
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
from build_drivers import inputs
from test_drivers import compile_tests
from verify_efi import inspect
from wiring import DEVICE, require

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


def build(work, dtb):
    require(dtb[:4] == bytes.fromhex("d00dfeed") and len(dtb) == int.from_bytes(dtb[4:8], "big")
            and b"xiaomi,madrid\0" in dtb and 0 < len(dtb) < 1 << 20, "Madrid test DTB")
    flags = ["--target=aarch64-none-elf", "-mstrict-align", "-mno-outline-atomics", "-mgeneral-regs-only",
             "-fpie", "-fno-stack-protector", "-ffreestanding", "-fvisibility=hidden", "-DMADRID_QEMU=1"]
    objects = compile_tests(UPSTREAM, DEVICE.parent/"QcomQshSensors", work, flags)
    include, _ = inputs(UPSTREAM, DEVICE.parent/"QcomQshSensors")
    for source in ("entry.S", "guest.c", "mmu.c"):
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
    require(sym["_start"] == PAGE and len(code)+PAGE == end and end < sym["stack_top"] <= limit < 1 << 20,
            "fixture layout")
    begin, stop = sym["fixups"], sym["fixups_end"]
    require(PAGE <= begin <= stop <= data and begin % 8 == 0 and (stop-begin) % 24 == 0, "fixup section")
    addresses = set()
    for dst, kind, value in struct.iter_unpack("<QQq", code[begin-PAGE:stop-PAGE]):
        require(kind == 1027 and data <= dst <= end-8 and dst % 8 == 0 and dst not in addresses
                and PAGE <= value < limit, "expected a unique, in-range R_AARCH64_RELATIVE data pointer")
        addresses.add(dst)
    image = synthetic(code, data, limit)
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
    identities = {app.name: inspect(app.read_bytes(), application=True), driver.name: inspect(driver.read_bytes()),
                  validator.name: inspect(validator.read_bytes())}
    shutil.copyfile(app, boot / "BOOTAA64.EFI")
    shutil.copyfile(driver, files / "DarwinBoot.efi")
    shutil.copyfile(validator, files / "DarwinBootValidation.efi")
    # The pinned loader accepts through 16 GiB, while its fixture generator
    # still defines "large" as 8 GiB + 2 MiB. Use the actual negative boundary
    # from Test/window-size.c. Neither the validator nor the loader is modified.
    subprocess.run([sys.executable, TEST/"make-fixtures.py", files, "--memory-size", "0x10000000"], check=True)
    subprocess.run(["clang", "-Wall", "-Werror", TEST/"window-size.c", "-o", work/"window-test"], check=True)
    subprocess.run([work/"window-test"], check=True)
    memory_case(files, "large-memory-window", 0x200200000, 0x400200000)
    (files / "madrid-test.macho").write_bytes(image)
    for suffix in (".adt", ".trustcache"):
        shutil.copyfile(files / ("kernel.macho"+suffix), files / ("madrid-test.macho"+suffix))
    (files / "board.dtb").write_bytes(dtb.ljust(padded(len(dtb)), b"\0"))
    subprocess.run([sys.executable, TEST/"packed_ramdisk.py", files/"board.dtb", files/"board.packed"], check=True)
    (base / "unixnu.toml").write_text("""version = 1
[boot]
timeout = 2
default = "madrid-test"
[kits]
autoload = false
[[driver]]
path = "Payloads/DarwinBoot.efi"
[[driver]]
path = "Payloads/DarwinBootValidation.efi"
[[entry]]
id = "madrid-test"
title = "Madrid portable driver tests (QEMU)"
type = "xnu"
path = "Payloads/madrid-test.macho"
args = "madrid.qemu=1"
initrd = "Payloads/board.packed"
""", encoding="utf8")
    return esp, identities


def screenshot(path, width, height):
    # Check the complete unfiltered RGB image emitted by the pinned QMP runner.
    data = path.read_bytes()
    require(data.startswith(b"\x89PNG\r\n\x1a\n"), "screendump format")
    at = 8
    for kind in (b"IHDR", b"IDAT", b"IEND"):
        size = int.from_bytes(data[at:at+4], "big")
        block = data[at+4:at+8+size]
        crc = int.from_bytes(data[at+8+size:at+12+size], "big")
        require(block[:4] == kind and zlib.crc32(block) == crc, "screendump CRC")
        if kind == b"IHDR":
            require(block[4:] == struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0), "screen size")
        elif kind == b"IDAT":
            stride = width*3 + 1
            pixel = zlib.decompressobj()
            raw = pixel.decompress(block[4:], stride*height+1)
            require(pixel.eof and not pixel.unused_data and len(raw) == stride*height
                    and not any(raw[::stride]), "RGB scanlines")
            require(sum(raw[row*stride+1:(row+1)*stride] != raw[1:stride]
                        for row in range(height)) > 32, "blank display")
        else:
            require(size == 0, "trailing screen data")
        at += size + 12
    require(at == len(data), "trailing PNG data")
    return hashlib.sha256(data).hexdigest()


def translated_guest(esp, log, target):
    # The pinned runner has no CPU selector. Reuse its stock firmware discovery
    # and serial cleanup, launching this diskless TCG case with TGran16 support.
    runner = runpy.run_path(str(UPSTREAM/"package/Scripts/qemu-run.py"))
    firmware, template = runner["find_firmware"](None)
    cmd = ["qemu-system-aarch64", "-M", "virt", "-accel", "tcg", "-cpu", "max", "-smp", "1", "-m", "1024",
           "-drive", f"if=pflash,format=raw,readonly=on,file={firmware}"]
    if template:
        variables = esp.parent / "vars.fd"
        shutil.copyfile(template, variables)
        cmd += ["-drive", f"if=pflash,format=raw,file={variables}"]
    cmd += ["-drive", f"if=none,id=esp,format=raw,readonly=on,file=fat:{esp.resolve()}",
            "-device", "virtio-blk-pci,drive=esp", "-device", "qemu-xhci", "-device", "usb-kbd",
            "-nic", "none", "-display", "none", "-no-reboot", "-monitor", "none", "-serial", f"file:{log}"]
    log.unlink(missing_ok=True)
    deadline = time.monotonic() + 75
    with subprocess.Popen(cmd) as vm:
        try:
            while time.monotonic() < deadline and vm.poll() is None:
                if log.is_file():
                    text = log.read_text("utf8", errors="replace")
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
    if target not in clean or "FAIL" in clean or "ASSERT" in clean:
        print(clean[-5500:], file=sys.stderr)
        raise RuntimeError("16 KiB translation case did not complete")
    print("\n".join(s for s in clean.splitlines() if "TGran16" in s or "MADRID-QEMU" in s))


def exercise(esp, output, name, panels=None):
    translated = name == "mmu16k"
    gop = name != "headless" and not translated
    panel = {"DSI-1": (1208, 2624), "DSI-2": (596, 976)}.get(name)
    # Exercise both valid-but-unavailable sizes on the 1 GiB virtual machine.
    if name == "GOP":
        memory_case(esp/"EFI/UniXNU/Payloads", "unavailable-memory-window", 0x40000000, 0x200200000)
    log = output / f"qemu-{name.lower()}.log"
    expected = [
        "DARWINBOOT: loader v2 installed EL1",
        "DARWINBOOT-VALIDATION: 33 rejected requests; firmware retained PASS",
        "DARWINBOOT-VIDEO-VALIDATION: 8 malformed/unsupported GOP field sets refused PASS",
        "DARWINBOOT: inputs validated; exiting boot services",
        "MADRID-QEMU EL1 entry",
        "MADRID-QEMU boot_args ADT DTB and 16KiB alignment PASS",
        "MADRID-QEMU GOP handoff PASS" if gop else "MADRID-QEMU headless handoff PASS",
    ]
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
        cmd[2] = directory
        boot = directory / "EFI/BOOT"
        (boot/"BOOTAA64.EFI").rename(boot / (name.replace("-", "") + ".EFI"))
        shutil.copyfile(panels/"PanelSelect.efi", boot/"BOOTAA64.EFI")
        width, height = panel
        shot = output / f"qemu-{name.lower()}.png"
        shot.unlink(missing_ok=True)
        cmd += ["--firmware", panels/"QEMU_EFI.fd", "--screenshot", shot]
        expected.insert(3, f"row={width*4} width={width} height={height} depth=32")
        expected += [f"MADRID-QEMU {name} geometry {width}x{height} PASS"]
    else:
        expected += ["MADRID-QEMU generic geometry PASS"]
    if translated:
        expected += ["MADRID-QEMU 16KiB translation start",
                     "MADRID-QEMU EL1 16KiB MMU and four inactive 4KiB GPU leaves PASS"]
    else:
        expected += ["MADRID-QEMU control without 16KiB translation"]
    expected += ["MADRID-QEMU portable drivers PASS"]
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
    serial = source.read_text("utf8", errors="replace")
    pos = 0
    for marker in expected:
        idx = serial.find(marker, pos)
        require(idx >= pos, "out-of-order QEMU handoff: " + marker)
        pos = idx+len(marker)
    case = {"mode": name, "cpu": "max" if translated else "cortex-a72",
            "cpu_translation_bytes": 16384 if translated else None,
            "milestones": expected, "invalid_window": 0x400200000,
            "unavailable_window": 0x200200000 if gop else 0x40000000,
            "serial_sha256": hashlib.sha256(source.read_bytes()).hexdigest()}
    if panel:
        require(f"UNIXNU: ui: graphics {width}x{height}," in serial, "menu resolution")
        case.update(width=width, height=height, row_bytes=width*4,
                    screenshot_sha256=screenshot(shot, width, height))
    return case


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dtb", type=Path, required=True)
    parser.add_argument("--efi", type=Path, help="Directory of release binaries. Omit for a build-only test.")
    parser.add_argument("--validation", type=Path, help="DarwinBoot validation driver from the same build.")
    parser.add_argument("--panels", type=Path, default=os.getenv("MADRID_QEMU_FIRMWARE"),
                        help="ArmVirtQemu firmware and test selector from firmware.py")
    args = parser.parse_args()
    require(bool(args.efi) == bool(args.validation), "supply EFI and validation paths together")
    require(not args.panels or args.efi, "virtual panel tests require EFI inputs")
    dtb = args.dtb.read_bytes()
    with tempfile.TemporaryDirectory(prefix="madrid-virt-") as tmp:
        work = Path(tmp)
        image = build(work, dtb)
        if args.efi:
            esp, identities = prepare(work, args.efi, args.validation, image, dtb)
            cases = [exercise(esp, args.efi, mode) for mode in ("headless", "mmu16k", "GOP")]
            if args.panels:
                cases += [exercise(esp, args.efi, mode, args.panels) for mode in ("DSI-1", "DSI-2")]
            report = {"machine": "QEMU virt", "efi_sha256": identities,
                      "guest_sha256": hashlib.sha256(image).hexdigest(), "guest_bytes": len(image),
                      "dtb_sha256": hashlib.sha256(dtb).hexdigest(), "dtb_bytes": len(dtb),
                      "cases": cases, "xnu_executed": False, "hardware_tested": False,
                      "boot_image_created": False}
            (args.efi / "uefi-test.json").write_text(json.dumps(report, indent=2)+"\n", encoding="utf8")


if __name__ == "__main__":
    main()

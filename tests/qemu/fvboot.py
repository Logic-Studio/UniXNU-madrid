"""ArmVirt firmware boot option, with no ESP and no application on the RAM disk."""
import argparse
from hashlib import sha256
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
import tomllib
import zlib

import run as guest
import fv_image
from check_board import UPSTREAM
from stage_ramdisk import DRIVER
from verify_efi import check_roots, inspect, milestones
from wiring import read_tree, require

sys.path.insert(0, str(UPSTREAM/"scripts"))
from unixnu import ramdisk


def payload_limit(mib):
    # The complete V57AP disk uses the same logical size as the package check.
    require(mib in (16, 64, 192), "unknown virtual FAT size")
    return (32 if mib == 192 else 16) << 20


def packed(work, folder, firmware, mib=16):
    # The only files are a boot configuration and its data. The VM cannot
    # fall back to a removable boot application or load a driver from disk.
    limit = payload_limit(mib)
    files = [p.relative_to(folder) for p in folder.rglob("*") if p.is_file()]
    require(files and not any(p.suffix.lower() == ".efi" for p in files), "unexpected disk EFI")
    fat, result = work/"payload.fat", work/"payload.packed"
    with fat.open("xb") as f:
        f.truncate(mib << 20)
    # Absolute Windows drive letters are interpreted as mtools drives.
    subprocess.run(["mformat", "-i", fat.name, "-v", "MADRID", "-N", "240446", "::"], cwd=work, check=True)
    subprocess.run(["mcopy", "-s", "-i", fat.name, (folder/"EFI").relative_to(work).as_posix(), "::/"],
                   cwd=work, check=True)
    dest = work/"check"
    dest.mkdir()
    subprocess.run(["mcopy", "-s", "-i", fat.name, "::/EFI", dest.name], cwd=work, check=True)
    def manifest(path):
        return {p.relative_to(path).as_posix().casefold(): sha256(p.read_bytes()).hexdigest()
                for p in path.rglob("*") if p.is_file()}
    source = manifest(folder)
    require(len(source) == len(files) and source == manifest(dest), "firmware FAT inventory")
    old = os.environ.get("PATH", "")
    try:
        os.environ["PATH"] = str(firmware.resolve()) + os.pathsep + old
        binary = "TianoCompress.exe" if os.name == "nt" else "TianoCompress"
        require(ramdisk.compressor() == (firmware/binary).resolve(), "ArmVirt compressor")
        ramdisk.encode(fat, result)
    finally:
        os.environ["PATH"] = old
    with fat.open("rb") as f:
        f.seek(2047*512)
        crc = zlib.crc32(f.read(1024))
    require(24 < result.stat().st_size < limit and ramdisk.packed(result), "packed boot option fixture")
    return result, crc, source


def placement(work, firmware, payload, *, fileset=False):
    start = 0x60000000
    size = payload.stat().st_size
    require(24 < size < payload_limit(192 if fileset else 16) and start+size <= 0x62000000,
            "ArmVirt PEI placement")
    record = work/"placement.bin"
    record.write_bytes(struct.pack("<QQ", start, start+size))
    return ["-drive", f"if=pflash,format=raw,readonly=on,file={firmware/'QEMU_BOOT.fd'}",
            "-device", f"loader,file={payload},addr={start:#x},force-raw=on",
            "-fw_cfg", f"name=opt/madrid/placement,file={record}"]


def machine(work, firmware, tree, payload, crc, cpu="max"):
    start, size, dtb = 0x60000000, payload.stat().st_size, work/"virt.dtb"
    cmd = ["qemu-system-aarch64", "-M", "virt", "-accel", "tcg", "-cpu", cpu, "-smp", "1", "-m", "1536",
           *placement(work, firmware, payload),
           "-device", "ramfb", "-device", "qemu-xhci", "-device", "usb-kbd",
           "-nic", "none", "-display", "none", "-no-reboot", "-monitor", "none"]
    dump = cmd.copy()
    dump[2] = f"virt,dumpdtb={dtb}"
    subprocess.run([*dump, "-serial", "none"], check=True, timeout=30)
    guest.reserve_fixture(dtb, tree, {"linux,initrd-start": start.to_bytes(8, "big"),
                                     "linux,initrd-end": (start+size).to_bytes(8, "big"),
                                     "madrid,crc32": crc.to_bytes(4, "big")})
    return [*cmd, "-dtb", str(dtb)]


def data_disk(work, esp, names):
    """Only the listed, measured inputs can appear in the read-only RAM disk."""
    base = work/"disk/EFI/UniXNU"
    (base/"Payloads").mkdir(parents=True)
    src = esp/"EFI/UniXNU"
    config = (src/"unixnu.toml").read_text("utf8")
    driver = '[[driver]]\npath = "Payloads/DarwinBoot.efi"\n'
    require(config.count(driver) == 1, "unexpected EFI configuration")
    config = config.replace(driver, "")
    require("driver" not in tomllib.loads(config), "disk driver forbidden")
    (base/"unixnu.toml").write_bytes(config.encode("utf8"))
    for name in names:
        shutil.copyfile(src/"Payloads"/name, base/"Payloads"/name)
    return work/"disk"


def source_disk(work, args, inputs, *, fileset=False, sgi=False):
    """Package a measured kernel and ADT, adding the verified trust cache for a local fileset only."""
    directory = args.firmware.resolve().parent
    require(args.firmware.name == "QEMU_BOOT.fd", "unexpected boot option ROM")
    recorded = json.loads((directory/"embedded.json").read_bytes())
    raw = args.firmware.read_bytes()
    original = json.loads((args.efi/"uefi-test.json").read_bytes())
    dtb = args.firmware_dtb.read_bytes()
    require(sha256(dtb).hexdigest() == original["dtb_sha256"], "unrelated board definitions")
    hashes = dict(inputs["efi_sha256"])
    hashes[DRIVER] = inspect((args.efi/DRIVER).read_bytes())
    require(all(original["efi_sha256"][k] == v for k, v in hashes.items()) and
            recorded["firmware_sha256"] == sha256(raw).hexdigest() != recorded["control_sha256"] and
            recorded["edk2"] == fv_image.EDK2 and all(recorded["modules"][k] == v for k, v in hashes.items()) and
            fv_image.audit(raw, recorded["modules"]) == recorded["volume"], "ArmVirt release readback")
    names = ("kernel.macho", "kernel.macho.adt")
    if fileset:
        names += ("kernel.macho.trustcache",)
    data = data_disk(work, work/"esp", names)
    payload, crc, files = packed(work, data, args.compressor_dir, mib=192 if fileset else 64)
    if fileset:
        from native import kernel_config
        require(files == {"efi/unixnu/unixnu.toml": sha256(kernel_config(embedded=True, sgi=sgi)).hexdigest(),
                          "efi/unixnu/payloads/kernel.macho": inputs["kernel_sha256"],
                          "efi/unixnu/payloads/kernel.macho.adt": inputs["adt_sha256"],
                          "efi/unixnu/payloads/kernel.macho.trustcache": inputs["trust_sha256"]},
                "unexpected V57AP firmware disk contents")
    inputs["embedded"] = dict(recorded, files=files, packed_bytes=payload.stat().st_size,
                              dtb_sha256=original["dtb_sha256"], packed_sha256=sha256(payload.read_bytes()).hexdigest())
    return placement(work, directory, payload, fileset=fileset), crc


def source_tree(work, dtb, crc):
    length = (work/"payload.packed").stat().st_size
    guest.reserve_fixture(work/"virt.dtb", read_tree(dtb.read_bytes(), UPSTREAM), {
        "linux,initrd-start": (0x60000000).to_bytes(8, "big"),
        "linux,initrd-end": (0x60000000+length).to_bytes(8, "big"),
        "madrid,crc32": crc.to_bytes(4, "big")})


def firmware_start(serial, entry):
    require(not any(bad in serial for bad in ("starting as application", "MADRID-RAMDISK ", "MADRID-DXE ",
                                              "UNIXNU: driver ", "-VALIDATION:", "FAIL", "ASSERT",
                                              "config: none found", "boot refused", "firmware retained")),
            "alternate boot path or firmware failure")
    started, = re.findall(r'BdsDxe: starting Boot([0-9A-Fa-f]{4}) "UniXNU"', serial)
    option = f'Boot{started} "UniXNU" from Fv(64074AFE-340A-4BE6-94BA-91B5B4D0F71E)/FvFile({fv_image.APP})'
    # A firmware-resident DXE can run before ConOut exists. Require both
    # BDS events, the protocol handoff and the EL read by the entry stub.
    expected = [f"BdsDxe: loading {option}", f"BdsDxe: starting {option}",
                "starting as firmware boot option", r"UNIXNU: config: loaded \EFI\UniXNU\unixnu.toml",
                "UNIXNU: config: 1 entries, 0 drivers", f"UNIXNU: menu: shown 1 entries, default 0 '{entry}'",
                "UNIXNU: menu: timeout, booting default 0", f"UNIXNU: boot: entry '{entry}'",
                "UNIXNU: xnu: handing off 0 staged kext(s) to loader"]
    if "DARWINBOOT: loader " in serial:
        expected.insert(0, "DARWINBOOT: loader v2 installed EL1")
        require(serial.count("DARWINBOOT: loader ") == 1, "unexpected loader")
    return started, expected


def check_boot(serial):
    started, expected = firmware_start(serial, "madrid-test")
    expected += ["DARWINBOOT: ARM64 va=0xFFFFFFF007004000 ", "DARWINBOOT: command line: madrid.qemu=1\n",
                "DARWINBOOT: inputs validated; exiting boot services", "DARWINBOOT: hand-off to the kernel",
                "CurrentEL 1  SCTLR_EL1 ", "TGran16 2 [supported]", "MADRID-QEMU EL1 entry",
                "MADRID-QEMU boot_args ADT DTB and 16KiB alignment PASS", "MADRID-QEMU GOP handoff PASS"]
    start = "MADRID-QEMU generic geometry PASS"
    tail = milestones("chosen64")
    expected += tail[tail.index(start):]
    pos = 0
    for marker in expected:
        require(serial.count(marker) == 1 and serial.find(marker, pos) >= pos, "firmware boot marker "+marker)
        pos = serial.index(marker, pos)+len(marker)
    check_roots(serial, executed=True)
    guest.hid_trace.check_serial(serial)
    return dict(boot_option=started, markers=expected, handoff_passed=True)


def audit_profile(efi):
    """Compare the EL1 witness to the measured EFI and firmware inputs, without retaining the ROM."""
    original = json.loads((efi/"uefi-test.json").read_bytes())
    profile = json.loads((efi/"fv/firmware.json").read_bytes())
    raw = (efi/"fv/firmware.clean.log").read_bytes()
    actual = check_boot(raw.decode("utf8"))
    require(sha256(raw).hexdigest() == profile["serial_sha256"] and
            all(profile[k] == v for k, v in actual.items()) and
            all(profile[k] is False for k in ("hardware_tested", "xnu_executed", "boot_passed")),
            "unexpected firmware observation")
    volume, modules = profile["volume"], profile["modules"]
    require(profile["edk2"] == fv_image.EDK2 and profile["firmware_sha256"] != profile["control_sha256"]
            and volume["module_count"] == 4 and volume["registrar_dependencies"] is True and
            4 <= volume["files"] <= 512 and 0 < volume["bytes"] <= 16 << 20 and
            set(modules) == {name for name, _, _ in fv_image.MODULES.values()} and len(set(modules.values())) == 4,
            "unexpected FV readback")
    for name in (DRIVER, "UniXNU.efi", "DarwinBoot.efi"):
        require(inspect((efi/name).read_bytes(), application=name == "UniXNU.efi") ==
                modules[name] == original["efi_sha256"][name], "FV release module " + name)
    files = profile["files"]
    expect = {"efi/unixnu/payloads/"+n for n in ("madrid-test.macho", "madrid-test.macho.adt",
                                                 "madrid-test.macho.trustcache", "board.packed")}
    require(set(files) == expect | {"efi/unixnu/unixnu.toml"} and 24 < profile["packed_bytes"] < 16 << 20
            and files["efi/unixnu/payloads/madrid-test.macho"] == profile["guest_sha256"] == original["guest_sha256"]
            and profile["dtb_sha256"] == original["dtb_sha256"] and
            all(re.fullmatch("[0-9a-f]{64}", value) for value in (
                *modules.values(), *files.values(), profile["firmware_sha256"], profile["control_sha256"],
                volume["main_sha256"])), "FV test transport")
    return profile


def execute(work, args):
    recorded = json.loads((args.firmware/"embedded.json").read_bytes())
    require(sha256((args.firmware/"QEMU_BOOT.fd").read_bytes()).hexdigest() == recorded["firmware_sha256"],
            "mismatched boot volume")
    dtb = (args.efi/"madrid.dtb").read_bytes()
    original = json.loads((args.efi/"uefi-test.json").read_bytes())
    image = guest.build(work, dtb)
    require(sha256(image).hexdigest() == original["guest_sha256"], "different guest binary")
    esp, hashes = guest.prepare(work, args.efi, None, image, dtb)
    hashes[DRIVER] = original["efi_sha256"][DRIVER]
    hashes["UniXNUDxe.efi"] = inspect(args.registrar.read_bytes())
    require(recorded["modules"] == hashes, "different embedded firmware modules")
    require(fv_image.audit((args.firmware/"QEMU_BOOT.fd").read_bytes(), hashes) == recorded["volume"],
            "firmware readback changed")
    data = data_disk(work, esp, ("madrid-test.macho", "madrid-test.macho.adt",
                                 "madrid-test.macho.trustcache", "board.packed"))
    payload, crc, files = packed(work, data, args.firmware)
    cmd = machine(work, args.firmware, read_tree(dtb, UPSTREAM), payload, crc)
    runner = runpy.run_path(str(UPSTREAM/"package/Scripts/qemu-run.py"))
    log = args.out/"firmware.log"
    guest.observe([*cmd, "-serial", f"file:{log}"], log, "MADRID-QEMU portable drivers PASS", runner)
    serial = log.with_suffix(".clean.log").read_bytes()
    result = check_boot(serial.decode("utf8"))
    for before, after in ((fv_image.APP, fv_image.REGISTER), ("CurrentEL 1", "CurrentEL 2"),
                          ("firmware boot option", "application"), ("0 drivers", "1 drivers"),
                          ("BdsDxe: loading", "BdsDxe: ignored"), ("hand-off to the kernel", "missing")):
        try:
            check_boot(serial.decode("utf8").replace(before, after))
        except ValueError:
            continue
        raise ValueError("firmware control accepted " + before)
    result.update(recorded, guest_sha256=sha256(image).hexdigest(), dtb_sha256=sha256(dtb).hexdigest(),
                  files=files, packed_bytes=payload.stat().st_size, serial_sha256=sha256(serial).hexdigest(),
                  xnu_executed=False, hardware_tested=False, boot_passed=False)
    (args.out/"firmware.json").write_text(json.dumps(result, indent=2, sort_keys=True)+"\n", encoding="utf8")
    print("Firmware boot option, packed data-only FAT and direct EL1 handoff verified")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for field in ("firmware", "efi", "registrar", "out"):
        cli.add_argument("--"+field, required=True, type=Path)
    args = cli.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="madrid-fv-") as tmp:
        execute(Path(tmp), args)

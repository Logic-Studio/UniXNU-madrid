"""Build disposable ArmVirtQemu firmware for two display modes and a read-only FAT transport."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from uuid import UUID

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "tools"))
from stage_ramdisk import DRIVER, DRIVER_GUID, HEADERS, MODULE as RAMDISK, stage
from verify_efi import inspect, release_driver
from check_board import UPSTREAM
from wiring import require
EDK2 = "fbe0805b2091393406952e84724188f8c1941837"
RAMFB = "OvmfPkg/QemuRamfbDxe/QemuRamfb.c"
DSC = "ArmVirtPkg/ArmVirtQemu.dsc"
FV = "ArmVirtPkg/ArmVirtQemuFvMain.fdf.inc"
PEI = "ArmVirtPkg/Library/PlatformPeiLib/PlatformPeiLib.c"
FWCFG = "OvmfPkg/Library/QemuFwCfgLib/QemuFwCfgMmioPeiLib.inf"
UFS = ("MdeModulePkg/Bus/Pci/UfsPciHcDxe/UfsPciHcDxe.inf",
       "MdeModulePkg/Bus/Ufs/UfsPassThruDxe/UfsPassThruDxe.inf")
APPS = ("PanelSelect", "VolumeProbe", "UfsProbe")
MODULES = (
    "BaseTools/Source/C/BrotliCompress/brotli",
    "MdeModulePkg/Library/BrotliCustomDecompressLib/brotli",
    "MdeModulePkg/Universal/RegularExpressionDxe/oniguruma",
    "MdePkg/Library/BaseFdtLib/libfdt",
    "MdePkg/Library/MipiSysTLib/mipisyst",
    "CryptoPkg/Library/OpensslLib/openssl",
    "CryptoPkg/Library/MbedTlsLib/mbedtls",
    "SecurityPkg/DeviceSecurity/SpdmLib/libspdm",
)


def storage(dest):
    from storage_fixture import root_oracle
    (dest / "MadridRootTest.inc").write_text(root_oracle(), encoding="ascii")
    # GCC in the isolated EDK II build uses -nostdinc. Expose the compiler's
    # fixed-width types to the unchanged portable Madrid storage sources.
    for name in ("MadridStorage.c", "MadridStorage.h", "MadridWiring.inc"):
        shutil.copyfile(HERE.parents[1] / "drivers" / name, dest / name)
    for header, source in {
        "stdbool.h": "#define bool _Bool\n#define true 1\n#define false 0\n",
        "stddef.h": "typedef __SIZE_TYPE__ size_t;\n",
        "stdint.h": ("typedef __UINTPTR_TYPE__ uintptr_t;\n#define UINTPTR_MAX __UINTPTR_MAX__\n"
                     + "".join(f"typedef __UINT{n}_TYPE__ uint{n}_t;\n#define UINT{n}_MAX __UINT{n}_MAX__\n"
                               for n in (8, 16, 32, 64))),
    }.items():
        (dest / header).write_text("#pragma once\n" + source, encoding="ascii")


def sparse_lun_scan(work):
    # UfsRwDeviceDesc clears its in/out size on an absent unit. Restore
    # capacity on each request in this private edk2-stable202502 copy so
    # missing LUNs 1..3 cannot truncate the descriptor for LUN 4.
    path = work / Path(UFS[1]).with_name("UfsPassThru.c")
    original = path.read_text("utf8")
    capacity = "UnitDescriptorSize = sizeof (UFS_UNIT_DESC);"
    loop = "  for (Index = 0; Index < 8; Index++) {\n"
    read = "    Status = UfsRwDeviceDesc (Private, TRUE, UfsUnitDesc,"
    anchor = "  " + capacity + "\n" + loop + read
    if original.count(anchor) != 1:
        raise ValueError("unexpected UFS descriptor enumeration")
    path.write_text(original.replace(anchor, loop + "    " + capacity + "\n" + read), encoding="utf8")


def release_section(work, binary):
    """Add the exact Mu binary to this FV. TRUE, END mirrors the pinned INF."""
    summary = release_driver(binary)
    digest = summary["sha256"]
    root = work / "ArmVirtPkg"
    (root / DRIVER).write_bytes(binary)
    (root / "Madrid.depex").write_bytes(bytes((6, 8)))
    rows = ["  " + ", ".join(f"0x{x:02x}" for x in binary[at:at+16]) + ","
            for at in range(0, len(binary), 16)]
    oracle = (f'#define EXPECTED_DXE_SHA256 "{digest}"\nSTATIC CONST UINT8 mExpectedDxe[] = {{\n'
              + "\n".join(rows) + "\n};\n")
    file = (f"\n  FILE DRIVER = {DRIVER_GUID} {{\n"
            "    SECTION DXE_DEPEX = ArmVirtPkg/Madrid.depex\n"
            f"    SECTION PE32 = ArmVirtPkg/{DRIVER}\n"
            '    SECTION UI = "MadridRamDiskDxe"\n  }\n')
    return oracle, file, summary


def configure(work, binary):
    sparse_lun_scan(work)
    src = work / RAMFB
    original = src.read_text("utf8")
    key = "STATIC EFI_GRAPHICS_OUTPUT_MODE_INFORMATION  mQemuRamfbModeInfo[] = {"
    if original.count(key) != 1:
        raise ValueError("unexpected ramfb")
    start = original.index(key)
    end = original.index("\n};", start)
    if original[start:end].count("HorizontalResolution") != 3:
        raise ValueError("unexpected modes")
    # Retain all three standard modes, including the default 800x600 text console.
    modes = ",{\n    0, 1208, 2624\n  },{\n    0, 596, 976\n  }"
    # No other DXE allocation may share the EL1 guest's last 16 KiB page.
    # Give both modes an explicitly aligned and padded ramfb in this image.
    alloc = "AllocateReservedPages (Pages)"
    sizing = "EFI_SIZE_TO_PAGES (MaxFbSize)"
    if original.count(alloc) != 1 or original.count(sizing) != 1:
        raise ValueError("unexpected ramfb allocation")
    ramfb = (original[:end] + modes + original[end:]).replace(
        sizing, "EFI_SIZE_TO_PAGES (ALIGN_VALUE (MaxFbSize, SIZE_16KB))")
    src.write_text(ramfb.replace(alloc, "AllocateAlignedReservedPages (Pages, SIZE_16KB)"), encoding="utf8")
    # Never use the upstream fixed address, even on the virtual machine.
    report = stage(work / RAMDISK)
    oracle, section, report["release"] = release_section(work, binary)
    platform = work / DSC
    with platform.open("a", encoding="utf8") as f:
        f.write("\n[LibraryClasses.common.PEIM]\n  QemuFwCfgLib|" + FWCFG + "\n")
        f.write("\n[Components.AARCH64]\n")
        for app in APPS:
            dest = work / "ArmVirtPkg" / app
            dest.mkdir()
            for ext in ("inf", "c"):
                shutil.copyfile(HERE / f"{app}.{ext}", dest / f"{app}.{ext}")
            if app == "VolumeProbe":
                (dest / "ExpectedDxe.h").write_text(oracle, encoding="ascii")
                for header in HEADERS:
                    shutil.copyfile(work / RAMDISK / header, dest / header)
            if app == "UfsProbe":
                storage(dest)
            f.write(f"  ArmVirtPkg/{app}/{app}.inf")
            if app == "VolumeProbe":
                f.write(" {\n    <LibraryClasses>\n"
                        "      FdtLib|MdePkg/Library/BaseFdtLib/BaseFdtLib.inf\n  }")
            f.write("\n")
        for module in UFS:
            f.write("  " + module + "\n")
    fv = work / FV
    content = fv.read_text("utf8")
    fat = "  INF FatPkg/EnhancedFatDxe/Fat.inf"
    if content.count(fat) != 1 or "DiskIoDxe/DiskIoDxe.inf" not in content:
        raise ValueError("unexpected ArmVirt FAT drivers")
    modules = "".join("\n  INF " + name for name in UFS)
    fv.write_text(content.replace(fat, fat + section + modules), encoding="utf8")
    platform = work / PEI
    content = platform.read_text("utf8")
    include = "#include <Guid/FdtHob.h>"
    handoff = "  *FdtHobData = (UINTN)NewBase;"
    if content.count(include) != 1 or content.count(handoff) != 1:
        raise ValueError("unexpected ArmVirt PEI handoff")
    content = content.replace(include, include + '\n#include "PayloadHob.h"')
    platform.write_text(content.replace(handoff, handoff + "\n  MadridTestPayloadHob (NewBase);"),
                        encoding="utf8")
    shutil.copyfile(HERE / "PayloadHob.h", platform.with_name("PayloadHob.h"))
    for header in ("MadridHandoff.h", "MadridAllocation.h", "MadridReserved.h", "MadridPei.h"):
        shutil.copyfile(work / RAMDISK / header, platform.with_name(header))
    desc = platform.with_suffix(".inf")
    info = desc.read_text("utf8")
    if info.count("[LibraryClasses]") != 1 or "QemuFwCfgLib" in info:
        raise ValueError("unexpected PEI provider")
    desc.write_text(info.replace("[LibraryClasses]", "[LibraryClasses]\n  BaseLib\n  QemuFwCfgLib"),
                    encoding="utf8")
    return report


def embed_boot_option(work, directory, registrar):
    """Second ArmVirt FV only. Register the release app in the VM's own boot manager."""
    pkg = UPSTREAM/"package/UniXNUPkg"
    app = "9B665204-A133-47A2-9396-9E2B370A4E25"
    reg = "29B950CF-586D-49EA-9D71-F88645CCDAF6"
    boot = "1B64AF87-8415-4B57-9B16-680D70913B9F"
    inf = (pkg/"Driver/UniXNUDxe/UniXNUDxe.inf").read_text("utf8")
    require(inf.split("[Depex]")[-1].strip() ==
            "gEfiVariableArchProtocolGuid AND gEfiVariableWriteArchProtocolGuid", "registrar dependencies")
    # PI PUSH, PUSH, AND, END. Match the two protocols declared by the pinned INF.
    depex = (b"\x02" + UUID("1E5668E2-8481-11D4-BCF1-0080C73C8881").bytes_le
             + b"\x02" + UUID("6441F818-6362-4E44-B570-7DBA31DD2453").bytes_le + b"\x03\x08")
    target = work/"ArmVirtPkg"
    (target/"UniXNUDxe.depex").write_bytes(depex)
    additions = []
    hashes = {DRIVER: release_driver((target/DRIVER).read_bytes())["sha256"]}
    for guid, source, path in (
            (app, pkg/"Application/UniXNU/UniXNU.inf", directory/"UniXNU.efi"),
            (reg, pkg/"Driver/UniXNUDxe/UniXNUDxe.inf", registrar),
            (boot, UPSTREAM/"drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.inf", directory/"DarwinBoot.efi")):
        record = source.read_text("utf8")
        require(re.findall(r"^\s*FILE_GUID\s*=\s*([0-9A-Fa-f-]+)", record, re.M) == [guid],
                "unexpected FV file identity")
        name = source.stem
        require(path.name == name+".efi", "wrong image name")
        raw = path.read_bytes()
        hashes[path.name] = inspect(raw, application=guid == app)
        (target/path.name).write_bytes(raw)
        kind = "APPLICATION" if guid == app else "DRIVER"
        dep = "    SECTION DXE_DEPEX = ArmVirtPkg/UniXNUDxe.depex\n" if guid == reg else ""
        additions.append(f"  FILE {kind} = {guid} {{\n" + dep +
                         f"    SECTION PE32 = ArmVirtPkg/{path.name}\n"
                         f'    SECTION UI = "{name}"\n  }}\n')
    fv = work / FV
    text = fv.read_text("utf8")
    require(len(hashes) == len(set(hashes.values())) == 4, "duplicate FV module")
    anchor = "  INF FatPkg/EnhancedFatDxe/Fat.inf"
    require(text.count(anchor) == 1 and text.count(DRIVER_GUID) == 1
            and all(guid not in text for guid in (app, reg, boot)), "ambiguous boot volume")
    fv.write_text(text.replace(anchor, anchor+"\n"+"".join(additions)), encoding="utf8")
    return hashes


def build(checkout, output, driver, registrar=None):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=checkout, text=True).strip()

    if git("rev-parse", "HEAD") != EDK2 or git("status", "--porcelain"):
        raise ValueError("expected a clean edk2-stable202502 checkout")
    for name in MODULES:
        if git("-C", name, "rev-parse", "HEAD") != git("rev-parse", "HEAD:" + name):
            raise ValueError(f"uninitialized submodule {name}")
    with tempfile.TemporaryDirectory(prefix="madrid-armvirt-") as tmp:
        work = Path(tmp) / "edk2"
        shutil.copytree(checkout, work, ignore=shutil.ignore_patterns(".git", "Build", "__pycache__"),
                        symlinks=True)
        report = configure(work, driver.read_bytes())
        args = """set -eo pipefail
export GCC5_AARCH64_PREFIX=aarch64-linux-gnu-
source edksetup.sh
make -j4 -C BaseTools
build -a AARCH64 -b RELEASE -t GCC5 -n 4 -p ArmVirtPkg/ArmVirtQemu.dsc
"""
        log = Path(tmp) / "build.log"
        out = work / "Build/ArmVirtQemu-AARCH64/RELEASE_GCC5"
        output.mkdir(parents=True, exist_ok=True)
        def compile_fd(name):
            with log.open("wb") as stream:
                p = subprocess.run(["bash", "-c", args], cwd=work, stdout=stream, stderr=subprocess.STDOUT)
            if p.returncode:
                lines = log.read_text(errors="replace").splitlines()
                for line in [s for s in lines if "error" in s.lower() and " -Werror" not in s][-20:] + lines[-32:]:
                    print(line[:500])
                p.check_returncode()
            fd = (out/"FV/QEMU_EFI.fd").read_bytes()
            require(1 << 20 <= len(fd) <= 64 << 20, "unexpected ArmVirt firmware length")
            with (output/name).open("xb") as f:
                f.write(fd)
                f.truncate(64 << 20)
            return sha256((output/name).read_bytes()).hexdigest()
        plain = compile_fd("QEMU_EFI.fd")
        (output / "handoff.json").write_text(json.dumps(report, sort_keys=True) + "\n", encoding="utf8")
        for app in APPS:
            shutil.copyfile(out / "AARCH64" / (app + ".efi"), output / (app + ".efi"))
        shutil.copyfile(work / "BaseTools/Source/C/bin/TianoCompress", output / "TianoCompress")
        (output / "TianoCompress").chmod(0o755)
        print(f"QEMU ramfb and RAM disk test firmware built from {EDK2}")
        if registrar:
            hashes = embed_boot_option(work, driver.parent, registrar)
            registered = compile_fd("QEMU_BOOT.fd")
            require(registered != plain, "firmware boot volume missing")
            (output/"embedded.json").write_text(json.dumps(dict(modules=hashes, edk2=EDK2,
                control_sha256=plain, firmware_sha256=registered), sort_keys=True)+"\n", encoding="utf8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--registrar", type=Path, help="Also build the disposable full firmware boot path")
    args = parser.parse_args()
    build(args.checkout.resolve(), args.output.resolve(), args.driver.resolve(),
          args.registrar.resolve() if args.registrar else None)

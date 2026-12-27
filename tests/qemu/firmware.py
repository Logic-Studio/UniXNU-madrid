"""Build disposable ArmVirtQemu firmware for two display modes and a read-only FAT transport."""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "tools"))
from stage_ramdisk import HEADERS, MODULE as RAMDISK, stage
EDK2 = "fbe0805b2091393406952e84724188f8c1941837"
RAMFB = "OvmfPkg/QemuRamfbDxe/QemuRamfb.c"
DSC = "ArmVirtPkg/ArmVirtQemu.dsc"
FV = "ArmVirtPkg/ArmVirtQemuFvMain.fdf.inc"
PEI = "ArmVirtPkg/Library/PlatformPeiLib/PlatformPeiLib.c"
INF = RAMDISK + "/UniXNURamDiskDxe.inf"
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


def configure(work):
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
    src.write_text(original[:end] + modes + original[end:], encoding="utf8")
    # Never use the upstream fixed address, even on the virtual machine.
    report = stage(work / RAMDISK)
    # edk2-stable202502 has FdtGetProperty but lacks the newer FdtGetProp.
    # Compile the staged DXE through a private shim in the disposable tree.
    desc = work / INF
    text = desc.read_text("utf8")
    if text.count("UniXNURamDiskDxe.c") != 1:
        raise ValueError("unexpected RAM disk sources")
    desc.write_text(text.replace("UniXNURamDiskDxe.c", "ArmVirtRamDisk.c"), encoding="utf8")
    shutil.copyfile(HERE / "ArmVirtRamDisk.c", desc.with_name("ArmVirtRamDisk.c"))
    platform = work / DSC
    with platform.open("a", encoding="utf8") as f:
        f.write("\n[Components.AARCH64]\n")
        for app in ("PanelSelect", "VolumeProbe"):
            dest = work / "ArmVirtPkg" / app
            dest.mkdir()
            for ext in ("inf", "c"):
                shutil.copyfile(HERE / f"{app}.{ext}", dest / f"{app}.{ext}")
            if app == "VolumeProbe":
                for header in HEADERS:
                    shutil.copyfile(work / RAMDISK / header, dest / header)
            f.write(f"  ArmVirtPkg/{app}/{app}.inf\n")
        f.write("  " + INF + " {\n    <LibraryClasses>\n"
                "      FdtLib|MdePkg/Library/BaseFdtLib/BaseFdtLib.inf\n  }\n")
    fv = work / FV
    content = fv.read_text("utf8")
    fat = "  INF FatPkg/EnhancedFatDxe/Fat.inf"
    if content.count(fat) != 1 or "DiskIoDxe/DiskIoDxe.inf" not in content:
        raise ValueError("unexpected ArmVirt FAT drivers")
    fv.write_text(content.replace(fat, fat + "\n  INF " + INF), encoding="utf8")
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
    shutil.copyfile(work / RAMDISK / "MadridHandoff.h", platform.with_name("MadridHandoff.h"))
    return report


def build(checkout, output):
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
        report = configure(work)
        args = """set -eo pipefail
export GCC5_AARCH64_PREFIX=aarch64-linux-gnu-
source edksetup.sh
make -j4 -C BaseTools
build -a AARCH64 -b RELEASE -t GCC5 -n 4 -p ArmVirtPkg/ArmVirtQemu.dsc
"""
        log = Path(tmp) / "build.log"
        with log.open("wb") as stream:
            p = subprocess.run(["bash", "-c", args], cwd=work, stdout=stream, stderr=subprocess.STDOUT)
        if p.returncode:
            lines = log.read_text(errors="replace").splitlines()
            for line in [s for s in lines if "error" in s.lower() and " -Werror" not in s][-20:] + lines[-32:]:
                print(line[:500])
            p.check_returncode()
        out = work / "Build/ArmVirtQemu-AARCH64/RELEASE_GCC5"
        fd = (out/"FV/QEMU_EFI.fd").read_bytes()
        if not 1 << 20 <= len(fd) <= 64 << 20:
            raise ValueError("unexpected ArmVirt firmware length")
        output.mkdir(parents=True, exist_ok=True)
        import json
        (output / "handoff.json").write_text(json.dumps(report, sort_keys=True) + "\n", encoding="utf8")
        with (output/"QEMU_EFI.fd").open("wb") as f:
            f.write(fd)
            f.truncate(64 << 20)
        for app in ("PanelSelect.efi", "VolumeProbe.efi"):
            shutil.copyfile(out / "AARCH64" / app, output / app)
        shutil.copyfile(work / "BaseTools/Source/C/bin/TianoCompress", output / "TianoCompress")
        (output / "TianoCompress").chmod(0o755)
        print(f"QEMU ramfb and RAM disk test firmware built from {EDK2}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    build(args.checkout.resolve(), args.output.resolve())

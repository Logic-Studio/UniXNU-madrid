"""Compile and start standalone ARM64 VirtIO diagnostics, without any guest disks."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess


HERE = Path(__file__).resolve().parent
DRIVERS = HERE.parents[1]/"drivers"


def compile_guest(work, name, tree=None, qsh=None, sources=()):
    flags = ["--target=aarch64-none-elf", "-Oz", "-ffreestanding", "-fno-stack-protector",
             "-ffunction-sections", "-fdata-sections", "-mgeneral-regs-only", "-mstrict-align",
             "-Wall", "-Wextra", "-Werror", "-std=c11"]
    if tree:
        for path in (DRIVERS, tree/"drivers/NativeIOA2Audio/include", tree/"drivers/QcomGeniSpi",
                     tree/"kits/ArmSmmu4K", qsh):
            flags += ["-I", path]
    elf, objects = work/f"{name}_el1.elf", []
    for source in (HERE/f"{name}_el1.c", *sources):
        obj = work/(source.stem + ".o")
        subprocess.run(["clang", *flags, "-c", source, "-o", obj], check=True)
        objects.append(obj)
    subprocess.run([shutil.which("ld.lld") or "ld.lld", "-flavor", "gnu", "--no-undefined",
                    "--gc-sections", "-Ttext=0x40200000", "-e", "_start", "-o", elf, *objects], check=True)
    return elf


def command(qemu, elf, devices, *, serial="stdio"):
    return [qemu, "-M", "virt,virtualization=off,secure=off,gic-version=3",
            "-cpu", "cortex-a710", "-smp", "1", "-m", "256", "-accel", "tcg,thread=single",
            "-nodefaults", "-display", "none", "-monitor", "none", "-nic", "none", "-serial", serial,
            "-no-reboot", "-kernel", elf.resolve(), "-global", "virtio-mmio.force-legacy=false", *devices]


def main(name, description, devices, build, run, *, board=True):
    cli = argparse.ArgumentParser(description=description)
    if board:
        cli.add_argument("--tree", type=Path, default=HERE.parents[2]/"UniXNU")
        cli.add_argument("--qsh", type=Path, default=HERE.parents[2]/"QcomQshSensors")
    cli.add_argument("--qemu", default="qemu-system-aarch64")
    cli.add_argument("--elf", type=Path, help=f"Use a previously built {name}_el1.elf")
    cli.add_argument("--output", type=Path, required=True, help="New report directory")
    args = cli.parse_args()
    qemu = shutil.which(args.qemu)
    if not qemu:
        cli.error("AArch64 QEMU not found")
    work = args.output.resolve()
    work.mkdir(parents=True, exist_ok=False)
    deps = (args.tree, args.qsh) if board else ()
    elf = args.elf.resolve() if args.elf else build(work, *deps)
    report = run(work, Path(qemu).resolve(), elf)
    print(name, "ARM64 guest I/O verified", flush=True)
    report.update(qemu=subprocess.check_output([qemu, "--version"], text=True, timeout=10).splitlines()[0],
                  elf_sha256=sha256(elf.read_bytes()).hexdigest(), devices=devices(),
                  xnu_executed=False, hardware_tested=False, boot_passed=False)
    report[name+"_passed"] = True
    (work/(name+".json")).write_text(json.dumps(report, indent=2, sort_keys=True)+"\n", encoding="utf8")

"""Exercise PSCI, GICv3 and timers in a diskless ARM64 guest. No XNU or phone."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess


HERE = Path(__file__).resolve().parent
MACHINE = "virt,virtualization=off,secure=off,gic-version=3"
ICOUNT = "shift=1,align=off,sleep=on"
CPU = "cortex-a710"
CASES = (1, 2, 4, 8)
ROW = re.compile(r"CPU (\d+) affinity=(\d+) ppi27=(\d+) sgi0=(\d+) token=(\d+) error=(\d+)")


def build(output):
    """One guest discovers its own CPU count from GICR_TYPER.Last."""
    clang, linker = shutil.which("clang"), shutil.which("ld.lld")
    if not clang or not linker:
        raise FileNotFoundError("Supply clang and ld.lld on PATH or use --elf smp_probe.elf")
    elf = output / "smp_probe.elf"
    flags = ["--target=aarch64-none-elf", "-DMADRID_QEMU=1", "-Wall", "-Wextra", "-Werror"]
    entry, guest = output / "smp_entry.o", output / "smp_guest.o"
    subprocess.run([clang, *flags, "-c", HERE / "smp_entry.S", "-o", entry], check=True)
    subprocess.run([clang, *flags, "-std=c11", "-Oz", "-ffreestanding", "-fno-stack-protector",
                    "-mgeneral-regs-only", "-mstrict-align", "-c", HERE / "smp_guest.c", "-o", guest],
                   check=True)
    subprocess.run([linker, "-flavor", "gnu", "--no-undefined", "-T", HERE / "smp_guest.ld",
                    "-o", elf, entry, guest], check=True)
    return elf


def check(serial, cpus):
    """Independently verify MPIDRs, delivery counts and second-lap ring order."""
    lines = serial.decode("ascii").splitlines()
    header = re.fullmatch(r"MR-SMP EL1 cores=(\d+) gicd_typer=(\d{1,10})", lines[0]) if lines else None
    if (len(lines) != cpus + 2 or not header or int(header[1]) != cpus or
            int(header[2]) > 0xffffffff or lines[-1] != "MR-SMP PASS"):
        raise ValueError(f"{cpus} vCPUs did not finish the EL1 probe: {lines[-10:]}")
    # ArmCpu's optional SPI workaround targets 1004 + core. Report whether
    # these IDs are even addressable. Actual delivery here always uses SGI 0.
    typer = int(header[2])
    limit = min(((typer & 31) + 1) * 32, 1020)  # 1020..1023 are special IDs.
    cores = []
    for index, line in enumerate(lines[1:-1]):
        match = ROW.fullmatch(line)
        if not match or tuple(map(int, match.groups())) != (index, index, 1, 2, cpus + (index or cpus), 0):
            raise ValueError(f"Unexpected CPU {index} interrupt or token evidence: {line!r}")
        logical, affinity, timer, sgi, token, _ = map(int, match.groups())
        cores.append(dict(cpu=logical, mpidr_affinity=affinity, ppi27=timer, sgi0=sgi, last_token=token))
    return dict(smp=cpus, gicd_typer=f"0x{typer:08x}", standard_intid_limit_exclusive=limit,
                armcpu_spi_ipi_ids_in_range=1004 + cpus <= limit,
                secondaries_started=cpus-1, interprocessor_sgi=cpus*2 if cpus > 1 else 0,
                self_sgi=2 if cpus == 1 else 0, cores=cores, serial_sha256=sha256(serial).hexdigest())


def run(qemu, elf, output, counts=CASES, threads="single"):
    if not counts or len(set(counts)) != len(counts) or any(n not in CASES for n in counts):
        raise ValueError("Select distinct CPU counts from 1, 2, 4 and 8")
    if threads not in ("single", "multi"):
        raise ValueError("Unsupported TCG threading mode")
    data = elf.read_bytes()
    if (len(data) < 64 or data[:7] != b"\x7fELF\x02\x01\x01" or
            struct.unpack_from("<HHIQ", data, 16) != (2, 183, 1, 0x40200000)):
        raise ValueError("Expected the ARM64 smp_probe.elf image")
    version = subprocess.check_output([qemu, "--version"], timeout=10, text=True).splitlines()[0]
    report = dict(qemu=version, machine=MACHINE, cpu=CPU, tcg_threads=threads, cpu_page_bytes=16384,
                  icount=ICOUNT if threads == "single" else None, psci="hvc", cases=[],
                  elf_sha256=sha256(data).hexdigest(), xnu_executed=False, boot_passed=False,
                  hardware_tested=False)
    for cpus in counts:
        cmd = [qemu, "-M", MACHINE, "-accel", f"tcg,thread={threads}",
               *(["-icount", ICOUNT] if threads == "single" else []),
               "-cpu", CPU, "-m", "128", "-smp", str(cpus), "-nodefaults", "-no-reboot",
               "-display", "none", "-nic", "none", "-monitor", "none", "-serial", "stdio",
               "-kernel", elf]
        vm = subprocess.run(cmd, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=20)
        (output / f"smp-{cpus}.log").write_bytes(vm.stdout)
        vm.check_returncode()
        report["cases"].append(check(vm.stdout, cpus))
        print(f"EL1 {cpus} vCPU(s)  PPI 27 x {cpus}  SGI 0 x {cpus*2}  PASS", flush=True)
    report["smp_passed"] = True
    (output / "smp.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cpus", nargs="+", type=int, choices=CASES, default=CASES)
    parser.add_argument("--threads", choices=("single", "multi"), default="single")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--elf", type=Path, help="Use a prebuilt smp_probe.elf without invoking any compiler")
    mode.add_argument("--build-only", action="store_true", help="Build smp_probe.elf for a later run")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    elf = args.elf or build(args.output)
    if not args.build_only:
        run(args.qemu, elf, args.output, args.cpus, args.threads)


if __name__ == "__main__":
    main()

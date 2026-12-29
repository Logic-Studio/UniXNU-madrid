"""Compare the PL031 clock to CNTVCT and test the modern virtio-rng queue in EL1."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess


HERE = Path(__file__).resolve().parent
MACHINE = "virt,virtualization=off,secure=off,gic-version=3"
RTC = "base=2001-01-01T00:00:00,clock=vm"
ICOUNT = "shift=8,align=off,sleep=off"
HZ = 62500000


def devices():
    return ["-object", "rng-builtin,id=entropy", "-device", "virtio-rng-device,id=rng,rng=entropy"]


def build(output):
    clang, linker = shutil.which("clang"), shutil.which("ld.lld")
    if not clang or not linker:
        raise FileNotFoundError("Supply clang and ld.lld on PATH or use --elf clock_rng.elf")
    obj, elf = output / "clock_rng_el1.o", output / "clock_rng.elf"
    subprocess.run([clang, "--target=aarch64-none-elf", "-std=c11", "-Oz", "-ffreestanding",
                    "-fno-stack-protector", "-mgeneral-regs-only", "-mstrict-align", "-Wall", "-Wextra",
                    "-Werror", "-c", HERE / "clock_rng_el1.c", "-o", obj], check=True)
    subprocess.run([linker, "-flavor", "gnu", "--no-undefined", "-Ttext=0x40200000", "-e", "_start",
                    "-o", elf, obj], check=True)
    return elf


def check(serial):
    match = re.fullmatch(rb"PL031 seconds=1 ticks=([0-9]{1,9}) alarm=cleared\r?\n"
                         rb"RNG requests=8 bytes=512 cleared\r?\nMR-CLOCK-RNG PASS\r?\n", serial)
    if not match:
        failure = re.search(rb"MR-CLOCK-RNG FAIL line=([0-9]{1,5})", serial)
        if failure:
            raise ValueError(f"Clock/RNG guest failed at clock_rng_el1.c line {int(failure[1])}")
        raise ValueError("Missing or inconsistent clock/RNG evidence")
    ticks = int(match[1])
    if abs(ticks - HZ) > HZ // 100:
        raise ValueError("RTC and virtual timer diverged by more than 1%")
    return dict(pl031_seconds=1, cntfrq_hz=HZ, cntvct_delta=ticks, alarm_cleared=True,
                rng_requests=8, rng_bytes=512, rng_queue_size=4)


def run(output, qemu, elf):
    version = subprocess.check_output([qemu, "--version"], timeout=10, text=True).splitlines()[0]
    cmd = [qemu, "-M", MACHINE, "-accel", "tcg,thread=single", "-icount", ICOUNT, "-rtc", RTC,
           "-cpu", "cortex-a710", "-m", "128", "-smp", "1", "-nodefaults", "-no-reboot",
           "-display", "none", "-nic", "none", "-monitor", "none", "-serial", "stdio",
           "-global", "virtio-mmio.force-legacy=false", *devices(), "-kernel", elf]
    vm = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=20, check=True)
    # Persist only the counters and status lines accepted by the strict parser.
    report = check(vm.stdout)
    report.update(machine=MACHINE, qemu=version, icount=ICOUNT, rtc=RTC, rng_backend="rng-builtin",
                  elf_sha256=sha256(elf.read_bytes()).hexdigest(), clock_rng_passed=True,
                  xnu_executed=False, boot_passed=False, hardware_tested=False)
    (output / "clock_rng.log").write_bytes(vm.stdout)
    (output / "clock_rng.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"EL1 PL031 1s  CNTVCT {report['cntvct_delta']} ticks  virtio-rng 8 x 64 bytes  PASS")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--output", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--elf", type=Path, help="Use a prebuilt clock_rng.elf without invoking any compiler")
    mode.add_argument("--build-only", action="store_true", help="Build clock_rng.elf for a later run")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    elf = args.elf or build(args.output)
    if not args.build_only:
        run(args.output, args.qemu, elf)


if __name__ == "__main__":
    main()

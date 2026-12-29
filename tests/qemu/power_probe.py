"""Power-cycle the secondary QEMU vCPU and exercise WFI, timer IRQs and SGIs on both starts."""
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
if __name__ == "__main__":
    sys.path.insert(0, str(HERE))
import virtio_guest


def build(work):
    elf, objects = work / "power_el1.elf", []
    for src in ("smp_entry.S", "power_el1.c"):
        obj = work / (src + ".o")
        subprocess.run(["clang", "--target=aarch64-none-elf", "-DMADRID_QEMU=1", "-Oz", "-ffreestanding",
                        "-fno-stack-protector", "-mgeneral-regs-only", "-ffunction-sections", "-mstrict-align",
                        "-Wall", "-Wextra", "-Werror", "-c", HERE / src, "-o", obj], check=True)
        objects.append(obj)
    subprocess.run([shutil.which("ld.lld") or "ld.lld", "-flavor", "gnu", "--gc-sections",
                    "-T", HERE / "smp_guest.ld", "-o", elf, *objects], check=True)
    return elf


def run(work, qemu, elf):
    cmd = virtio_guest.command(qemu, elf, ["-icount", "shift=1,align=off,sleep=on"])
    cmd[cmd.index("-smp")+1] = "2"
    vm = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=20, check=True)
    (work / "power.log").write_bytes(vm.stdout)
    if vm.stdout.splitlines() != [b"CPU1 ON ppi27=2 sgi0=1", b"CPU1 OFF",
                                  b"CPU1 ON ppi27=4 sgi0=2", b"Madrid PSCI PASS"]:
        raise RuntimeError(f"CPU1 did not complete the PSCI wake sequence: {vm.stdout[:200]!r}")
    return dict(smp=2, psci="hvc", cpu1_affinity=["off", "on", "off", "on"], cpu1_wfi_timer_wakes=2,
                cpu1_ppi27=4, sgi0_round_trips=2, cpu_page_bytes=16384, board_power_tested=False)


if __name__ == "__main__":
    virtio_guest.main("power", __doc__, list, build, run, board=False)

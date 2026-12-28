"""Drive only a generated, read-only QEMU UFS pair from a bare AArch64 EL1 guest."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/"tools"))
from storage_fixture import root_oracle, virtual_qcow
from wiring import DEVICE, require


START = ["MR-UFS EL1 virt", "MR-UFS PCI 1b36:0013 legacy queue", "MR-UFS LUN0 LUN4 ready"]
DONE = "MR-UFS OS SystemOS read-only PASS"
BAD_GPT = "MR-UFS GPT rejected"
BAD_LENGTH = "MR-UFS response length rejected"


def transfer(lun, lba, size, length=2):
    status = bytearray(18)
    status[0], status[2] = 0x21, lun
    status[10:12] = struct.pack(">H", length)
    cmd = struct.pack(">BBQIB", lun, 0x9e if not lba else 0x88, lba, size, 0)
    return "MR-UFS RX " + (cmd+status).hex()


def sequence(case):
    """Reconstruct every CDB, completion and marker independently of the guest."""
    require(case in ("read", "backup", "length", "header"), "unknown virtual UFS test")
    lines = list(START)
    def receive(lun, lba, size):
        lines.append(transfer(lun, lba, size, 512 if case == "length" else 2))

    for lun, last in ((0, 257824766), (4, 200000)):
        receive(lun, 0, 32)
        if case == "length":
            return lines+[BAD_LENGTH]
        for lba in (1, last, 2, last-4):
            receive(lun, lba, 4096 if lba in (1, last) else 16384)
    if case == "backup":
        return lines+[BAD_GPT]
    lines.append("MR-UFS primary and backup GPT PASS")
    receive(0, 4870151, 16384)
    if case == "header":
        return lines
    receive(0, 257824759, 12288)
    lines.append("MR-UFS SHNGROOT and partial tail PASS")
    for offset in (256, 260, 512, 516):
        receive(0, 4870151+offset, 16384)
    return lines+[DONE]


def check(log, case):
    expected = sequence(case)
    require(log == "\n".join(expected)+"\n", "unexpected UFS command, response, rejection or marker")
    return dict(requests=sum(s.startswith("MR-UFS RX ") for s in expected),
                terminal=expected[-1], read_passed=case=="read",
                serial_sha256=sha256(log.encode("ascii")).hexdigest())


def disk_hashes(case):
    return {f"lun{lun}.qcow2": sha256(virtual_qcow(lun, bad_backup=case == "backup" and lun == 4)).hexdigest()
            for lun in (0, 4)}


def audit(directory):
    """Require fresh reconstruction of both read-only trials when collecting an offline build."""
    report = json.loads((directory/"ufs.json").read_bytes())
    require(re.fullmatch(r"QEMU emulator version [0-9]+\.[0-9]+\.[0-9]+(?: [ -~]+)?", report["qemu"])
            and re.fullmatch("[a-f0-9]{64}", report["source_guest_sha256"])
            and report["read_passed"] is True and report["boot_passed"] is False
            and report["xnu_executed"] is False and report["hardware_tested"] is False
            and set(report["cases"]) == {"read", "backup"}, "UFS test scope")
    for name in ("read", "backup"):
        log = (directory/(name+".log")).read_bytes().decode("ascii")
        expected = dict(check(log, name), disks=disk_hashes(name))
        require(report["cases"][name] == expected, "UFS serial or disk evidence")
    return report


def build(work, *, media=None):
    (work/"MadridRootTest.inc").write_text(root_oracle() if media is None else media, encoding="ascii")
    flags = ["--target=aarch64-none-elf", "-Oz", "-ffreestanding", "-fno-stack-protector", "-mgeneral-regs-only",
             "-mstrict-align", "-Wall", "-Wextra", "-Werror", "-std=c11", "-DMADRID_UFS_VIRT_TEST=1",
             "-I", DEVICE/"drivers", "-I", work]
    if media is not None:
        flags.append("-DMADRID_UFS_ORIGINAL=1")
    objects = []
    for src in (DEVICE/"drivers/MadridStorage.c", DEVICE/"drivers/MadridUfs.c", HERE/"ufs_el1.c"):
        obj = work/(src.stem+".o")
        subprocess.run(["clang", *flags, "-c", src, "-o", obj], check=True)
        objects.append(obj)
    elf = work/"ufs.elf"
    subprocess.run([shutil.which("ld.lld"), "-flavor", "gnu", "--no-undefined",
                    "-Ttext=0x40200000", "-e", "_start", "-o", elf, *objects], check=True)
    return elf


def run(work, exe, elf, bad_backup=False):
    serial = work/"uart.log"
    args = [exe, "-machine", "virt,secure=off,virtualization=off,highmem=off,gic-version=3",
            "-cpu", "cortex-a710", "-smp", "1", "-m", "256", "-nodefaults", "-no-reboot",
            "-accel", "tcg,thread=single", "-icount", "shift=1,align=off,sleep=on",
            "-nic", "none", "-display", "none", "-monitor", "none", "-serial", "file:uart.log",
            "-kernel", str(elf), "-device", "ufs,id=ufs0,serial=MadridSynthetic,addr=4.0"]
    hashes = {}
    for n in (0, 4):
        path = work/f"lun{n}.qcow2"
        raw = virtual_qcow(n, bad_backup=bad_backup and n == 4)
        path.write_bytes(raw)
        hashes[path.name] = sha256(raw).hexdigest()
        args += ["-drive", f"file={path.name},format=qcow2,readonly=on,if=none,id=d{n}",
                 "-device", f"ufs-lu,drive=d{n},bus=ufs0,lun={n}"]
    end = time.monotonic() + 28
    with subprocess.Popen(args, cwd=work, stdin=subprocess.DEVNULL) as proc:
        try:
            while time.monotonic() < end and proc.poll() is None:
                if serial.exists():
                    require(serial.stat().st_size <= 16384, "UFS log size")
                    log = serial.read_bytes()
                    if b"MR-UFS FAIL " in log or log.endswith(tuple((s+"\n").encode() for s in (DONE, BAD_GPT, BAD_LENGTH))):
                        break
                time.sleep(0.05)
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=5)
    for name, digest in hashes.items():
        require(sha256((work/name).read_bytes()).hexdigest() == digest, "UFS fixture changed")
    log = serial.read_text("ascii")
    print(log, end="")
    return log, hashes


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--output", required=True, type=Path, help="New report directory")
    cli.add_argument("--legacy-control", action="store_true",
                     help="Require the exact swapped-length rejection from QEMU 8.2 instead of a successful read")
    args = cli.parse_args()
    exe = shutil.which("qemu-system-aarch64")
    require(exe, "missing AArch64 QEMU")
    version = subprocess.check_output([exe, "--version"], text=True).splitlines()[0]
    if args.legacy_control:
        require(version.startswith("QEMU emulator version 8.2."), "legacy control requires QEMU 8.2")
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="madrid-ufs-") as tmp:
        root = Path(tmp)
        elf = build(root)
        control = args.legacy_control
        results = {}
        for name in (("length",) if control else ("read", "backup")):
            work = root/name
            work.mkdir()
            log, hashes = run(work, exe, elf, bad_backup=name=="backup")
            (output/(name+".log")).write_bytes(log.encode("ascii"))
            results[name] = dict(check(log, name), disks=hashes)
        report = dict(qemu=version, source_guest_sha256=sha256(elf.read_bytes()).hexdigest(),
                      cases=results, read_passed=not control, hardware_tested=False,
                      xnu_executed=False, boot_passed=False)
        (output/"ufs.json").write_text(json.dumps(report, indent=2, sort_keys=True)+"\n", encoding="utf8")
        if not control:
            audit(output)
        print(version, "legacy length rejection only" if control else "16 transfers and bad backup rejection verified")


if __name__ == "__main__":
    main()

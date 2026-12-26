"""Exercise EL0 translation and exception return with no OS, disk or syscall services."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

from extract import check

ROOT = Path(__file__).resolve().parent / "el0"
FILES = {"native-user.S": "6146d5d575e1a53207cb056b0e6c6cf639a4f3d6645deab2bd825ee342fe6a6c",
         "gdb_packets.py": "71b2d22789c4838adadef6b2ccb3dc9e5a988b4434cd23089ff4b7cbde8d0c06"}
START, DATA = 0x100004000, 0x100008000
USER_TEXT = "61d1979312eb74b80bf8a6f2dc78eda76c3575f321d0740fadae7dfe79b56fc2"
MARKER = 0xd93
MODES = {"normal": [], "read_only": ["-DREAD_ONLY_DATA"], "no_exec": ["-DNO_EXEC"]}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build(tmp, toolchain, source):
    def invoke(tool, *args):
        path = shutil.which(str(toolchain / tool) if toolchain else tool)
        check(path, "missing " + tool)
        return subprocess.check_output([path, *args], cwd=tmp, timeout=45, text=True)

    def symbols(file):
        rows = (x.split() for x in invoke("llvm-nm", "-n", file).splitlines())
        return {row[2]: int(row[0], 16) for row in rows if len(row) == 3}

    invoke("clang", "-target", "arm64-apple-ios27.0", "-c", source, "-o", "user.o")
    invoke("ld.lld", "-flavor", "darwin", "-arch", "arm64", "-platform_version", "ios", "27.0", "27.0",
           "-e", "_start", "-o", "user", "user.o")
    user = symbols("user")
    image = (tmp / "user").read_bytes()
    check((user["_start"], user["_checkpoint"], user["_results"], user["_user_page_size"],
           user["_old_length"]) == (START, START + 84, DATA, DATA + 40, DATA + 48)
          and digest(image[16384:16384 + 88]) == USER_TEXT and len(image) >= 49152
          and struct.unpack_from("<4QIIQQ", image, 32768) == (0, 0, 0, 0, 6, 7, 0, 8),
          "unexpected native-user.S layout or code")
    cases = {}
    for mode, flags in MODES.items():
        target = mode + ".elf"
        invoke("clang", "-target", "aarch64-none-elf", *flags, "-c", ROOT / "cpu.S", "-o", "cpu.o")
        invoke("ld.lld", "-T", ROOT / "cpu.ld", "cpu.o", "-o", target)
        cases[mode] = tmp / target, symbols(target)
    return cases


def record(request, symbols, mode):
    stops = {symbols[k]: k for k in ("_bad_level", "_unexpected", "_resume")}
    # A hardware stop at an unrunnable VA may precede the instruction abort.
    # Leave the no-execute case unbroken until the real exception is taken.
    if mode != "no_exec":
        stops[START] = "start"
    stops[START + 84] = "checkpoint"

    def watch(pc, install):
        check(request(f"{'Z' if install else 'z'}1,{pc:x},4") == "OK", "hardware stop unavailable")

    def read(pc, size):
        raw = request(f"m{pc:x},{size:x}")
        check(len(raw) == 2 * size and not raw.startswith("E"), "unreadable test memory")
        return bytes.fromhex(raw)

    for pc in stops:
        watch(pc, True)
    events, calls, returns = [], [], []
    saved = None
    for _ in range(6):
        check(request("c").startswith("T05"), "unplanned exception")
        regs = struct.unpack_from("<33QI", bytes.fromhex(request("g")))
        pc, level = regs[32], regs[33] & 15
        label = stops.get(pc)
        check(label and label != "_bad_level", "wrong boot level or PC")
        events.append(label)
        if label in ("_resume", "_unexpected"):
            esr, elr, spsr, tcr, far, sctlr = regs[20:26]
            check(level == 5 and spsr & 15 == 0 and tcr == 0x2409cb51c and sctlr & 1,
                  "expected a 16 KiB EL0 exception into EL1h")
            if label == "_unexpected":
                wanted = {"read_only": (0x9200004f, START + 16, DATA), "no_exec": (0x8200000f, START, START)}
                check((esr, elr, far) == wanted.get(mode) and events == (
                    ["start", "_resume", "returned", "_unexpected"] if mode == "read_only" else ["_unexpected"]),
                    f"{mode} fault at {elr:#x}, ESR {esr:#x}, FAR {far:#x}, events {events}")
                return dict(events=events, fault=dict(esr=hex(esr), elr=hex(elr), far=hex(far)), tcr=hex(tcr))
            check(esr == 0x56000080 and len(calls) < 2 and saved is None, "expected SVC #0x80")
            call = regs[16]
            check((call, elr, regs[0]) == [(20, START + 8, MARKER), (202, START + 72, DATA + 32)][len(calls)],
                  "different SVC request or return PC")
            if call == 202:
                check(regs[1:6] == (2, DATA + 40, DATA + 48, 0, 0), "changed sysctl arguments")
            calls.append(dict(x16=call, esr=hex(esr), elr=hex(elr)))
            saved = (regs[:20], elr)
            watch(pc, False)
            watch(elr, True)
            stops[elr] = "returned"
            continue
        check(level == 0, "EL0 expected")
        if label == "start":
            check(digest(read(START, 88)) == USER_TEXT and regs[0] == MARKER, "different EL0 program")
            watch(pc, False)
        elif label == "returned":
            check(saved == (regs[:20], pc), "SVC changed user arguments or return PC")
            returns.append(hex(pc))
            saved = None
            watch(pc, False)
            watch(symbols["_resume"], True)
        else:
            check(mode == "normal" and events == ["start", "_resume", "returned", "_resume", "returned", "checkpoint"],
                  "missing EL0 execution")
            words = struct.unpack("<4QIIQQ", read(DATA, 56))
            check(words[:2] == (MARKER, DATA + 32) and words[4:] == (6, 7, 0, 8), "unexpected user data")
            return dict(events=events, requests=calls, el0_returns=returns, tcr=hex(tcr),
                        code_sha256=USER_TEXT, page_size_result=words[6], syscall_services=False)
    raise ValueError("CPU observation exceeded the stop limit")


def run(qemu, image, symbols, mode):
    from gdb_packets import Packets
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    cmd = [qemu, "-machine", "virt,gic-version=3", "-cpu", "cortex-a710", "-smp", "8", "-m", "2G", "-accel", "tcg",
           "-nodefaults", "-display", "none", "-monitor", "none", "-serial", "none", "-net", "none", "-no-reboot",
           "-kernel", image, "-S", "-gdb", f"tcp:127.0.0.1:{port}"]
    vm = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 10
        while vm.poll() is None and time.monotonic() < deadline:
            try:
                connection = socket.create_connection(("127.0.0.1", port), timeout=10)
                break
            except ConnectionRefusedError:
                time.sleep(.05)
        else:
            raise RuntimeError("QEMU debugger unavailable")
        with connection:
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return record(Packets(connection).request, symbols, mode)
    finally:
        if vm.poll() is None:
            vm.kill()
        vm.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", required=True, type=Path)
    parser.add_argument("--toolchain", type=Path, help="LLVM bin directory, defaults to PATH")
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    args = parser.parse_args()
    upstream = args.upstream.resolve(strict=True)
    scripts = upstream / "scripts/qemu-entry"
    for name, expected in FILES.items():
        check(digest((scripts / name).read_bytes()) == expected, "unreviewed upstream " + name)
    sys.path.insert(0, str(scripts))
    qemu = shutil.which(args.qemu)
    check(qemu, "QEMU unavailable")
    result = dict(scope="standalone-cpu", source=FILES,
                  upstream=subprocess.check_output(["git", "-C", upstream, "rev-parse", "HEAD"], text=True).strip(),
                  qemu=subprocess.check_output([qemu, "--version"], text=True).splitlines()[0])
    with tempfile.TemporaryDirectory(prefix="madrid-el0-") as folder:
        cases = build(Path(folder), args.toolchain.resolve() if args.toolchain else None, scripts / "native-user.S")
        runs = result["observations"] = []
        for _ in range(2):
            runs.append({mode: run(qemu, *case, mode) for mode, case in cases.items()})
        check(runs[0] == runs[1], "non-repeatable CPU observations")
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()

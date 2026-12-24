"""Observe per-vCPU scheduler progress on the same read-only ESP using QEMU TCG."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import time

from kernel_platform import TRAP
from official_boot import WINDOW, handoff, require, sha

TIMER = "_rtclock_intr"
DISPATCH = "_thread_dispatch"
SCHEDULER = (TIMER, DISPATCH, "_thread_invoke", "_sched_timeshare_maintenance_continue")
ROOT = "_IOFindBSDRoot"
STOP = ("_panic", TRAP)
TRACE = re.compile(r"^Trace (\d+): \S+ \[\w+/([0-9a-fA-F]+)/")


def window(events):
    return {name: [events.count((cpu, name)) for cpu in (0, 1)] for name in SCHEDULER}


def check_windows(windows):
    require(len(windows) == 2, "need two scheduler windows")
    for group in windows:
        for key in SCHEDULER:
            require(len(group[key]) == 2 and min(group[key]) > 0, "stalled CPU at " + key)
    require(sum(sum(w[TIMER]) for w in windows) >= 17, "short timer observation")


def progress(text, names):
    events = []
    for line in text.splitlines():
        match = TRACE.match(line)
        if not match:
            require(not line.startswith("Trace "), "malformed QEMU TCG trace")
            continue
        cpu, addr = int(match[1]), int(match[2], 16)
        require(cpu in (0, 1) and addr in names, "unexpected TCG event")
        name = names[addr]
        require(name not in STOP, "panic or unbound call during scheduler trace")
        events.append((cpu, name))
    ticks = [i for i, (_, name) in enumerate(events) if name == TIMER]
    if len(ticks) < 17:
        return None
    # Divide the ordered event stream equally after the first timer. A CPU
    # with only an early wakeup must not qualify for both halves.
    active = events[ticks[0]:]
    split = len(active) // 2
    groups = [window(active[:split]), window(active[split:])]
    if any(min(group[name]) == 0 for group in groups for name in SCHEDULER):
        return None
    check_windows(groups)
    require(any(n == ROOT for _, n in events), "missing BSD root lookup")
    return groups


def translations(guest, symbols, base, physical):
    """Use the active guest MMU via QEMU's read-only gva2gpa query."""
    def request(name, **arguments):
        guest.stdin.write(json.dumps(dict(execute=name, arguments=arguments)) + "\n")
        guest.stdin.flush()
        while True:
            reply = json.loads(guest.stdout.readline())
            if "event" not in reply:
                require("return" in reply, "QMP query failed")
                return reply["return"]

    require("QMP" in json.loads(guest.stdout.readline()), "missing QMP greeting")
    request("qmp_capabilities")
    result = {}
    for name in ("_arm_init", "_PE_init_platform", DISPATCH, TIMER, "_BootArgs"):
        address = symbols[name]
        response = request("human-monitor-command", **{"command-line": f"gva2gpa {address:#x}"})
        match = re.fullmatch(r"gpa: (0x[0-9a-fA-F]+)", response.strip())
        require(match and 0 <= address - base < WINDOW and int(match[1], 16) == physical + address - base,
                "translation mismatch for " + name)
        result[name] = dict(va=hex(address), pa=match[1])
    return result


def tcg_command(directory, esp, addresses, *, registers=False):
    """Mirror the upstream TCG boot command, limiting logging to selected entry points."""
    trace, uart = directory / "trace.log", directory / "uart.log"
    binary = Path(shutil.which("qemu-system-aarch64")).resolve()
    share = binary.parent.parent / "share/qemu"
    nvram = directory / "vars.fd"
    shutil.copyfile(share / "edk2-arm-vars.fd", nvram)
    return [str(binary), "-M", "virt,virtualization=off,secure=off,gic-version=3",
           "-accel", "tcg", "-cpu", "cortex-a710", "-m", "1024", "-smp", "2",
           "-display", "none", "-monitor", "none", "-nic", "none", "-no-reboot",
           "-serial", f"file:{uart}", "-device", "ramfb",
           "-drive", f"if=pflash,format=raw,readonly=on,file={share}/edk2-aarch64-code.fd",
           "-drive", f"if=pflash,format=raw,file={nvram}",
           "-drive", f"if=none,id=esp,format=raw,readonly=on,file=fat:{esp.resolve()}",
           "-device", "virtio-blk-pci,drive=esp", "-d", "exec,nochain,cpu" if registers else "exec,nochain",
           "-dfilter", ",".join(f"{pc:#x}+1" for pc in addresses), "-D", str(trace)]


def observe(out, symbols, base, entry, placement, command, digest):
    esp = out / "esp"
    require(sha(esp / "EFI/UniXNU/Payloads/kernel.macho") == digest, "changed ESP kernel")
    directory = out / "scheduler"
    directory.mkdir()
    trace, uart = directory / "trace.log", directory / "uart.log"
    addresses = {symbols[n]: n for n in (*SCHEDULER, ROOT, *STOP)}
    require(len(addresses) == 7, "aliased TCG observation points")
    cmd = tcg_command(directory, esp, addresses)
    mapping = None
    with subprocess.Popen([*cmd, "-qmp", "stdio"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as guest:
        try:
            deadline = time.monotonic() + 110
            while time.monotonic() < deadline:
                require(guest.poll() is None, "early QEMU exit")
                if trace.exists():
                    complete = trace.read_bytes().rpartition(b"\n")[0].decode("ascii")
                    if not mapping and f"/{symbols[TIMER]:x}/" in complete:
                        mapping = translations(guest, symbols, base, placement[0])
                    if progress(complete, addresses):
                        break
                time.sleep(0.5)
            else:
                raise ValueError("per-CPU scheduler progress timed out")
        finally:
            guest.terminate()
            guest.wait(timeout=5)
    groups = progress(trace.read_bytes().rpartition(b"\n")[0].decode("ascii"), addresses)
    log = uart.read_text("utf8", errors="replace")
    require(groups and handoff(log, base, entry) == placement and "DARWINBOOT: command line: " + command in log,
            "TCG handoff or observation changed")
    require(mapping, "missing active kernel translations")
    return dict(windows=groups, translations=mapping, trace_sha256=sha(trace), uart_sha256=sha(uart))

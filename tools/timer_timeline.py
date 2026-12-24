"""Diagnose both TCG scheduling windows up to a real root panic, never qualify a boot."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import time

from official_boot import handoff, require, revision, sha
from platform_init import failure_record
from root_stop import ADT, KERNEL, TRACE as FIRST_HITS, hashes, inputs
from scheduler_trace import ROOT, SCHEDULER, STOP, TIMER, TRACE, check_windows, tcg_command, window

COLD = "_IOFindBSDRoot.cold.6"
WRITE = "_ml_set_decrementer"
GENERIC = "_timer_intr"
POINTS = (*FIRST_HITS, GENERIC, "_SetIdlePop", "_ClearIdlePop", COLD, *STOP)
LIMIT = 32 * 1024 ** 2
FRAME = re.compile(r"\b(PC|X\d\d|SP)=([0-9a-f]{16})\b")
ORDER = ["PC", *(f"X{i:02d}" for i in range(31)), "SP"]


def capture(directory, esp, addresses, expected):
    directory.mkdir(parents=True)
    command = tcg_command(directory, esp, addresses, registers=True)
    settings = dict(names={hex(pc): s for pc, s in addresses.items()}, esp=expected, flags=command[-6:])
    (directory / "settings.json").write_text(json.dumps(settings, indent=2), encoding="utf8")
    stops = [f"/{pc:x}/".encode() for pc, s in addresses.items() if s in STOP]
    trace = directory / "trace.log"
    with subprocess.Popen(command) as guest:
        try:
            deadline = time.monotonic() + 115
            while time.monotonic() < deadline:
                require(guest.poll() is None, "early TCG exit")
                if trace.exists():
                    require(trace.stat().st_size <= LIMIT, "oversized observation")
                    data = trace.read_bytes()
                    if any(marker in data for marker in stops):
                        time.sleep(0.25)
                        break
                time.sleep(0.4)
            else:
                raise ValueError("no terminal observation")
        finally:
            guest.terminate()
            guest.wait(timeout=5)


def parse(text, addresses):
    """Trace headers and 12-line register dumps can arrive in different vCPU order."""
    events, registers, pending, overlaps = [], {}, {}, []
    end = None
    lines = iter(text.splitlines())
    for line in lines:
        match = TRACE.match(line)
        if match:
            cpu, pc = int(match[1]), int(match[2], 16)
            require(cpu in (0, 1) and pc in addresses, "unknown CPU or trace PC")
            queue = pending.setdefault(pc, [])
            require(all(events[i][0] != cpu for i in queue), "missing register dump")
            queue.append(len(events))
            if len(queue) > 1:
                # Never attribute X0/X8 values to a vCPU by global arrival order.
                overlaps.append(tuple(queue))
            events.append((cpu, addresses[pc]))
            if addresses[pc] in STOP and end is None:
                end = len(events) - 1
            continue
        require(line.startswith(" PC="), "unexpected TCG output")
        block = [line, *(next(lines, "") for _ in range(11))]
        fields = FRAME.findall("\n".join(block[:11]))
        require([k for k, _ in fields] == ORDER and block[-1].startswith("PSTATE=")
                and " EL1" in block[-1], "incomplete EL1 register dump")
        values = {k: int(v, 16) for k, v in fields}
        queue = pending.get(values["PC"])
        require(queue, "unmatched register dump")
        index = queue.pop(0)
        registers[index] = values
        if end is not None and end in registers and not any(i <= end for q in pending.values() for i in q):
            break
    require(end is not None and end in registers and events[end][1] == "_panic"
            and not any(end in pair for pair in overlaps)
            and all(i in registers for i in range(end + 1)), "missing, ambiguous or unexpected first stop")
    return events[:end+1], registers, overlaps


def call_returns(kernel, names):
    from kc_image import scan
    starts = sorted(kernel.function_starts())

    def site(source, dest, linked=True):
        start = names[source]
        end = starts[starts.index(start) + 1]
        edges = scan(kernel.read(start, end-start), start)[0]
        matches = [pc for pc, target, branch in edges if target == names[dest] and branch == linked]
        require(len(matches) == 1, "unexpected call to " + dest)
        return matches[0] + 4

    # The CPU-data pointer is loaded from the current thread into X20 and
    # retained across the time read. The offset belongs to these exact builds.
    thread = site("_setPop", "_current_thread")
    clock = site("_setPop", "_mach_absolute_time")
    require(clock == thread + 8 and kernel.read(thread, 4) == struct.pack("<I", 0xf9411c14),
            "unexpected CPU-data source")
    resume = site("_setPop", WRITE)
    # Validate the full sequence from mach_absolute_time's return to the
    # decrementer call. It bounds the delay, computes X8 = now + (int32)W19,
    # stores that deadline through X20, then passes the delay in X0.
    code = (0x52800148, 0xcb000269, 0xf100293f, 0x5280014a, 0x9a8a8129, 0x12b0000a,
            0xeb0a013f, 0x9a8a3129, 0xeb00027f, 0x1a899113, 0x8b334008, 0xf9008a88, 0xaa1303e0)
    require(resume == clock + 56 and kernel.read(clock, 52) == struct.pack("<13I", *code),
            "unexpected setPop register use")
    irq = site("__ZN6ArmCpu9interruptEv", TIMER)
    site(TIMER, GENERIC, linked=False)
    return {WRITE: resume, "_setPop": site("_timer_resync_deadlines", "_setPop"),
            TIMER: irq, GENERIC: irq, "_panic": site(COLD, "_panic")}


def assign_decrementers(events, registers, overlaps):
    """Resolve simultaneous same-PC entries by their per-CPU X20 value, never arrival order."""
    # First establish an independent one-to-one mapping from isolated samples.
    isolated = [set(), set()]
    counts = [0, 0]
    ambiguous = {i for pair in overlaps for i in pair}
    for i, (cpu, symbol) in enumerate(events):
        if symbol == WRITE and i not in ambiguous:
            isolated[cpu].add(registers[i]["X20"])
            counts[cpu] += 1
    require(min(counts) >= 2 and all(len(group) == 1 and 0 not in group for group in isolated)
            and isolated[0].isdisjoint(isolated[1]), "unstable CPU data in setPop")
    resolved = dict(registers)
    touched, reordered = set(), 0
    for i, j in overlaps:
        if i >= len(events) or events[i][1] != WRITE:
            continue
        require(j < len(events) and not touched.intersection((i, j)) and events[j][1] == WRITE
                and events[i][0] != events[j][0], "incomplete concurrent decrementers")
        touched.update((i, j))
        if registers[i]["X20"] not in isolated[events[i][0]]:
            resolved[i], resolved[j] = registers[j], registers[i]
            reordered += 1
        require(all(resolved[k]["X20"] in isolated[events[k][0]] for k in (i, j)), "unknown concurrent CPU data")
    return resolved, touched, dict(isolated=counts, concurrent=len(touched)//2, reordered=reordered)


def deadlines(events, registers, touched, cpu, start, stop):
    """Compare adjacent requests within one CPU and window, marking pairs using concurrent samples."""
    requests = []
    ticks = 0
    for i in range(start, stop):
        core, symbol = events[i]
        if core != cpu:
            continue
        if symbol == TIMER:
            ticks += 1
        if symbol == WRITE:
            delay, target = registers[i]["X00"], registers[i]["X08"]
            require(0 < delay <= 0x7fffffff and target >= delay, "invalid decrementer sample")
            requests.append((target - delay, target, ticks, i in touched))

    counts = dict(requests=len(requests), earlier=0, due=0, concurrent_pairs=0, earlier_with_irq=0, due_without_irq=0)
    for left, right in zip(requests, requests[1:]):
        counts["concurrent_pairs"] += int(left[3] or right[3])
        require(left[0] <= right[0], "nonmonotonic CPU time")
        if right[0] < left[1]:
            counts["earlier"] += 1
            counts["earlier_with_irq"] += int(right[2] != left[2])
        else:
            counts["due"] += 1
            counts["due_without_irq"] += int(right[2] == left[2])
    return counts


def summarize(events, registers, overlaps, kernel, names, digest):
    end = len(events) - 1
    returns = call_returns(kernel, names)
    for i, (_, label) in enumerate(events):
        if label in returns:
            require(registers[i]["X30"] == returns[label], "unexpected caller for " + label)
    cpu, last = events[end]
    require(last == "_panic" and events.count((cpu, COLD)) == 1
            and next(e for e in reversed(events[:end]) if e[0] == cpu) == (cpu, COLD),
            "not a root failure")
    stop = registers[end]
    failure = failure_record(dict(pc=hex(stop["PC"]), x0=hex(stop["X00"]), x30=hex(stop["X30"]),
                                  kernel_sha256=digest, skipped_target_hits=0), names, kernel)
    require(failure and failure["reason"] == "Failed to mount root device", "wrong panic message")
    # Reproduce the original split without letting the extra PCs move its midpoint.
    active = [i for i, (_, s) in enumerate(events[:end]) if s in (*SCHEDULER, ROOT)]
    roots = [i for i in active if events[i][1] == ROOT]
    require(len(roots) == 1, "unexpected root lookup count")
    active = active[next(j for j, i in enumerate(active) if events[i][1] == TIMER):]
    start, middle = active[0], active[len(active)//2]
    registers, touched, assignment = assign_decrementers(events, registers, overlaps)
    windows, timing = [], []
    for a, b in ((start, middle), (middle, end)):
        windows.append(window(events[a:b]))
        timing.append([deadlines(events, registers, touched, c, a, b) for c in (0, 1)])
    for c in (0, 1):
        irq = [n for core, n in events[:end] if core == c and n in (TIMER, GENERIC)]
        require(irq and irq == [TIMER, GENERIC] * (len(irq)//2), "incomplete timer handler pair")
        pairs = [n for core, n in events[:end] if core == c and n in ("_setPop", WRITE)]
        require(pairs and pairs == ["_setPop", WRITE] * (len(pairs)//2), "incomplete decrementer pair")
    rejection = None
    try:
        check_windows(windows)
    except ValueError as error:
        rejection = str(error)
    return dict(root_index=roots[0], first_timer=start, midpoint=middle, first_stop=end, panic_cpu=cpu,
                failure=failure, windows=windows, window_rejection=rejection, assignment=assignment,
                timing=timing, qualified=False)


def observe(args):
    baseline, esp, record, expected, image, kernel, targets, names = inputs(args)
    addresses = {names[n]: n for n in POINTS}
    require(len(addresses) == len(POINTS) and addresses.keys() <= set(kernel.function_starts()), "wrong trace points")
    directory = (args.capture or args.replay).resolve()
    if args.capture:
        require(not directory.is_relative_to(esp) and not directory.is_relative_to(baseline), "capture outside ESPs")
        capture(directory, esp, addresses, expected)
    settings = json.loads((directory / "settings.json").read_bytes())
    flags = settings["flags"]
    require(settings["names"] == {hex(pc): s for pc, s in addresses.items()} and settings["esp"] == expected
            and flags[:-1] == ["-d", "exec,nochain,cpu", "-dfilter", ",".join(f"{pc:#x}+1" for pc in addresses), "-D"]
            and hashes(esp) == expected and hashes(baseline) == record["sha256"], "different trace or payload")
    uart, trace = directory / "uart.log", directory / "trace.log"
    transcript = uart.read_text("utf8", errors="replace")
    _, _, pc = handoff(transcript, image.base, targets["entry"])
    require(pc == int(record["physical_entry"], 16)
            and "DARWINBOOT: command line: " + record["boot_args"] in transcript, "wrong menu or entry")
    require(trace.stat().st_size <= LIMIT, "oversized trace")
    rows = parse(trace.read_text("ascii"), addresses)
    return dict(page=record["page"], kernel=expected[KERNEL], adt=expected[ADT], trace=sha(trace), uart=sha(uart),
                **summarize(*rows, kernel, names, expected[KERNEL]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("upstream", "kernel", "runtime", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--esp", type=Path, help="Original ESP if the reference run has a different seed")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--capture", type=Path)
    mode.add_argument("--replay", type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(args.upstream.resolve() / "kits/XnuPrelink"))
    report = observe(args)
    with args.out.open("x", encoding="utf8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(revision(args.upstream), report["window_rejection"], report["failure"]["reason"])
    raise SystemExit("Recorded a failed boot. No scheduler qualification.")

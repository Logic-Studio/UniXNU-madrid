"""Observe a separate no-disk cold boot to the first panic on the original Madrid ESP."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tomllib

from check_board import unpack_adt
from kernel_platform import TRAP, diagnostic_policy
from official_boot import handoff, inspect_kernel, require, revision, run, sha, verify_mmu
from platform_init import COUNTERS, TRAPS, check_irq, console, failure_record
from scheduler_trace import ROOT, SCHEDULER
from storage_metadata import KERNEL
from storage_partition import root_request
from storage_read import ARGUMENT, CONFIG

TRACE = (*SCHEDULER, ROOT, "_ml_set_decrementer", "_setPop", "_timer_resync_deadlines", "_timer_set_deadline")
FIELDS = COUNTERS | dict(_processor_avail_count=4, _armcpu_core_timer=8, _sched_tick=4,
                         _armcpu_core_sgi=8, _armcpu_ipi_interrupts=8)
ADT = KERNEL + ".adt"


def normalized(path):
    tree = unpack_adt(path.read_bytes())
    chosen = tree["/device-tree/chosen"]
    require(tree["/device-tree"]["model"] == b"iPhone17,1\0"
            and tree["/device-tree"]["compatible"] == b"linux,dummy-virt\0"
            and not any("virtio-mmio" in name for name in tree)
            and not {"boot-uuid", "root-matching"} & chosen.keys(), "wrong no-disk ADT")
    require(len(chosen.pop("random-seed")) == 256, "invalid seed size")
    return tree


def media_check(report):
    require(report["boot_path"] == "uefi-unixnu-darwinboot" and report["qemu_accelerator"] == "tcg"
            and report["qemu_memory_mib"] == 1024 and report["qemu_cpu_model"] == "cortex-a710"
            and not report["bounded_timeout_interrupted"] and report["skipped_target_hits"] == 0
            and report["stop"].startswith("T05") and not {"virtio_block_input", "virtio_extra_block_input"} & report.keys(),
            "unexpected boot path, disk, timeout or stop")


def counters(memory, names):
    values = {}
    for key, size in FIELDS.items():
        data = bytes.fromhex(memory[f"{names[key]:x}:{size:x}"])
        require(len(data) == size, "short counter " + key)
        values[key] = int.from_bytes(data, "little")
    check_irq(values, 17, returned=True)
    timers = list(struct.unpack("<II", values["_armcpu_core_timer"].to_bytes(8, "little")))
    require(all(timers) and sum(timers) == values["_armcpu_timer_interrupts"]
            and values["_processor_avail_count"] == 2 and values["_sched_tick"] > 1,
            "inconsistent timer or processor counts")
    return values, timers


def calls(events, names):
    by_pc = {names[key]: key for key in TRACE}
    require(len(by_pc) == len(TRACE), "ambiguous observation point")
    times = [event["elapsed_seconds"] for event in events]
    require(times == sorted(times) and all(t >= 0 for t in times), "invalid trace order")
    observed = [by_pc.get(int(event["pc"], 16)) for event in events]
    require(None not in observed and len(set(observed)) == len(observed)
            and set(TRACE) - {"_timer_set_deadline"} <= set(observed), "incomplete first-hit trace")
    return observed


def hashes(esp):
    return {path.relative_to(esp).as_posix(): sha(path) for path in esp.rglob("*") if path.is_file()}


def capture(upstream, directory, esp, names):
    directory.mkdir(parents=True)
    msg = names["_msgbuf"]
    options = ["--read-memory", f"{msg:x}:18", "--read-indirect", f"{names['_BootArgs']:x}:6c:100"]
    for offset in range(0, 8 * 4096, 4096):
        options.extend(["--read-indirect", f"{msg+16:x}:{offset:x}:1000"])
    for key, size in FIELDS.items():
        options.extend(["--read-memory", f"{names[key]:x}:{size:x}"])
    for key in TRACE:
        options.extend(["--trace-address", hex(names[key])])
    run(upstream / "scripts/qemu-entry/gdb-stop.py", hex(names["_panic"]), "--also-stop", hex(names[TRAP]),
        "--fixture", directory, "--esp", esp, "--kernel", esp / KERNEL, "--system-registers", "--timeout", 115,
        "--qemu-accel", "tcg", "--smp", 2, "--gic-version", 3, "--qemu-ramfb", "--qemu-memory-mib", 1024, *options)


def inputs(args):
    from kc_image import Image
    baseline = (args.runtime / "esp").resolve()
    esp = args.esp.resolve() if args.esp else baseline
    out = args.out.resolve()
    require(not out.exists() and not out.is_relative_to(esp) and not out.is_relative_to(baseline),
            "choose a new report file outside both ESPs")
    record = json.loads((args.runtime / "platform.json").read_bytes())
    page = record["page"]
    require(page in (4096, 16384) and record["runtime"]["model"] == "iPhone17,1"
            and hashes(baseline) == record["sha256"], "unverified runtime")
    expected = hashes(esp)
    require(expected == record["sha256"] | {ADT: sha(esp / ADT)}
            and normalized(esp / ADT) == normalized(baseline / ADT), "changed ESP or ADT")
    command = record["boot_args"]
    entry, = tomllib.loads((esp / CONFIG).read_text("utf8"))["entry"]
    require(command == entry["args"] and ARGUMENT not in command, "expected the original menu")
    meta = json.loads(args.kernel.with_suffix(".json").read_bytes())
    diagnostic_policy(meta, {"com.apple.security.Image4": TRAPS["com.apple.security.Image4"]})
    image, targets = inspect_kernel(args.kernel, page, expected_traps=meta["stubbed"])
    require(expected[KERNEL] == meta["candidate_sha256"], "wrong kernel")
    kernel = Image(image.data, image.entries["com.apple.kernel"][1])
    names = {n: pc for pc, labels in kernel.symbols().items() for n in labels}
    require({names[n] for n in TRACE} <= set(kernel.function_starts()), "invalid trace symbol")
    return baseline, esp, record, expected, image, kernel, targets, names


def observe(args):
    baseline, esp, record, expected, image, kernel, targets, names = inputs(args)
    command, page = record["boot_args"], record["page"]
    directory = (args.capture or args.replay).resolve()
    if args.capture:
        require(not directory.is_relative_to(esp) and not directory.is_relative_to(baseline), "capture outside the ESP")
        capture(args.upstream, directory, esp, names)
    path, uart = directory / "gdb-stop.json", directory / "gdb-uart.log"
    report = json.loads(path.read_bytes())
    require(hashes(esp) == expected and hashes(baseline) == record["sha256"]
            and report["kernel_sha256"] == expected[KERNEL], "changed input")
    media_check(report)
    verify_mmu(report, page)
    transcript = uart.read_text("utf8", errors="replace")
    _, _, pc = handoff(transcript, image.base, targets["entry"])
    raw = bytes.fromhex(report["indirect_memory"][f"{names['_BootArgs']:x}:6c:100"]["bytes"])
    require(pc == int(record["physical_entry"], 16) and "DARWINBOOT: command line: " + command in transcript
            and len(raw) == 256 and raw.startswith(command.encode() + b"\0"), "inconsistent kernel command or entry")
    failure = failure_record(report, names, kernel)
    require(failure and failure["reason"] == "Failed to mount root device", "unexpected terminal stop")
    wait = root_request(console(report, names["_msgbuf"]), command)
    require(wait["content"] == "Apple_HFS" and wait["waited_us"] >= 60_000_000, "unexpected root request")
    counts, timers = counters(report["memory"], names)
    return dict(page=page, kernel=expected[KERNEL], adt=expected[ADT], report=sha(path), uart=sha(uart),
                observer_sha256=sha(args.upstream / "scripts/qemu-entry/gdb-stop.py"),
                events=calls(report["trace_events"], names), timer_counts=timers, counters=counts,
                root_wait=wait, failure=failure)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("upstream", "kernel", "runtime", "out"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--esp", type=Path, help="Same payload and ADT except for an independent random seed")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--capture", type=Path, help="New observation directory")
    mode.add_argument("--replay", type=Path, help="Existing upstream observation directory")
    args = parser.parse_args()
    sys.path.insert(0, str(args.upstream.resolve() / "kits/XnuPrelink"))
    result = observe(args)
    with args.out.open("x", encoding="utf8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(revision(args.upstream), result["timer_counts"], result["root_wait"], result["failure"]["reason"])

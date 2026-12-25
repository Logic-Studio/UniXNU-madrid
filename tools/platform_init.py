"""Verify a Madrid 24A446 platform collection through the read-only UniXNU ESP."""
import argparse
from argparse import Namespace
import json
from pathlib import Path
import re
import struct
import sys

from kernel_platform import RPC_OWNER, TRAP, diagnostic_policy, rpc_address, verify_rpc
from official_boot import (BOOT_ARGS, PROFILE, handoff, inspect_kernel, require,
                           revision, run, sha, stage, verify_mmu)

# Same five diagnostic imports as the reviewed 24A446 counterpart slots.
# No additional unbound calls. Every boot also breaks on the reporting routine.
TRAPS = {
    "com.apple.driver.AppleARMPlatform": {"0xfffffff00b2ab224": 1},
    "com.apple.security.Image4": {key: 1 for key in (
        "0xfffffff00b11beac", "0xfffffff00b11bf24", "0xfffffff00b11bf90", "0xfffffff00b11bfb0")},
}
IRQ = "__ZN6ArmCpu9interruptEv"
FLOW = ["_arm_init", "_PE_init_platform", "_PE_init_kprintf", "_PE_init_printf",
        "_machine_startup", "_rtclock_init", "_PE_init_iokit", "_img4_interface_register",
        "_amfi_interface_register", "_trust_cache_runtime_init", "_load_static_trust_cache",
        "_machine_lockdown", "__ZN13ArmDTPlatform9configureEP9IOService",
        "__ZN6ArmCpu6mapGicEv", "__ZN6ArmCpu9enableGicEv", IRQ]
COUNTERS = {"_armcpu_timer_interrupts": 8, "_armcpu_irq_id": 4, "_armcpu_irq_phase": 4,
            "_armcpu_irq_drain_most": 4, "_armcpu_gic_ready": 4, "_armcpu_registered": 4}


def qemu_dt(path, *, runtime=False, root_policies=False, system_volume=None):
    """Describe the QEMU CPU without Apple CTRR in the generated chosen node."""
    from unixnu.devicetree import node

    raw = path.read_bytes()
    seen = set()
    counters = {}

    def visit(at, parent):
        n, count = struct.unpack_from("<II", raw, at)
        at += 8
        props = {}
        for _ in range(n):
            name, size = struct.unpack_from("<32sI", raw, at)
            name = name.rstrip(b"\0").decode()
            at += 36
            require(name not in props and at + size <= len(raw), "bad ADT property")
            props[name] = raw[at:at + size]
            at += (size + 3) & ~3
        name = props.pop("name").rstrip(b"\0").decode()
        key = parent + "/" + name
        require(key not in seen, "duplicate ADT node")
        seen.add(key)
        if key == "/device-tree" and runtime:
            require(props["compatible"] == b"linux,dummy-virt\0", "expected QEMU virt")
            props["model"] = b"iPhone17,1\0"
        if root_policies and key == "/device-tree/chosen/memory-map":
            require(runtime and "RAMDisk" not in props and "RootPolicies" not in props,
                    "unexpected QEMU root sidecar")
            props["RootPolicies"] = bytes(16)
        if parent == "/device-tree/cpus":
            counters[name], = struct.unpack("<I", props["timebase-frequency"])
        if key == "/device-tree/chosen":
            require("nvram-proxy-data" in props and props["crypto-hash-method"] == b"sha2-384\0"
                    and props["amfi-only-platform-code"] == struct.pack("<I", 1), "invalid chosen")
            require(props.setdefault("kernel-ctrr-to-be-enabled", bytes(4)) == bytes(4), "unexpected CTRR")
            if system_volume is not None:
                require(runtime and root_policies and props.get("osenvironment") == b"main\0"
                        and "root-matching" in props and "system-volume-auth-blob" not in props,
                        "unexpected root hash handoff")
                props["system-volume-auth-blob"] = system_volume
        children = []
        for _ in range(count):
            child, at = visit(at, key)
            children.append(child)
        return node(name, props.items(), children), at

    tree, end = visit(0, "")
    require(end == len(raw) and all("/device-tree/" + n in seen for n in
            ("chosen", "options", "defaults", "cpus", "arm-io/intc")), "incomplete QEMU ADT")
    path.write_bytes(tree)
    return counters


def check_frequency(counters, hz):
    require(hz > 0 and counters == {"cpu0": hz, "cpu1": hz}, "ADT / CNTFRQ_EL0 mismatch")


def printed_args(log, command):
    # Only XNU msgbuf records count. A firmware echo or a prefix is insufficient.
    return bool(command) and any(re.fullmatch(r"\[ *\d+\.\d+\]: XNU boot arguments: " + re.escape(command), line)
                                 for line in log.splitlines())


def check_progress(counts):
    check_irq(counts, 17)
    cores = list(struct.unpack("<II", counts["_armcpu_core_timer"].to_bytes(8, "little")))
    require(counts["_processor_avail_count"] == 2 and all(cores)
            and sum(cores) == counts["_armcpu_timer_interrupts"] and counts["_sched_tick"] > 1,
            "insufficient CPU or timer evidence")
    return cores


def failure_record(d, symbols, kernel):
    pc = int(d["pc"], 16)
    if pc not in (symbols["_panic"], symbols[TRAP]):
        return None
    record = dict(kernel=d["kernel_sha256"], pc=d["pc"], lr=d["x30"],
                  skipped_hits=d["skipped_target_hits"], reason="reporting trap" if pc == symbols[TRAP] else "panic")
    if pc == symbols["_panic"]:
        start = symbols.get("_IOFindBSDRoot.cold.6")
        reason = b"Failed to mount root device @%s:%d\0"
        if start and 0 < int(d["x30"], 16) - start < 256 and kernel.read(int(d["x0"], 16), len(reason)) == reason:
            record.update(reason="Failed to mount root device", caller="_IOFindBSDRoot.cold.6")
    return record


def check_return(d, address):
    require(int(d["finished_function_entry"], 16) == address and d["function_return_stack_matched"]
            and d["pc"] == d["function_return_target"] and d["sp"] == d["function_entry_stack"],
            "wrong function or return stack")


def check_ticks(ticks):
    require(len(ticks) == 3 and 0 < ticks[0] < ticks[1] < ticks[2], "non-increasing mach_absolute_time")


def check_irq(counts, minimum, returned=False):
    require(counts["_armcpu_registered"] and counts["_armcpu_gic_ready"] == 1
            and counts["_armcpu_timer_interrupts"] >= minimum, "timer counter or registration")
    if returned:
        require(counts["_armcpu_irq_phase"] == 0 and counts["_armcpu_irq_drain_most"] > 0
                and counts["_armcpu_irq_id"] >= 1020, "interrupt not drained")
    else:
        require(counts["_armcpu_irq_id"] == 27 and counts["_armcpu_irq_phase"] == 2, "wrong PPI")


def console(d, msg):
    header = bytes.fromhex(d["memory"][f"{msg:x}:18"])
    magic, size, used, _, pointer = struct.unpack("<IIIIQ", header)
    require(magic == 0x63061 and 0 < used < size and used <= 8 * 4096, "invalid or wrapped msgbuf")
    chunks = []
    for offset in range(0, used, 4096):
        entry = d["indirect_memory"][f"{msg+16:x}:{offset:x}:1000"]
        require(int(entry["address"], 16) == pointer + offset, "msgbuf pointer mismatch")
        chunks.append(bytes.fromhex(entry["bytes"]))
        require(len(chunks[-1]) >= min(4096, used - offset), "truncated kernel console")
    log = b"".join(chunks)[:used].decode("utf8", "replace")
    require("kprintf initialized" in log and "Darwin Kernel Version 25.5.0:" in log
            and "Serial mode specified: 00000003" in log and "cpu_start() cpu: 0" in log,
            "incomplete kernel console")
    return log


def verify(args):
    from kc_image import Image, scan
    root, out = args.upstream.resolve(), args.out.resolve()
    meta = json.loads(args.kernel.with_suffix(".json").read_bytes())
    require(meta["platform_probe"]["profile"] == PROFILE and meta["native_link_address"]
            and not meta["runtime_qualified"] and not meta["loadable"]
            and meta["stub_symbol"] == TRAP, "expected platform diagnostic")
    diagnostic_policy(meta, TRAPS)
    image, targets = inspect_kernel(args.kernel, args.page, expected_traps=meta["stubbed"])
    kernel = Image(image.data, image.entries["com.apple.kernel"][1])
    if args.runtime and not args.control:
        address = rpc_address(kernel)
        require(meta["platform_probe"].get("rpc") == hex(address) and RPC_OWNER not in meta["stubbed"],
                "unbound AppleARMPlatform RPC")
        verify_rpc(image, address)
    if args.control:
        require(meta["stubbed"] == TRAPS and "rpc" not in meta["platform_probe"], "wrong v0.5.7 control")
    symbols = {n: addr for addr, names in kernel.symbols().items() for n in names}
    starts = sorted(kernel.function_starts())

    def returns(caller, callee):
        entry = symbols[caller]
        end = starts[starts.index(entry) + 1]
        calls = scan(kernel.read(entry, end - entry), entry)[0]
        return [site + 4 for site, target, link in calls if link and target == symbols[callee]]

    early, late = returns("_arm_init", "_PE_init_platform")
    clocks = [returns(f, "_mach_absolute_time")[0] for f in ("_rtclock_init", "_rtclock_intr", "_timer_intr")]
    command = BOOT_ARGS + " smp=1 ml-timeout-global-scale=100"
    if args.runtime:
        command += " madrid-log-args=1"
    if args.page == 4096:
        command += " use_contiguous_hint=0"
    dt_options = ("--nvram-proxy", "--qemu-vmm-present", "--crypto-hash-method",
                  "sha2-384", "--amfi-platform-only")
    counters = {}

    def prepare(path):
        current = qemu_dt(path, runtime=args.runtime)
        require(not counters or current == counters, "inconsistent self-IPI ADT")
        counters.update(current)

    hashes = stage(args, root, out, boot_args=command, prepare_dt=prepare, dt_options=dt_options)
    esp = out / "esp"
    msg = symbols["_msgbuf"]
    boot = f"{symbols['_BootArgs']:x}:6c:100"

    ipi_command = command + " armcpu-self-ipi=1"

    def probe(name, function, traces=(), *, finish=False, skip=0, capture=False, ipi=False, timeout=60):
        directory = out / name
        options = ["--skip-target-hits", skip]
        if finish:
            options.append("--finish-function")
        for addr in traces:
            options.extend(("--trace-address", hex(addr)))
        for n in ("_panic", TRAP):
            options.extend(("--also-stop", hex(symbols[n])))
        fields = dict(COUNTERS)
        if args.runtime:
            fields.update(_processor_avail_count=4, _armcpu_core_timer=8, _sched_tick=4)
        if ipi:
            fields.update(_armcpu_core_sgi=8, _armcpu_core_timer=8, _armcpu_ipi_interrupts=8,
                          _armcpu_smp_requested=4, _gCPUsRunning=1)
        for n, size in fields.items():
            options.extend(("--read-memory", f"{symbols[n]:x}:{size:x}"))
        if capture:
            options.extend(("--read-memory", f"{msg:x}:18", "--read-indirect", boot,
                            "--read-memory", f"{symbols['_armdt_platform_configured']:x}:1c"))
            for offset in range(0, 8 * 4096, 4096):
                options.extend(("--read-indirect", f"{msg+16:x}:{offset:x}:1000"))
        volume = out / "self-ipi/esp" if ipi else esp
        run(root / "scripts/qemu-entry/gdb-stop.py", hex(symbols[function]), "--fixture", directory,
            "--esp", volume, "--kernel", volume / "EFI/UniXNU/Payloads/kernel.macho", "--system-registers",
            "--timeout", timeout, "--qemu-accel", "tcg", "--smp", 2, "--gic-version", 3,
            "--qemu-ramfb", "--qemu-memory-mib", 1024, *options)
        d = json.loads((directory / "gdb-stop.json").read_bytes())
        log = (directory / "gdb-uart.log").read_text("utf8", errors="replace")
        placed = handoff(log, image.base, targets["entry"])
        require(d["boot_path"] == "uefi-unixnu-darwinboot" and d["kernel_sha256"] == meta["candidate_sha256"]
                and not d["bounded_timeout_interrupted"] and d["stop"].startswith("T05")
                and "DARWINBOOT: command line: " + (ipi_command if ipi else command) in log,
                "unexpected boot or timeout " + name)
        failure = failure_record(d, symbols, kernel)
        if failure:
            (directory / "failure.json").write_text(json.dumps(failure, indent=2) + "\n", encoding="utf8")
            raise ValueError(f"{name}: {failure['reason']}")
        require(d["skipped_target_hits"] == skip, "wrong target count " + name)
        pc = int(d["pc"], 16)
        if finish:
            check_return(d, symbols[function])
        else:
            require(pc == symbols[function], "unexpected PC " + name)
        check_frequency(counters, verify_mmu(d, args.page)["CNTFRQ_EL0"])
        counts = {n: int.from_bytes(bytes.fromhex(d["memory"][f"{symbols[n]:x}:{size:x}"]), "little")
                  for n, size in fields.items()}
        return d, counts, placed

    pe, _, placement = probe("platform", "_PE_init_platform", [symbols["_arm_init"], early],
                             finish=True, skip=1)
    require(int(pe["pc"], 16) == late and pe["function_entry_arguments"][0] == "0x1"
            and [int(t["pc"], 16) for t in pe["trace_events"]] == [symbols["_arm_init"], early],
            "both PE_init_platform returns required")
    _, x0, pc = placement
    flow = [pc, *[symbols[n] for n in FLOW]]
    first, irq, live = probe("first", "_rtclock_intr", [*flow, symbols["_console_write"]], capture=True)
    events = first["trace_events"]
    observed = [int(t["pc"], 16) for t in events]
    require(live == placement and int(events[0]["x0"], 16) == x0 and symbols["_console_write"] in observed
            and [v for v in observed if v in flow] == flow, "incomplete platform path")
    require(bytes.fromhex(first["indirect_memory"][boot]["bytes"]).split(b"\0")[0] == command.encode(),
            "XNU command line differs from ESP")
    require([symbols["_armdt_platform_" + key] for key in ("configured", "child_count", "cpu_count",
            "bus_count", "defaults_count", "nvram_proxy", "device_count")] ==
            [symbols["_armdt_platform_configured"] + n * 4 for n in range(7)], "platform counters moved")
    props = struct.unpack("<7I", bytes.fromhex(first["memory"][f"{symbols['_armdt_platform_configured']:x}:1c"]))
    require(props[0] == props[4] == props[5] == 1 and props[2] == 2 and props[3] > 0, "ArmDTPlatform")
    log = console(first, msg)
    (out / "console.log").write_text(log, encoding="utf8")
    check_irq(irq, 1)
    done, drained, _ = probe("drained", IRQ, finish=True)
    check_irq(drained, 1, returned=True)
    third, timer, _ = probe("timer", "_rtclock_intr", clocks, finish=True, skip=2)
    check_irq(timer, 3)
    require(int(third["pc"], 16) in returns(IRQ, "_rtclock_intr"), "wrong timer caller")
    trace = third["trace_events"]
    require([int(e["pc"], 16) for e in trace] == clocks, "clock observation sites")
    ticks = [int(e["x0"], 16) for e in trace]
    check_ticks(ticks)
    # This separate boot may see a software interrupt before the first PPI.
    extra = Namespace(**{**vars(args), "out": out / "self-ipi"})
    ipi_hashes = stage(extra, root, extra.out, boot_args=ipi_command, prepare_dt=prepare,
                       dt_options=dt_options)
    _, ipi, _ = probe("ipi", "_rtclock_intr", skip=4, ipi=True)
    check_irq(ipi, 5)
    for key in ("_armcpu_core_sgi", "_armcpu_core_timer"):
        ipi[key] = list(struct.unpack("<II", ipi[key].to_bytes(8, "little")))
    require(ipi["_armcpu_smp_requested"] == 1 and ipi["_armcpu_ipi_interrupts"] > 0
            and all(ipi["_armcpu_core_sgi"]), "no SGI on one or both logical CPUs")
    result = dict(profile=PROFILE, page=args.page, upstream=revision(root),
                  xnu_prelink=revision(root / "kits/XnuPrelink"), sha256=hashes,
                  native=meta["inputs"]["native_sha256"], reference=meta["reference_sha256"],
                  chain_sites=meta["statistics"]["native_chain_sites"], entries=len(image.entries),
                  reporting_slots=sum(sum(c.values()) for c in meta["stubbed"].values()),
                  physical_entry=hex(pc), boot_args=command, pe_returns=[hex(early), hex(late)],
                  platform=props, console_bytes=len(log.encode()), version=next(
                      line.split("]: ", 1)[-1] for line in log.splitlines() if "Darwin Kernel Version" in line),
                  counter_hz=int(third["system_registers"]["CNTFRQ_EL0"], 16), ticks=ticks,
                  first=irq, drained=drained, irq_return=done["pc"], third=timer, timer_return=third["pc"],
                  ipi=ipi, ipi_adt=ipi_hashes["EFI/UniXNU/Payloads/kernel.macho.adt"],
                  ipi_config=ipi_hashes["EFI/UniXNU/unixnu.toml"])
    if args.runtime:
        from scheduler_trace import observe
        names = ["_thread_dispatch", "_thread_invoke", "_sched_timeshare_maintenance_continue",
                 "_IOFindBSDRoot"]
        watch = [symbols[n] for n in names]
        later, counts, place = probe("runtime", "_rtclock_intr", watch, finish=True, skip=16,
                                     capture=True, timeout=100)
        require(place == placement and int(later["pc"], 16) in returns(IRQ, "_rtclock_intr"),
                "invalid late timer return")
        require({int(e["pc"], 16) for e in later["trace_events"]} == set(watch),
                "missing scheduler or BSD root lookup")
        late_log = console(later, msg)
        (out / "runtime.log").write_text(late_log, encoding="utf8")
        require("arm_cpu_init(): cpu 1 online" in late_log, "second CPU not online")
        timers = check_progress(counts)
        printed = printed_args(log, command) and printed_args(late_log, command)
        if not args.control:
            require(printed, "XNU command not printed")
        for line in late_log.splitlines():
            if "Darwin Kernel Version" in line or "XNU boot arguments:" in line:
                print(line)
        scheduler = observe(out, symbols, image.base, targets["entry"], placement, command, meta["candidate_sha256"])
        result["runtime"] = dict(counters=counts, adt_hz=counters, timer_return=later["pc"],
                                 trace=names, command_printed=printed, model="iPhone17,1", core_timers=timers,
                                 scheduler=scheduler, rpc=meta["platform_probe"].get("rpc"),
                                 awaiting_media="IOMedia" in late_log and "Waiting on" in late_log)
    filename = "control.json" if args.control else "platform.json"
    (out / filename).write_text(json.dumps(result, indent=2) + "\n", encoding="utf8")
    if args.control:
        print("v0.5.7 negative control only. No runtime qualification.")
    print(f"{args.page} bytes: PE return, console, GICv3 PPI 27, handler returns, ticks {ticks}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("upstream", "unixnu-efi", "darwinboot", "kernel", "trust", "out"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--page", type=int, choices=(4096, 16384), required=True)
    parser.add_argument("--runtime", action="store_true", help="Require D93AP kernel log and 17th timer return")
    parser.add_argument("--control", action="store_true", help="Observe the v0.5.7 negative control separately")
    args = parser.parse_args()
    if args.control:
        args.runtime = True
    sys.path[:0] = [str(args.upstream / "kits/XnuPrelink"), str(args.upstream / "scripts")]
    verify(args)

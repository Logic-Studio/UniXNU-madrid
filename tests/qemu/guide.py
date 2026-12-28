"""Compare the UniXNU QEMU entry fixture with and without TCG instruction timing.

Only a redistributable, source-built Madrid standalone kernel may enter the guest.
A measured panic is a failure to boot. This tool qualifies timing observations.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import native
from boot_observation import check_panic_call, MISSING
from wiring import require

FIXTURE = native.UPSTREAM / "scripts/qemu-entry"
STOP_SHA = "30f99434c8128ec8609803f767a8aac3ff6aef5b09cba92b1cf966add278952e"
CLOCK = native.ICOUNT
MACHINE = "virt,virtualization=off,secure=off,gic-version=3"
RAM, OWNED = 1024, 512
MODES = ("upstream", "single", "icount")
TRACE = ("_arm_init", "_kernel_bootstrap", "_kern_timeout_try_panic", "_trust_cache_runtime_init")
SYSTEM = ("ID_AA64MMFR0_EL1", "SCTLR_EL1", "TCR_EL1", "TTBR0_EL1", "TTBR1_EL1", "CNTFRQ_EL0")


def virtual_layout(blob, adt, cpus):
    """Match pre-boot QEMU resources against the selected Apple DT, not the phone DTB."""
    sys.path.insert(0, str(native.UPSTREAM / "scripts"))
    from unixnu.devicetree import read_fdt, registers as ranges
    nodes = list(read_fdt(blob).walk())

    def device(compatible):
        node, = [n for n in nodes if compatible in n.strings("compatible")]
        return node

    def cells(path, key, fmt):
        return struct.unpack("<" + fmt, adt["/device-tree/" + path][key])

    dram, = [n for n in nodes if n.strings("device_type") == ["memory"]]
    memory = (cells("chosen", "dram-base", "Q")[0], cells("chosen", "dram-size", "Q")[0])
    require(ranges(dram) == [memory], "QEMU RAM and ADT differ")
    bus, base, size = cells("arm-io", "ranges", "QQQ")
    a, n, b, m = cells("arm-io/intc", "reg", "4Q")
    gic = [(base+a-bus, n), (base+b-bus, m)]
    require(ranges(device("arm,gic-v3")) == gic and
            all(base <= pa < pa+length <= base+size for pa, length in gic), "QEMU GIC ranges")
    cpu = [n for n in nodes if n.strings("device_type") == ["cpu"]]
    require(len(cpu) == cpus and all(n.strings("compatible") == ["arm,cortex-a710"] for n in cpu)
            and sorted(ranges(n) for n in cpu) ==
            [[(cells(f"cpus/cpu{i}", "reg", "I")[0], 0)] for i in range(cpus)], "FDT CPU affinity")
    if cpus == 2:
        require(device("arm,psci-1.0").properties["method"] == adt["/device-tree/psci"]["method"] and
                all(n.strings("enable-method") == ["psci"] for n in cpu), "FDT PSCI")
    interrupts = device("arm,armv8-timer").cells("interrupts")
    require(len(interrupts) >= 12 and interrupts[6:8] == [1, 11] and
            ranges(device("arm,pl011")) == [(0x9000000, 0x1000)], "virtual timer PPI or PL011")
    return {"smp": cpus, "memory": memory, "gicv3": gic, "psci": "hvc" if cpus == 2 else None,
            "virtual_timer_ppi": 27, "pl011": "0x9000000", "dtb_sha256": sha256(blob).hexdigest()}


def probe(root, cpus):
    cmd = ["qemu-system-aarch64", "-M", MACHINE + ",dumpdtb=virt.dtb",
           "-display", "none", "-nic", "none", "-accel", "tcg", "-cpu", "cortex-a710",
           "-m", str(RAM), "-smp", str(cpus), "-drive", "if=pflash,format=raw,readonly=on,file=code.fd"]
    subprocess.run(cmd, cwd=root, timeout=15, check=True)
    adt = native.adt_nodes((root / "esp/EFI/UniXNU/Payloads/kernel.macho.adt").read_bytes())
    return virtual_layout((root / "virt.dtb").read_bytes(), adt, cpus)


def stage_runner(folder, mode):
    """Use the upstream stop tool. Only the QEMU clock controls differ for the two comparisons."""
    original = FIXTURE / "gdb-stop.py"
    script = original.read_text(encoding="utf8")
    require(mode in MODES and sha256(script.encode()).hexdigest() == STOP_SHA, "review QEMU runner changes")
    if mode == "upstream":
        return original
    # gdb-stop only accepts --qemu-accel tcg or hvf. Stage an ephemeral
    # copy with extra host options, keeping its ESP, breakpoints and GDB protocol intact.
    at = "if args.qemu_ramfb:\n"
    require(script.count(at) == 1, "unknown QEMU command layout")
    options = "command[command.index('-accel') + 1] = 'tcg,thread=single'\n"
    if mode == "icount":
        options += f"command.extend(['-icount', '{CLOCK}'])\n"
    result = folder / ("stop-" + mode + ".py")
    result.write_text(script.replace(at, options + at), encoding="utf8", newline="\n")
    return result


def registers(raw):
    """Read back the XNU EL1 state from the stopped virtual processor, after the EFI handoff."""
    reg = {n: int(raw[n], 16) for n in SYSTEM}
    tcr = reg["TCR_EL1"]
    require((reg["ID_AA64MMFR0_EL1"] >> 20) & 15 in (1, 2) and reg["SCTLR_EL1"] & 1 and
            (tcr >> 14) & 3 == 2 and (tcr >> 30) & 3 == 1, "missing 16 KiB EL1 translation")
    require(reg["CNTFRQ_EL0"] == 62500000, "guest counter differs from the ADT")
    bases = [reg[f"TTBR{i}_EL1"] & ((1 << 48) - 2) for i in range(2)]
    require(bases[0] != bases[1] and all(0x40000000 <= va < 0x40000000 + (RAM << 20)
            and va % 16384 == 0 for va in bases), "invalid guest translation bases")
    return {n: hex(v) for n, v in reg.items()}


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def classify(image, record, points):
    require(record["bounded_timeout_interrupted"] is False and int(record["pc"], 16) == points["_panic"]
            and record["stop"].startswith(("T05", "S05")), "unexpected GDB stop")
    require(record["qemu_memory_mib"] == RAM and record["qemu_accelerator"] == "tcg" and
            record["qemu_cpu_model"] == "cortex-a710", "unexpected QEMU CPU")
    locate = native.symbolizer(image)
    site = native.panic_details(image, int(record["x30"], 16), int(record["x0"], 16), locate)
    require(site and "caller" in site, "unmapped panic call")
    check_panic_call(image, int(site["caller"]["pc"], 16))
    caller = site["caller"]["symbol"]
    seen = {points[name]: name for name in TRACE}
    visits = [seen[int(t["pc"], 16)] for t in record["trace_events"]]
    require(visits and visits[0] == "_arm_init" and len(visits) == len(set(visits)), "unexpected entry events")
    if caller == "_kern_timeout_try_panic" and "_kern_timeout_try_panic" in visits:
        outcome = "kernel_timeout"
    elif (re.fullmatch(r"_trust_cache_runtime_init\.cold\.\d+", caller) and site.get("format") == MISSING and
          visits == ["_arm_init", "_kernel_bootstrap", "_trust_cache_runtime_init"]):
        outcome = "missing_image4"
    else:
        outcome = "other_panic"
    return {"outcome": outcome, "panic_site": site, "executed": visits + ["_panic"],
            "pc": record["pc"], "registers": registers(record["system_registers"])}


def observe(root, args, image, points, inputs, cpus, mode):
    script = stage_runner(root, mode)
    stop = root / mode
    payload = root / "esp/EFI/UniXNU/Payloads/kernel.macho"
    tree = payload.with_suffix(".macho.adt")
    require(digest(tree) == inputs["adt_sha256"] and digest(payload) == inputs["kernel_sha256"] and
            digest(root / "esp/EFI/BOOT/BOOTAA64.EFI") == inputs["efi_sha256"]["UniXNU.efi"] and
            digest(payload.with_name("DarwinBoot.efi")) == inputs["efi_sha256"]["DarwinBoot.efi"],
            "changed comparison inputs")
    target = points["_panic"]
    command = [sys.executable, script, hex(target), "--esp", root / "esp", "--kernel", payload,
               "--qemu-accel", "tcg", "--smp", str(cpus), "--gic-version", "3", "--qemu-memory-mib", str(RAM),
               "--firmware", root / "code.fd", "--fixture", stop, "--system-registers", "--timeout", str(args.timeout)]
    for name in TRACE:
        command += ["--trace-address", hex(points[name])]
    env = dict(os.environ, PYTHONPATH=str(FIXTURE), PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run(command, cwd=root, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                          timeout=args.timeout + 40, check=False)
    log = stop / "gdb-uart.log"
    serial = log.read_text("utf8", errors="replace") if log.is_file() else ""
    serial = re.sub(r"\x1b\[[0-9;?=]*[A-Za-z]|\x1b[()][A-Za-z0-9]", "", serial)
    output = args.output / f"cpu{cpus}-{mode}.log"
    output.write_bytes(serial.encode("utf8"))
    details = {"smp": cpus, "mode": mode, "expected": "_panic", "target_pc": hex(target),
               "timeout_seconds": args.timeout, "adt_sha256": inputs["adt_sha256"],
               "runner_sha256": digest(script), "serial": output.name, "serial_sha256": digest(output),
               "icount": CLOCK if mode == "icount" else None,
               "accelerator": "tcg" if mode == "upstream" else "tcg,thread=single"}
    if proc.returncode:
        path = stop / "gdb-failure.json"
        fail = json.loads(path.read_bytes()) if path.exists() else {}
        by_pc = {hex(points[s]): s for s in TRACE}
        events = [by_pc[e["pc"]] for e in fail.get("trace_events", [])]
        reason = "observer_timeout" if "timed out" in fail.get("error", "") else "runner_failure"
        return {**details, "outcome": reason, "executed": events, "exit_code": proc.returncode}
    record = json.loads((stop / "gdb-stop.json").read_bytes())
    require(record["kernel_sha256"] == inputs["kernel_sha256"], "wrong GDB kernel")
    details["handoff"] = native.handoff(image, serial, ram=RAM, owned_mib=OWNED)
    if record["bounded_timeout_interrupted"]:
        return {**details, "outcome": "observer_timeout", "stop": native.symbolizer(image)(int(record["pc"], 16))}
    return {**details, **classify(image, record, points)}


def compare(cases, baseline=None):
    """Validate the experiment. A kernel timeout in the control is possible, never mandatory."""
    require(len(cases) == 6 and {(x["smp"], x["mode"]) for x in cases} ==
            {(c, m) for c in (1, 2) for m in MODES}, "incomplete QEMU timing matrix")
    sites = []
    require(len({x["adt_sha256"] for x in cases}) == 2, "missing one CPU topology")
    for case in cases:
        require(case["icount"] == (CLOCK if case["mode"] == "icount" else None) and
                case["accelerator"] == ("tcg" if case["mode"] == "upstream" else "tcg,thread=single"),
                "wrong QEMU clock settings")
    for cpus in (1, 2):
        group = [x for x in cases if x["smp"] == cpus]
        require(len({x["adt_sha256"] for x in group}) == 1 and
                all(x["outcome"] in ("kernel_timeout", "missing_image4") for x in group),
                "incomplete or unexpected GDB measurement")
        timed, = [x for x in group if x["mode"] == "icount"]
        require(timed["outcome"] == "missing_image4",
                "instruction timed run did not reach the independently observed Image4 diagnostic")
        sites.extend(x["panic_site"] for x in group if x["outcome"] == "missing_image4")
    require(all(site == sites[0] for site in sites), "different timed and control panic sites")
    if baseline is not None:
        require(baseline["early_execution_passed"] is False and baseline["panic_site"] == sites[0],
                "time-controlled GDB and independent execution trace disagree")
    return {"matched_panic": sites[0],
            "control_timeouts": sum(x["mode"] != "icount" and x["outcome"] == "kernel_timeout" for x in cases),
            "icount_kernel_timeouts": sum(x["mode"] == "icount" and x["outcome"] == "kernel_timeout" for x in cases),
            "compared_to_native_trace": baseline is not None}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("standalone", "efi", "output"):
        cli.add_argument("--" + name, type=Path, required=True)
    cli.add_argument("--native", type=Path, help="Independent observation directory for the same inputs")
    cli.add_argument("--xnu", type=Path, help="Check that the standalone came from this build")
    cli.add_argument("--firmware", type=Path)
    cli.add_argument("--variables", type=Path)
    cli.add_argument("--timeout", type=int, default=60)
    args = cli.parse_args()
    require(10 <= args.timeout <= 120 and (args.firmware or not args.variables), "QEMU options")
    if not args.firmware:
        find = runpy.run_path(str(native.UPSTREAM / "package/Scripts/qemu-run.py"))["find_firmware"]
        args.firmware, args.variables = find(None)
    for fd in (args.firmware, args.variables):
        if fd:
            require(fd.is_file() and fd.stat().st_size == 64 << 20, "ArmVirtQemu 64 MiB FD")
    image, meta = native.verified_input(args.standalone, args.xnu)
    points = {name: pc for pc, name in native.checkpoints(image).items()}
    require(set(TRACE) | {"_panic"} <= points.keys(), "missing source-only checkpoints")
    args.output.mkdir(parents=True, exist_ok=False)
    report = {"guide": "https://unixnu.com/reference/qemu", "kernel_sha256": meta["sha256"],
              "qemu": subprocess.check_output(["qemu-system-aarch64", "--version"], text=True).splitlines()[0],
              "runner_sha256": STOP_SHA, "firmware_sha256": digest(args.firmware),
              "variables_sha256": digest(args.variables) if args.variables else None,
              "machine": MACHINE, "cpu": "cortex-a710", "virtual_layouts": [],
              "ram_mib": RAM, "owned_mib": OWNED, "source_only": True, "hardware_tested": False,
              "runtime_qualified": False, "boot_passed": False, "cases": []}
    baseline = json.loads((args.native / "native.json").read_bytes()) if args.native else None
    if args.native:
        require(baseline and baseline["serial_sha256"] == digest(args.native / "serial.log") and
                baseline["panic_observed"] is True and baseline["kernel_bootstrap_observed"] is True,
                "incomplete independent execution trace")
    path = args.output / "clocks.json"
    for cpus in (1, 2):
        with tempfile.TemporaryDirectory(prefix="madrid-guide-") as tmp:
            root = Path(tmp)
            shutil.copyfile(args.firmware, root / "code.fd")
            if args.variables:
                # The upstream ESP runner only discovers this sibling name.
                shutil.copyfile(args.variables, root / "edk2-arm-vars.fd")
            inputs = native.prepare(root, args.efi, image, cpus=cpus, ram=RAM, owned=OWNED)
            report["virtual_layouts"].append(probe(root, cpus))
            require(report.setdefault("efi_sha256", inputs["efi_sha256"]) == inputs["efi_sha256"],
                    "different EFI inputs")
            if args.native:
                require(all(report[k] == baseline[k] for k in
                            ("efi_sha256", "kernel_sha256", "firmware_sha256", "variables_sha256", "qemu")),
                        "independent observation used different inputs")
            for mode in MODES:
                measurement = observe(root, args, image, points, dict(inputs, kernel_sha256=meta["sha256"]), cpus, mode)
                report["cases"].append(measurement)
                path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf8")
                print(cpus, mode, measurement["outcome"], measurement.get("panic_site"), flush=True)
    report["comparison"] = compare(report["cases"], baseline)
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf8")
    print("::warning title=QEMU timing comparison only::The source-only kernel still panicked before BSD.")


if __name__ == "__main__":
    main()

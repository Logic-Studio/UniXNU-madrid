"""Local-only V57AP boot observation on QEMU virt. No kernel patches, root disk, network or passthrough."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import native
import boot_collection
import boot_extensions
from verify_outputs import OS, PROFILE, SPEC, digest, mapping, products_at, report
from verify_efi import inspect
from wiring import require
from kc_image import Image

# Same Ubuntu Noble AAVMF pair and RELEASE applications used by the independent source controls.
FIRMWARE = {"AAVMF_CODE.fd": "545e2eda871a00dba51c0df48a34829fe3b0de6ec10ea760c75f1fc1c6a29dc5",
            "AAVMF_VARS.fd": "b3b855c5a80310168051164986855692d1bdb06e67619856177965cd87c6774f"}
APPLICATIONS = {"UniXNU.efi": "d8c89fa19a86b515b9c6b767517ff62911380eb02144f7be902980fde83afe3d",
                "DarwinBoot.efi": "c051278be36da025f094e1802e1d597462cc072454ccf4dfa11cf10e15bcf343"}
INTERFACES = ("_coretrust", "_img4if", "__image4_v2_interface", "_amfi")
COUNTERS = {"_armdt_platform_configured": 4, "_armdt_platform_defaults_count": 4, "_rootvp": 8,
            "_sched_tick": 4, "_armcpu_timer_interrupts": 8}
WAIT = "__ZN9IOService14waitForServiceEP12OSDictionaryP13mach_timespec"
ROOT = "_IOFindBSDRoot"
EXTRA = ("_ml_unsafe_kernel_text_init", "_ml_unsafe_kernel_text", "_sdt_init", "_fbt_init",
         "_mac_policy_register", "_panic_with_thread_kernel_state", "_panic_trap_to_debugger",
         "_load_init_program", "_mountroot", "_vfs_mountroot", WAIT)
PATH = ("_arm_init", "_PE_set_kc_header", "_kernel_bootstrap", "_kernel_bootstrap_thread",
        "__ZN12KLDBootstrap23readPrelinkedExtensionsEP14mach_header_647kc_kind",
        "__ZN6OSKext25initWithPrelinkedInfoDictEP12OSDictionaryb7kc_kind",
        "__ZN12KLDBootstrap22loadSecurityExtensionsEv",
        "_coretrust_interface_register", "_img4_interface_register", "_image4_v2_interface_register",
        "_amfi_interface_register", "_trust_cache_runtime_init", "_load_static_trust_cache",
        "_StartIOKitMatching", "_bsd_init", "_sdt_init", "_ml_unsafe_kernel_text",
        "_fbt_init", "_IOKitBSDInit", ROOT)
HALTS = {"_panic", "_halt_all_cpus", "_DebuggerTrapWithState", "_panic_spin_forever",
         "_panic_with_thread_kernel_state", "_panic_trap_to_debugger"}


def checked(args):
    """Require two matching prelink reports and the untouched OS-specific trust input."""
    build = json.loads((args.bundle/"build.json").read_bytes())
    require(build["repository"] == "Logic-Studio/UniXNU-madrid" and re.fullmatch("[0-9a-f]{40}", build["revision"]),
            "unexpected offline package")
    xnu = args.bundle/"xnu"
    data = report(xnu, "prelink")
    development, reference = products_at(xnu)
    mapping(data, digest(development), digest(reference), True)
    local = report(args.linked, "kernel")
    require(data == report(args.linked, "prelink") and data["scope"] == PROFILE and
            local["format"] == "MH_FILESET" and local["mapping_complete"] is True and
            local["inputs"] == data["inputs"] and local["reference_sha256"] == data["reference_sha256"] and
            not local["stubbed"] and not local["missing"] and local["stub_symbol"] is None
            and not local["allow_missing"] and not local["early_security_init"], "strict local relink required")
    fileset, bundle = args.linked/"kernel.macho", args.trust_cache
    require(fileset.is_file() and not fileset.is_symlink() and 0 < fileset.stat().st_size == data["bytes"] < 256 << 20
            and bundle.is_file() and not bundle.is_symlink() and bundle.stat().st_size == 95004, "invalid input size")
    raw, trust = fileset.read_bytes(), bundle.read_bytes()
    volume = report(xnu, "fileset-volume")
    kernel_id, trust_id = sha256(raw).hexdigest(), sha256(trust).hexdigest()
    require(data["inputs"]["kernelcache_sha256"] == SPEC["kernelcache_sha256"] and
            kernel_id == data["sha256"] == local["candidate_sha256"] == volume["kernel_sha256"] and
            [trust_id] == OS["payload"]["trust_cache_sha256"] == [volume["trust_cache_sha256"]],
            "wrong fileset or original trust cache")
    payload = Image(raw)
    kernel = Image(raw, payload.entries["com.apple.kernel"][1])
    rows = boot_collection.prelink(payload, boot_collection.header(payload, kernel))
    graph = boot_collection.dependencies(rows)
    require(graph == {k: boot_collection.SUMMARY[k] for k in graph} and
            len(rows) == boot_extensions.CLOSURE and set(rows) == set(local["closure"]) and
            set(payload.entries) == {"com.apple.kernel"} | {k for k in rows if not k.startswith("com.apple.kpi.")} and
            {k for k, r in rows.items() if r.get("AppleSecurityExtension") is True} == boot_extensions.SECURITY,
            "incomplete startup extensions")
    for name, expected in FIRMWARE.items():
        path = args.aavmf/name
        require(path.is_file() and path.stat().st_size == 64 << 20 and digest(path) == expected, "AAVMF " + name)
    for name, expected in APPLICATIONS.items():
        require(inspect((args.efi/name).read_bytes(), application=name == "UniXNU.efi") == expected, "EFI " + name)
    return payload, kernel, trust, dict(revision=build["revision"], kernel_sha256=kernel_id, trust_sha256=trust_id,
                                       profile=PROFILE, firmware=FIRMWARE, components=len(rows))


def snapshot_fields(image):
    addresses = {name: pc for pc, names in image.symbols().items() for name in names}
    fields = {}
    for name, size in {**dict.fromkeys(INTERFACES, 8), **COUNTERS}.items():
        pc = addresses[name]
        section = image.section(pc)
        kind = ("__DATA_CONST", "__const") if name in INTERFACES else ("__DATA", "__common")
        require(pc % size == 0 and section and (section["segment"], section["name"]) == kind and
                image.section(pc+size-1) == section, "unexpected XNU field " + name)
        fields[name] = (pc, size)
    return fields


def read_scalar(monitor, address, size):
    unit = {4: "wx", 8: "gx"}[size]
    response = monitor.command("human-monitor-command", **{"command-line": f"x /1{unit} {address:#x}"})
    row = re.fullmatch(r"\s*(?:0x)?([A-Fa-f0-9]+):\s+0x([A-Fa-f0-9]+)\s*", response)
    if row and int(row[1], 16) == address and len(row[2]) == size*2:
        return int(row[2], 16)
    return None


def snapshot(monitor, fields):
    # A pointer is reported as present/absent only. No referenced object or raw registers are exported.
    result = {}
    for name, (address, size) in fields.items():
        value = read_scalar(monitor, address, size)
        if value is not None:
            result[name] = bool(value) if name in INTERFACES or name == "_rootvp" else value
    return result


def root_wait(trace, watch, locate):
    """Require the actual waitForService call made by IOFindBSDRoot, not a prior IOKit wait."""
    entered = False
    for event in re.finditer(r"^Trace \d+: [^\[]+\[[\da-fA-F]+/([\da-fA-F]+)/", trace, re.M):
        pc = int(event[1], 16)
        if watch.get(pc) == ROOT:
            entered = True
        elif entered and watch.get(pc) == WAIT:
            block = trace[event.start():event.start()+1500].split("\nTrace ", 1)[0]
            registers = {k: int(v, 16) for k, v in re.findall(r"\b(PC|X30)\s*=\s*([0-9a-fA-F]+)", block)}
            if registers.get("PC") == pc and "X30" in registers:
                site = locate(registers["X30"] - 4)
                if site.get("symbol") == ROOT:
                    return site
    return None


def classify(observed):
    entries, samples = observed["executed"], observed["samples"]
    if observed["panic_observed"] or HALTS.intersection(entries):
        if observed.get("root_wait") and "Failed to mount root device" in (observed.get("panic_site") or {}).get("format", ""):
            return "root_mount_failed"
        return "kernel_panic"
    if [name for name in entries if name in PATH] != list(PATH) or not observed["root_wait"]:
        return "root_wait_unconfirmed"
    if any(name in entries for name in ("_mountroot", "_vfs_mountroot", "_load_init_program")):
        return "unexpected_mount_path"
    if (observed["unclassified_faults"] or observed["unreturned_faults"] or
            (observed["stop"] or {}).get("symbol") in HALTS):
        return "unexpected_fault"
    ready = [row for row in samples if all(row.get(k) is True for k in INTERFACES) and
             row.get("_armdt_platform_defaults_count") == row.get("_armdt_platform_configured") == 1 and
             row.get("_rootvp") is False and row.get("_armcpu_timer_interrupts", 0) > 0
             and row.get("_sched_tick", 0) > 0]
    if (len(ready) < 2 or ready[-1] != samples[-1] or
            ready[-1]["_sched_tick"] <= ready[0]["_sched_tick"] or
            ready[-1]["instructions"] <= ready[0]["instructions"]):
        return "insufficient_progress"
    return "waiting_for_root"


def summarize(image, trace, pc, watch, samples):
    observed = native.analyze(image, trace, pc, watch=watch, max_faults=512, exception_returns=True)
    location = native.symbolizer(image)
    observed["root_wait"] = root_wait(trace, watch, location)
    observed["samples"] = samples
    faults = observed.pop("first_faults")
    observed["fault_counts"] = dict(Counter(f.get("ESR", f["kind"]) for f in faults))
    # ESR EC=0x25 with a translation or permission fault may return to the interrupted code.
    # Keep static locations and ESR only, never the addresses of the accessed data.
    observed["unclassified_faults"] = len(faults) >= 512 or any(
        "Data Abort" not in f["kind"] or
        f.get("ESR") not in {"0x25/0x96000046", "0x25/0x96000047", "0x25/0x9600004f"} for f in faults)
    observed["unreturned_faults"] = sum(not f["retried"] for f in faults)
    observed["last_faults"] = [{k: v for k, v in f.items() if k != "FAR"} for f in faults[-4:]]
    timeline = observed["chronology"]
    first = next((i for i, row in enumerate(timeline) if row.get("entry") == ROOT), len(timeline))
    observed["faults_after_root"] = sum("exception" in row for row in timeline[first:])
    observed["outcome"] = classify(observed)
    return observed


def run(args):
    args.efi = args.bundle/"efi"
    args.firmware, args.variables = (args.aavmf/name for name in FIRMWARE)
    require(40 <= args.timeout <= 1200 and "," not in str(args.firmware.resolve()), "invalid observation settings")
    args.qemu = shutil.which(args.qemu)
    require(args.qemu, "qemu-system-aarch64")
    payload, image, trust, info = checked(args)
    fields = snapshot_fields(image)
    watch = native.checkpoints(image, EXTRA)
    require(set(PATH + (WAIT, "_panic", "_halt_all_cpus")) <= set(watch.values()), "required XNU checkpoints")
    locate = native.symbolizer(image)
    args.output.mkdir(parents=True, exist_ok=False)
    samples = []

    def progress(monitor, pc):
        position = locate(pc)
        count = monitor.command("query-replay")["icount"]
        samples.append(dict(instructions=count, position=position, **snapshot(monitor, fields)))
        return position.get("symbol") in HALTS

    with tempfile.TemporaryDirectory(prefix="madrid-isolated-") as tmp:
        work = Path(tmp)
        info.update(native.prepare(work, args.efi, payload, trust=True))
        esp = work/"esp"
        base = esp/"EFI/UniXNU/Payloads"
        (base/"kernel.macho.trustcache").write_bytes(trust)
        files = {p.relative_to(esp).as_posix() for p in esp.rglob("*") if p.is_file()}
        expected = {"EFI/BOOT/BOOTAA64.EFI", "EFI/UniXNU/unixnu.toml"} | {
            "EFI/UniXNU/Payloads/" + name for name in ("DarwinBoot.efi", "kernel.macho",
                                                       "kernel.macho.adt", "kernel.macho.trustcache")}
        require(files == expected and info["efi_sha256"] == APPLICATIONS and
                digest(base/"kernel.macho") == info["kernel_sha256"] and
                digest(base/"kernel.macho.trustcache") == info["trust_sha256"] and
                (esp/"EFI/UniXNU/unixnu.toml").read_bytes() == native.kernel_config(), "unexpected ESP inputs")
        info["virtual_layout"] = native.probe(work, 1, native.RAM, args.firmware, args.qemu)
        serial, trace, pc, reason = native.run_vm(work, args, watch, progress=progress)
    raw = serial.encode("utf8")
    (args.output/"serial.log").write_bytes(raw)
    info.update(summarize(image, trace, pc, watch, samples), end=reason, serial_sha256=sha256(raw).hexdigest(),
                handoff=native.handoff(payload, serial), qemu=subprocess.check_output(
                    [args.qemu, "--version"], text=True).splitlines()[0],
                machine=native.MACHINE, icount=native.ICOUNT, host_timeout_seconds=args.timeout,
                hardware_tested=False, root_volume_supplied=False, runtime_qualified=False, boot_passed=False)
    (args.output/"observed.json").write_text(json.dumps(info, indent=2, sort_keys=True)+"\n", encoding="utf8")
    print("V57AP", info["outcome"], len(info["executed"]), "first entries. No root disk or userland.")
    if info["outcome"] != "waiting_for_root":
        raise SystemExit("Guest stopped or the root wait could not be confirmed. See observed.json.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("bundle", "linked", "trust-cache", "aavmf", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--timeout", type=int, default=120, help="Observation deadline in host seconds")
    run(parser.parse_args())

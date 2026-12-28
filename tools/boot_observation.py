"""Verify a QEMU observation independently of the offline fileset and EFI checks."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys
import tempfile

from check_board import DEVICE, UPSTREAM
from standalone import verified_input
from verify_efi import inspect
from wiring import require

SCRIPT = DEVICE / "tests/qemu/native.py"
MISSING = "image4 interface not available @%s:%d"
HALT = "stopped_missing_image4"
EARLY = "early_window_only"
# osfmk/kern/debug.c in the pinned arm64 XNU emits this exact TRAP_DEBUGGER word.
TRAP_DEBUGGER = 0xe7ffdeff
BOOTER = "__ZN12KLDBootstrap20readBooterExtensionsEv"
PRELINK = "__ZN12KLDBootstrap23readPrelinkedExtensionsEP14mach_header_647kc_kind"
ADD = "__ZN6OSKext26addKextsFromKextCollectionEP14mach_header_64P12OSDictionaryPKc"
READERS = (ADD+"R11OSSharedPtrI6OSDataE7kc_kind", ADD+"PP6OSData7kc_kind")
# A standalone MH_EXECUTE takes the booter path. The loader itself still runs.
SOURCE_PATH = (
    "_arm_init", "_arm_vm_init", "_kernel_bootstrap", "_mac_policy_init", "_kernel_bootstrap_thread",
    "_source_corecrypto14_bootstrap", "_PE_init_iokit", "_OSlibkernInit", "__ZN6OSKext10initializeEv",
    "__ZL32bootstrapRecordStartupExtensionsv", "__ZN12KLDBootstrap21readStartupExtensionsEv",
    BOOTER, "__ZN12KLDBootstrap24loadKernelComponentKextsEv",
    "__ZN12KLDBootstrap28loadKernelExternalComponentsEv", "_source_pthread_bootstrap", "_pthread_kext_register",
    "_mac_policy_initmach", "__ZL31bootstrapLoadSecurityExtensionsv", "__ZN12KLDBootstrap22loadSecurityExtensionsEv",
    "_trust_cache_runtime_init", "_panic", "_DebuggerTrapWithState", "_halt_all_cpus")
NO_ENTRY = {
    PRELINK, *READERS, "_PE_set_kc_header",
    "__ZN6OSKext25initWithPrelinkedInfoDictEP12OSDictionaryb7kc_kind",
    "__ZN6OSKext22loadKextWithIdentifierEPKcbbhhP7OSArray", "__ZN6OSKext5startEb",
    "_img4_interface_register", "_image4_v2_interface_register", "_amfi_interface_register",
    "_amfi_core_entitlements_register", "_coretrust_interface_register", "_compression_interface_register",
    "_load_static_trust_cache", "_mac_policy_initbsd", "_bsd_init", "_IOKitBSDInit", "_StartIOKitMatching",
    "_pthread_init", "_decmpfs_init", "_kern_timeout_try_panic"}


def classification(report, watch, collection=False):
    """Cross-check two views of the first entries and all reported traps."""
    visits, faults = report["executed"], report["first_faults"]
    names = {name: hex(pc) for pc, name in watch.items()}
    timeline = report["chronology"]
    entries = [e for e in timeline if "entry" in e]
    exceptions = [e for e in timeline if "exception" in e]
    require(len(visits) == len(set(visits)) and set(visits) <= names.keys() and
            report["watched_without_entry"] == sorted(names.keys() - set(visits)) and
            len(entries) + len(exceptions) == len(timeline) and
            entries == [{"entry": name, "pc": names[name]} for name in visits] and
            exceptions == [{"exception": f["kind"], "pc": f["pc"]} for f in faults],
            "execution trace inventory")
    require(report["kernel_bootstrap_observed"] is True and
            report["panic_observed"] is ("_panic" in visits) and
            report["end"] == "deadline" and report["stop"] and
            all(name in visits for name in ("_arm_init", "_kernel_bootstrap")) and
            visits.index("_arm_init") < visits.index("_kernel_bootstrap"), "incomplete XNU observation")
    if not report["panic_observed"]:
        stopped = {"_halt_all_cpus", "_panic_spin_forever", "_DebuggerTrapWithState"}
        require(not faults and report["panic_site"] is None and report["early_execution_passed"] is True
                and not stopped.intersection(visits) and report["stop"].get("symbol") not in stopped
                and int(report["stop"]["pc"], 16) > 0,
                "unexplained early fault")
        return EARLY
    path, absent = list(SOURCE_PATH), NO_ENTRY
    if collection:
        path.insert(1, "_PE_set_kc_header")
        index = path.index(BOOTER)
        path[index:index+1] = [PRELINK, *READERS]
        absent = (NO_ENTRY - {PRELINK, *READERS, "_PE_set_kc_header"}) | {BOOTER}
        require("__Z16OSUnserializeXMLPKcPP8OSString" in visits, "no collection XML reader")
    require([n for n in visits if n in path] == path
            and absent <= set(report["watched_without_entry"]), "unexpected source-only panic sequence")
    site = report["panic_site"]
    require(report["early_execution_passed"] is False and site and site.get("format") == MISSING
            and re.fullmatch(r"_trust_cache_runtime_init\.cold\.\d+", site["caller"]["symbol"])
            and report["stop"].get("symbol") == "_halt_all_cpus", "unclassified halt")
    require(len(faults) == 1 and "[Undefined Instruction]" in faults[0]["kind"] and
            faults[0].get("symbol") == "_DebuggerTrapWithState" and
            int(faults[0]["ELR"], 16) == int(faults[0]["pc"], 16) and
            timeline.index(entries[visits.index("_DebuggerTrapWithState")]) < timeline.index(exceptions[0])
            < timeline.index(entries[visits.index("_halt_all_cpus")]), "unrelated fault or reversed trap")
    return HALT


def check_panic_call(image, call):
    word, = struct.unpack("<I", image.read(call, 4))
    displacement = ((word & 0x03ffffff) ^ 0x02000000) - 0x02000000
    require(word >> 26 == 0b100101 and "_panic" in image.symbols().get(call + displacement*4, ()),
            "unverified panic call")


def addresses(image, report, outcome):
    """Resolve the stop, fault and call site against the exact source-built image."""
    symbols = image.symbols()

    def pc(record):
        address = int(record["pc"], 16)
        offset = record["offset"]
        require(type(offset) is int and 0 <= offset <= 65536 and address % 4 == 0 and
                record["symbol"] in symbols.get(address-offset, ()) and
                image.section(address) and image.section(address) == image.section(address-offset) and
                not any(address-offset < va <= address for va in symbols), "invalid XNU symbol offset")
        return address

    if outcome == HALT:
        pc(report["stop"])
        trap = pc(report["first_faults"][0])
        require(image.read(trap, 4) == struct.pack("<I", TRAP_DEBUGGER), "unverified debugger instruction")
        call = pc(report["panic_site"]["caller"])
        check_panic_call(image, call)
        require(MISSING.encode("ascii") + b"\0" in image.data, "unverified panic diagnostic")


def audit(directory, efi, image, meta, *, payload=None, span=False, small=False, embedded=False):
    collection = payload is not None
    if payload is None:
        payload = image
    native = runpy.run_path(str(SCRIPT))
    require(sum((collection, span, small, embedded)) <= 1, "mixed ArmVirt controls")
    owned = native["FV_OWNED"] if small or embedded else native["OWNED"]
    report = json.loads((directory/"native.json").read_bytes())
    serial = (directory/"serial.log").read_bytes()
    expected = {name: inspect((efi/name).read_bytes(), application=name == "UniXNU.efi")
                for name in ("UniXNU.efi", "DarwinBoot.efi")}
    require(report["source_collection"] is collection
            and report["collection_members"] == sorted(payload.entries) == (["com.apple.kernel"] if collection else [])
            and report["kernel_sha256"] == sha256(payload.data).hexdigest()
            and (collection or report["kernel_sha256"] == meta["sha256"])
            and report["production_sha256"] == meta["fileset_input_sha256"]
            and report["efi_sha256"] == expected and report["serial_sha256"] == sha256(serial).hexdigest()
            and report["handoff"] == native["handoff"](payload, serial.decode("utf8"), span=span,
                                                        owned_mib=owned, firmware_option=embedded)
            and ("embedded" in report) == embedded,
            "wrong native test inputs")
    if span:
        require(report["exclusions_match"] is True and type(report["vm_page_excluded_pages"]) is int
                and report["vm_page_excluded_pages"] * 16384 == report["handoff"]["pre_exit"]["withheld_16k_bytes"],
                "XNU VM exclusion count")
    else:
        require("exclusions_match" not in report and "vm_page_excluded_pages" not in report, "mixed span record")
    require(all(report[k] is False for k in ("hardware_tested", "root_volume_supplied", "runtime_qualified"))
            and report["qemu"].startswith("QEMU emulator version ") and report["cpu"] == "cortex-a710"
            and report["monitor"] == "qmp-stdio" and report["machine"] == native["MACHINE"]
            and report["icount"] == native["ICOUNT"]
            and (report["variables_sha256"] is None or re.fullmatch("[0-9a-f]{64}", report["variables_sha256"]))
            and type(report["deadline_seconds"]) is int and 5 <= report["deadline_seconds"] <= 120
            and all(re.fullmatch("[0-9a-f]{64}", report[k])
                    for k in ("adt_sha256", "adt_config_sha256", "firmware_sha256")),
            "unexpected native test scope")
    layout = report["virtual_layout"]
    require(layout["smp"] == 1 and layout["psci"] is None and
            layout["memory"] == [0x40000000, native["RAM"] << 20] and
            layout["gicv3"] == [[0x8000000, 0x10000], [0x80a0000, 0xf60000]] and
            layout["virtual_timer_ppi"] == 27 and layout["pl011"] == "0x9000000" and
            re.fullmatch("[0-9a-f]{64}", layout["dtb_sha256"]), "unexpected ArmVirt FDT")
    outcome = classification(report, native["checkpoints"](image), collection)
    addresses(image, report, outcome)
    return {"outcome": outcome, "early_execution_passed": report["early_execution_passed"],
            "kernel_sha256": report["kernel_sha256"], "report_sha256": sha256((directory/"native.json").read_bytes()).hexdigest(),
            "serial_sha256": report["serial_sha256"], "executed": report["executed"],
            "watched_without_entry": report["watched_without_entry"],
            "first_faults": report["first_faults"], "panic_site": report["panic_site"], "stop": report["stop"],
            "source_only": True, "hardware_tested": False, "runtime_qualified": False}


def audit_pair(directory, efi, image, meta, xnu):
    first = audit(directory, efi, image, meta)
    generator = runpy.run_path(str(SCRIPT.with_name("source_collection.py")))
    payload, member = generator["source_input"](xnu, meta)
    other = directory/"collection"
    second = audit(other, efi, member, meta, payload=payload)
    before, after = (json.loads((folder/"native.json").read_bytes()) for folder in (directory, other))
    for key in ("qemu", "cpu", "machine", "adt_config_sha256", "firmware_sha256", "variables_sha256",
                "efi_sha256", "icount", "deadline_seconds", "production_sha256"):
        require(before[key] == after[key], "different source test environment " + key)
    require(before["adt_sha256"] != after["adt_sha256"], "guest entropy reused")
    require(first["kernel_sha256"] != second["kernel_sha256"] and first["outcome"] == second["outcome"],
            "inconsistent single-member comparison")
    if first["outcome"] == HALT:
        for key in ("symbol", "offset"):
            require(first["panic_site"]["caller"][key] == second["panic_site"]["caller"][key],
                    "different source panic callers")
    first["collection"] = second
    return first


def compare_windows(direct, span, base_config, span_config):
    """The standalone guests must differ only in window policy and per-boot state."""
    for key in ("qemu", "cpu", "machine", "firmware_sha256", "variables_sha256", "efi_sha256",
                "icount", "deadline_seconds", "production_sha256", "kernel_sha256"):
        require(direct[key] == span[key], "different window control " + key)
    require(base_config != span_config and direct["adt_config_sha256"] == base_config
            and span["adt_config_sha256"] == span_config and direct["adt_sha256"] != span["adt_sha256"],
            "unexpected window control ADT")
    require(direct["panic_site"] == span["panic_site"]
            and direct["early_execution_passed"] == span["early_execution_passed"],
            "window policy changed the source stop")


def compare_firmware(small, boot, profile, config, settings):
    """Same 256 MiB ADT and payload. Only the transport and firmware should differ."""
    for key in ("qemu", "cpu", "machine", "icount", "deadline_seconds", "production_sha256",
                "kernel_sha256", "efi_sha256", "panic_site", "early_execution_passed"):
        require(small[key] == boot[key], "different firmware control " + key)
    require(boot["adt_config_sha256"] == small["adt_config_sha256"] == config
            and small["adt_sha256"] != boot["adt_sha256"]
            and boot["firmware_sha256"] == profile["firmware_sha256"] != small["firmware_sha256"]
            and boot["variables_sha256"] is None and boot["handoff"]["boot_option"] == profile["boot_option"],
            "firmware boot inputs")
    if boot["panic_site"]:
        require(small["chronology"] == boot["chronology"] and small["first_faults"] == boot["first_faults"],
                "different pre-panic execution path")
    details = boot["embedded"]
    for key in ("modules", "firmware_sha256", "control_sha256", "edk2", "volume", "dtb_sha256"):
        require(details[key] == profile[key], "firmware build mismatch " + key)
    expected = {"efi/unixnu/unixnu.toml": sha256(settings).hexdigest(),
                "efi/unixnu/payloads/kernel.macho": boot["kernel_sha256"],
                "efi/unixnu/payloads/kernel.macho.adt": boot["adt_sha256"]}
    require(details["files"] == expected and re.fullmatch("[0-9a-f]{64}", details["packed_sha256"])
            and 24 < details["packed_bytes"] < 16 << 20, "inconsistent firmware RAM disk")


def audit_suite(directory, efi, image, meta, xnu):
    summary = audit_pair(directory, efi, image, meta, xnu)
    folder = directory/"span"
    extra = audit(folder, efi, image, meta, span=True)
    native = runpy.run_path(str(SCRIPT))
    with tempfile.TemporaryDirectory() as tmp:
        raw = native["armvirt_tree"](Path(tmp)/"check.adt")
        config = native["configuration_hash"]
        expected = native["virtual_window"].qemu_span(raw, native["OWNED"])
        direct, span = (json.loads((p/"native.json").read_bytes()) for p in (directory, folder))
        compare_windows(direct, span, config(raw), config(expected))
        small_tree = native["armvirt_tree"](Path(tmp)/"small.adt", owned=native["FV_OWNED"])
        small, boot = (json.loads((directory/name/"native.json").read_bytes()) for name in ("small", "firmware"))
        compare_windows(direct, small, config(raw), config(small_tree))
        from fvboot import audit_profile
        profile = audit_profile(efi)
        compare_firmware(small, boot, profile, config(small_tree), native["kernel_config"](embedded=True))
        collection = json.loads((directory/"collection/native.json").read_bytes())
        require(len({v["adt_sha256"] for v in (direct, span, small, boot, collection)}) == 5,
                "duplicate guest entropy")
    extra.update(vm_page_excluded_pages=span["vm_page_excluded_pages"],
                 pre_exit=span["handoff"]["pre_exit"], exclusions_match=True)
    summary["span"] = extra
    summary["small"] = audit(directory/"small", efi, image, meta, small=True)
    summary["firmware"] = audit(directory/"firmware", efi, image, meta, embedded=True)
    summary["firmware"].update(boot_option=profile["boot_option"], handoff=boot["handoff"],
                               embedded=boot["embedded"])
    return summary


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("standalone", "xnu", "efi", "observation"):
        cli.add_argument("--" + name, required=True, type=Path)
    cli.add_argument("--record", action="store_true", help="Run the isolated source kernel before verifying")
    cli.add_argument("--firmware-dir", type=Path, help="Same-commit ArmVirt boot fixture")
    cli.add_argument("--dtb", type=Path, help="Same-commit Madrid DTB for the reservation fixture")
    cli.add_argument("--compressor-dir", type=Path, help="Path to the pinned EDK2 C tools")
    args = cli.parse_args()
    image, meta = verified_input(args.standalone, args.xnu)
    if args.record:
        require(args.firmware_dir and args.dtb and args.compressor_dir, "source boot option requires exact inputs")
        require(not args.observation.exists(), "fresh diagnostic directory required")
        finder = runpy.run_path(str(UPSTREAM / "package/Scripts/qemu-run.py"))["find_firmware"]
        firmware, variables = finder(None)
        cmd = [sys.executable, SCRIPT, "--standalone", args.standalone, "--efi", args.efi,
               "--firmware", firmware, "--output", args.observation, "--timeout", "90"]
        # native.py always exits unsuccessfully for a panic. Only a complete,
        # independently classified measurement can enter an offline archive.
        exits = []
        for name in ("", "collection", "span", "small", "firmware"):
            folder = args.observation/name
            run = cmd.copy()
            run[run.index("--output")+1] = folder
            if name == "firmware":
                run[run.index("--firmware")+1] = args.firmware_dir/"QEMU_BOOT.fd"
                run += ["--firmware-dtb", args.dtb, "--compressor-dir", args.compressor_dir]
            elif variables:
                run += ["--variables", variables]
            if name == "collection":
                run += ["--source-collection", args.xnu]
            elif name == "span":
                run.append("--span")
            elif name == "small":
                run.append("--small-window")
            code = subprocess.run(run, timeout=180, check=False).returncode
            require(code in (0, 1) and (folder/"native.json").is_file() and (folder/"serial.log").is_file(),
                    f"QEMU observation failed before producing evidence (exit {code})")
            exits.append(code)
    summary = audit_suite(args.observation, args.efi, image, meta, args.xnu)
    stopped = summary["outcome"] == HALT
    if args.record:
        require(exits == [int(stopped)] * 5, "native exit status contradicts observation")
    if stopped:
        print("::warning title=Source-only XNU did not boot::Both loader paths ran. The single-member "
              "collection read its empty extension list. All five guests stopped at trust_cache_runtime_init "
              "without an Image4 registration, before static trust cache loading and BSD.")
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()

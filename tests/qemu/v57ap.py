"""Local V57AP boot with private disk views or a persistent Data volume, no passthrough."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

import native
import peripherals
import boot_events
import block_events
import cow_media
import dodge_media
import init_trace
import media_audit
import volumes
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
COUNTERS = {"_armdt_platform_configured": 4, "_armdt_platform_defaults_count": 4, "_rootvp": 8, "_rootvnode": 8,
            "_armdt_platform_bus_count": 4, "_armdt_platform_device_count": 4,
            "_sched_tick": 4, "_armcpu_timer_interrupts": 8, "_page_size": 8, "_page_shift": 4,
            "_PAGE_SHIFT_CONST": 4, "_kernel_task": 8}
DRIVER = {name: 4 for name in ("_madrid_qemu_storage_stage", "_madrid_qemu_storage_nubs",
          "_madrid_qemu_storage_disks", "_madrid_qemu_storage_error", "_native_virtio_ready",
          "_native_virtio_read_requests", "_native_virtio_read_failures",
          "_madrid_qemu_write_requests", "_madrid_qemu_write_failures")}
LUN_STAGE = "_madrid_qemu_lun_stage"
SYSTEMOS_STAGE = "_madrid_qemu_systemos_stage"
LUN_PATH = ("_madrid_qemu_capture", "_madrid_qemu_publish", "_madrid_scsi_open", "_madrid_root_open",
            "_madrid_roots_open", "_madrid_qemu_wait_systemos", "_madrid_root_read")
WAIT = "__ZN9IOService14waitForServiceEP12OSDictionaryP13mach_timespec"
ROOT = "_IOFindBSDRoot"
STORAGE = "com.apple.iokit.IOStorageFamily"
PUBLICATION = ("_bdevsw_add", "_devfs_make_node", "_devfs_remove", "_vfs_fsadd", "_vfs_rootmountalloc")
MODULES = boot_extensions.SECURITY | {STORAGE, boot_extensions.APFS, boot_extensions.DECMPFS}
IO_FRAMEWORKS = {STORAGE, "com.apple.iokit.IOHIDFamily", "com.apple.iokit.IOGPUFamily", "com.apple.iokit.IOSurface"}
EXTRA = ("_ml_unsafe_kernel_text_init", "_ml_unsafe_kernel_text", "_sdt_init", "_fbt_init",
         "_mac_policy_register", "_panic_with_thread_kernel_state", "_panic_trap_to_debugger",
         "_load_init_program", "_vfs_mountroot", WAIT, "_bsdinit_task", "_set_rootvnode",
         "_load_init_program_at_path", "_exec_activate_image", "_bsd_autoconf",
         "_madrid_qemu_storage_start", "_native_virtio_read_checkpoint")
PATH = ("_arm_init", "_PE_set_kc_header", "_kernel_bootstrap", "_kernel_bootstrap_thread",
        "__ZN12KLDBootstrap23readPrelinkedExtensionsEP14mach_header_647kc_kind",
        "__ZN6OSKext25initWithPrelinkedInfoDictEP12OSDictionaryb7kc_kind",
        "__ZN12KLDBootstrap22loadSecurityExtensionsEv",
        "_coretrust_interface_register", "_img4_interface_register", "_image4_v2_interface_register",
        "_amfi_interface_register", "_trust_cache_runtime_init", "_load_static_trust_cache",
        "_StartIOKitMatching", "_bsd_init", "_sdt_init", "_ml_unsafe_kernel_text",
        "_fbt_init", "_IOKitBSDInit", ROOT)
HALTS = {"_panic", "_halt_all_cpus", "_DebuggerTrapWithState", "_panic_spin_forever", "_DebuggerXCall",
         "_panic_with_thread_kernel_state", "_panic_trap_to_debugger"}


def storage_matches(rows):
    """Check the original V57AP whole-disk and BSD client matches before running."""
    apfs = boot_extensions.APFS
    for name, match, cls, provider, field, value in (
            (STORAGE, "IOBlockStorageDriver", "IOBlockStorageDriver", "IOBlockStorageDevice",
             "IOPropertyMatch", {"device-type": "Generic"}),
            (STORAGE, "IOMediaBSDClient", "IOMediaBSDClient", "IOMedia", "IOResourceMatch", "IOBSD"),
            (apfs, "AppleAPFSContainerSchemeWholeDisk", "AppleAPFSContainerScheme", "IOMedia",
             "IOPropertyMatch", [{"Whole": True}]),
            (apfs, "AppleAPFSMediaBSDClient", "AppleAPFSMediaBSDClient", "AppleAPFSMedia", "IOResourceMatch", "IOBSD"),
            (apfs, "AppleAPFSVolumeBSDClient", "AppleAPFSVolumeBSDClient", "AppleAPFSVolume", "IOResourceMatch", "IOBSD")):
        item = rows[name]["IOKitPersonalities"].get(match, {})
        require(rows[name]["OSBundleRequired"] == "Local-Root" and item.get("IOClass") == cls and
                item.get("CFBundleIdentifier") == item.get("IOPersonalityPublisher") == name and
                item.get("IOProviderClass") == provider and item.get(field) == value, "storage match " + match)


def data_imports(payload, kernel, fixups):
    """Read the final pointer targets from the linked images, independently of the mapping report."""
    names = {name: address for address, group in kernel.symbols().items() for name in group}
    checks = {}
    for name in sorted(IO_FRAMEWORKS | {boot_extensions.APFS}):
        image = Image(payload.data, payload.entries[name][1])
        targets = Counter(fixups[slot][0] for sec in image.sections
                          if sec["name"] in ("__got", "__auth_got", "__auth_ptr")
                          for slot in range(sec["va"], sec["va"]+sec["size"], 8) if slot in fixups)
        symbols = ["_kernel_task", "_PAGE_SHIFT_CONST"]
        if name == boot_extensions.APFS:
            symbols.extend(["_rootdev", "_rootvp"])
        require(all(targets[names[symbol]] == 1 for symbol in symbols), "root data imports " + name)
        checks[name] = symbols
    return checks


def module_starts(payload, rows, fixups):
    """Use the linked kmod_info_t and entry fixup. Some kmod names are placeholders."""
    storage_matches(rows)
    entries = {}
    for name in sorted(MODULES):
        info = rows[name]["_PrelinkKmodInfo"] & boot_extensions.MASK
        image = Image(payload.data, payload.entries[name][1])
        slot = info + boot_extensions.KMOD_START
        area = image.section(info)
        require(area and area["segment"] == "__DATA" and area == image.section(slot+7)
                and slot in fixups, "invalid kmod slot " + name)
        address = fixups[slot][0]
        section = image.section(address)
        require(address not in entries and section and section["segment"] == "__TEXT_EXEC" and
                section["name"] == "__text" and address in image.function_starts(), "invalid kmod start " + name)
        entries[address] = "kmod."+name
    return entries


def checked(args):
    """Require two matching prelink reports and the untouched OS-specific trust input."""
    build = json.loads((args.bundle/"build.json").read_bytes())
    require(build["repository"] == "Logic-Studio/UniXNU-madrid" and re.fullmatch("[0-9a-f]{40}", build["revision"]),
            "unexpected offline package")
    xnu = args.bundle/"xnu"
    data = report(xnu, "prelink")
    development, reference = products_at(xnu)
    mapping(data, digest(development), digest(reference), True)
    volume = report(xnu, "fileset-volume")
    require(data["sha256"] == volume["kernel_sha256"], "device fileset volume mismatch")
    if args.virtio_kernel:
        from virtio_relink import verify
        data = verify(xnu, args.virtio_kernel, args.linked)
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
    kernel_id, trust_id = sha256(raw).hexdigest(), sha256(trust).hexdigest()
    require(data["inputs"]["kernelcache_sha256"] == SPEC["kernelcache_sha256"] and
            kernel_id == data["sha256"] == local["candidate_sha256"] and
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
    if args.armvirt:
        import fvboot
        witness = fvboot.audit_profile(args.efi)
        firmware = {"QEMU_BOOT.fd": witness["firmware_sha256"]}
    else:
        firmware = FIRMWARE
    for name, expected in firmware.items():
        path = (args.armvirt or args.aavmf)/name
        require(path.is_file() and not path.is_symlink() and path.stat().st_size == 64 << 20
                and digest(path) == expected, "firmware " + name)
    for name, expected in APPLICATIONS.items():
        require(inspect((args.efi/name).read_bytes(), application=name == "UniXNU.efi") == expected, "EFI " + name)
    fixups = payload.fixups()
    info = dict(revision=build["revision"], kernel_sha256=kernel_id, trust_sha256=trust_id,
                profile=PROFILE, firmware=firmware, components=len(rows), data_imports=data_imports(payload, kernel, fixups))
    return payload, kernel, trust, module_starts(payload, rows, fixups), info


def snapshot_fields(image, *, virtio=False, luns=False):
    addresses = {name: pc for pc, names in image.symbols().items() for name in names}
    require((LUN_STAGE in addresses) == (virtio and luns), "wrong kernel for selected disk layout")
    extra = dict(DRIVER) if virtio else {}
    if virtio:
        io = {f"_madrid_qemu_io_{k}": 4 for k in peripherals.COUNTERS}
        require(io.keys() <= addresses.keys(), "missing QEMU peripheral counters")
        extra.update(io)
    if luns and virtio:
        extra[LUN_STAGE] = 4
        extra[SYSTEMOS_STAGE] = 4
    fields = {}
    for name, size in {**dict.fromkeys(INTERFACES, 8), **COUNTERS, **extra}.items():
        pc = addresses[name]
        section = image.section(pc)
        const = name in (*INTERFACES, "_kernel_task", "_PAGE_SHIFT_CONST")
        kind = ("__DATA_CONST", "__const") if const else ("__DATA", "__common")
        allowed = {kind} | ({("__DATA", "__bss"), ("__DATA", "__data")} if name in extra else set())
        require(pc % size == 0 and section and (section["segment"], section["name"]) in allowed and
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
            result[name] = bool(value) if name in (*INTERFACES, "_rootvp", "_rootvnode", "_kernel_task") else value
    return result


def runtime_pages(sample):
    return (sample.get("_kernel_task") is True and sample.get("_page_size") == 16384 and
            sample.get("_page_shift") == sample.get("_PAGE_SHIFT_CONST") == 14)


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


def root_returns(image):
    """Locate the separate root discovery, mount and authentication returns in the source kernel."""
    names = {n: pc for pc, group in image.symbols().items() for n in group}
    start = names["_bsd_init"]
    end = min(pc for pc in image.function_starts() if pc > start)
    targets = {names[ROOT]: "findroot", names["_vfs_mountroot"]: "mountroot", names["_VNOP_IOCTL"]: "rootauth"}
    hits = {}
    for pc in range(start, end, 4):
        inst, = struct.unpack("<I", image.read(pc, 4))
        if inst >> 26 != 0x25:
            continue
        target = pc + (((inst & 0x3ffffff) ^ 0x2000000) - 0x2000000)*4
        if target not in targets:
            continue
        key = targets[target]
        # Only the explicit FSIOC_KERNEL_ROOTAUTH request carries 0x80046833 in w1.
        if key == "rootauth" and (pc < start+20 or image.read(pc-20, 8) != bytes.fromhex("61068d528100b072")):
            continue
        require(key not in hits and pc+4 < end, "ambiguous bsd_init call site " + key)
        hits[key] = pc+4
    require(list(hits) == ["findroot", "mountroot", "rootauth"], "unexpected V57AP bsd_init root calls")
    return hits


def publication_calls(trace, watch, ranges):
    """Count calls from measured executable ranges, without recording device numbers, names or registers."""
    points = {pc: name for pc, name in watch.items() if name in PUBLICATION}
    require(set(points.values()) == set(PUBLICATION), "missing publication checkpoints")
    counts = {name: Counter() for name in ranges}
    devices = {name: (set(), set()) for name in ranges}
    for event in re.finditer(r"^Trace \d+: [^\[\n]+\[[\da-fA-F]+/([\da-fA-F]+)/", trace, re.M):
        address = int(event[1], 16)
        if address not in points:
            continue
        block = trace[event.start():event.start()+1500].split("\nTrace ", 1)[0]
        registers = {k: int(v, 16) for k, v in re.findall(r"\b(PC|X0?[01]|X30)\s*=\s*([0-9a-fA-F]+)", block)}
        site = registers.get("X30", 0)-4
        if site < 0 or site % 4 or registers.get("PC") != address:
            continue
        for name, (start, end) in ranges.items():
            if not start <= site < end:
                continue
            symbol = points[address]
            counts[name][symbol] += 1
            if symbol == "_devfs_make_node":
                dev = registers.get("X00", registers.get("X0"))
                kind = registers.get("X01", registers.get("X1"))
                if dev is not None and kind in (0, 1):  # DEVFS_CHAR, DEVFS_BLOCK
                    devices[name][kind].add(dev & 0xffffffff)
    return {name: dict(calls=dict(counts[name]), char_requests=len(char), block_requests=len(block),
                       paired_requests=len(char & block)) for name, (char, block) in devices.items()}


def storage_sections(payload):
    ranges = {}
    for name in (STORAGE, boot_extensions.APFS):
        module = Image(payload.data, payload.entries[name][1])
        code, = (s for s in module.sections if (s["segment"], s["name"]) == ("__TEXT_EXEC", "__text"))
        low, high = code["va"], code["va"]+code["size"]
        require(low < high and not (low | high) & 3 and
                all(end <= low or high <= start for start, end in ranges.values()), "storage text ranges")
        ranges[name] = (low, high)
    return ranges


def root_results(trace, address):
    """Keep the order of retries. A missing register dump cannot imply success."""
    results = []
    pattern = r"^Trace \d+: [^\[\n]+\[[\da-fA-F]+/0*" + f"{address:x}" + "/"
    for event in re.finditer(pattern, trace, re.M | re.I):
        block = trace[event.start():event.start()+1500].split("\nTrace ", 1)[0]
        values = {k: int(v, 16) for k, v in re.findall(r"\b(PC|X0?0)\s*=\s*([0-9a-fA-F]+)", block)}
        if values.get("PC") == address and ("X00" in values or "X0" in values):
            results.append(values.get("X00", values.get("X0")) & 0xffffffff)
        else:
            results.append(None)
    return results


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


def disk_outcome(info):
    """Report the last demonstrable mount milestone. Firmware reads alone cannot qualify guest I/O."""
    entries, final = info["executed"], info["samples"][-1]
    errno = info["rootauth_errno"]
    if errno is not None and errno != 0:
        return "root_authentication_rejected"
    if info["panic_observed"] or HALTS.intersection(entries):
        return info["outcome"]
    if info["unclassified_faults"] or info["unreturned_faults"]:
        return "unexpected_fault"
    if not info["virtio_kernel"]:
        return "no_transport_control" if info["outcome"] == "waiting_for_root" else info["outcome"]
    if info.get("synthetic_gpt") and (final.get(LUN_STAGE) != 5 or not set(LUN_PATH[:-1]) <= set(entries)):
        return "virtual_lun_setup_incomplete"
    if info.get("synthetic_gpt") and final.get(SYSTEMOS_STAGE) != 4 and "_vfs_mountroot" not in entries:
        return "systemos_media_unconfirmed"
    if (not all(final.get(name) is True for name in INTERFACES) or
            "_madrid_qemu_storage_start" not in entries or final.get("_madrid_qemu_storage_stage") != 7 or
            final.get("_madrid_qemu_storage_error") != 0):
        return "storage_setup_incomplete"
    expected = 3 if "dodge_data" in info else 2
    if (final.get("_madrid_qemu_storage_nubs") != 32 or final.get("_madrid_qemu_storage_disks") != expected or
            len(info["after_boot"]) != expected or
            final.get("_native_virtio_ready") != 1 or final.get("_native_virtio_read_requests", 0) < expected or
            final.get("_native_virtio_read_failures") != 0 or final.get("_madrid_qemu_write_failures", 0) != 0 or
            "_native_virtio_read_checkpoint" not in entries or
            not all(r["rd_bytes"] > 0 for r in info["after_boot"].values())):
        return "transport_incomplete"
    if "_vfs_mountroot" not in entries:
        if info.get("findroot_return") == 0:
            return "root_device_selected"
        return "transport_ready_waiting_for_root" if info["root_wait"] else "transport_ready"
    if info.get("mountroot_errno") not in (None, 0):
        return "root_mount_failed"
    if info.get("findroot_return") != 0 or info.get("mountroot_errno") is None:
        return "mount_started"
    if not final.get("_rootvnode"):
        return "root_mounted"
    if errno is None:
        return "root_vnode_set"
    init = info.get("init_program", {})
    if init.get("release_exec"):
        return "launchd_el0_svc" if init["el0_svc"] else "launchd_exec_succeeded"
    if "_load_init_program" in entries:
        return "init_load_attempted"
    return "root_authentication_passed"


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


def compare_firmware(bundled, companion):
    """Keep the kernel, DTB, EL1 guest and all three EFI executables fixed across firmware builds."""
    import fvboot
    baseline = fvboot.audit_profile(bundled)
    candidate = fvboot.audit_profile(companion)
    for name in ("guest_sha256", "dtb_sha256"):
        require(baseline[name] == candidate[name], "different ArmVirt witness " + name)
    for name in (*APPLICATIONS, fvboot.DRIVER):
        require(digest(bundled/name) == digest(companion/name), "different ArmVirt EFI " + name)
    return dict(bundle_firmware_sha256=baseline["firmware_sha256"],
                witness_sha256=digest(companion/"fv/firmware.json"),
                efi_record_sha256=digest(companion/"uefi-test.json"),
                fixed_efi_and_dtb=True)


def run(args):
    dodge = dodge_media.selected(args)
    cpus = getattr(args, "cpus", 1)
    tick = getattr(args, "tick", 1)
    panel = getattr(args, "peripherals", False)
    network = getattr(args, "isolated_net", False)
    display = getattr(args, "display", "none")
    require(cpus in peripherals.CPU_COUNTS and (panel or (display == "none" and not network)),
            "use --peripherals for SDL or an isolated network")
    require(not panel or (args.armvirt and args.virtio_kernel and args.os_image and args.systemos_image),
            "peripherals require the complete ArmVirt storage configuration")
    args.efi = args.bundle/"efi"
    embedded = args.armvirt is not None
    require(embedded == bool(args.compressor_dir), "the firmware boot option requires its compressor directory")
    companion = getattr(args, "armvirt_efi", None)
    if companion is not None:
        require(embedded, "ArmVirt EFI witness requires an embedded boot")
        control = compare_firmware(args.efi, companion)
        args.efi = companion
    owned = native.FV_OWNED if embedded else native.OWNED
    if embedded:
        args.firmware = args.armvirt/"QEMU_BOOT.fd"
        args.firmware_dtb = args.bundle/"x86/madrid.dtb"
    else:
        args.firmware, args.variables = (args.aavmf/name for name in FIRMWARE)
    require(40 <= args.timeout <= 1200 and "," not in str(args.firmware.resolve()), "invalid observation settings")
    args.qemu = shutil.which(args.qemu)
    require(args.qemu, "qemu-system-aarch64")
    payload, image, trust, modules, info = checked(args)
    if companion is not None:
        info["firmware_control"] = control
    attached = args.os_image is not None or args.systemos_image is not None
    luns = getattr(args, "virtual_luns", False)
    require(not luns or (attached and embedded), "whole LUNs require both originals and the ESP-free firmware")
    require(not args.virtio_kernel or attached, "storage variant requires both original volumes")
    restore = getattr(args, "restore_ipsw", None)
    require(not (args.init_archiver or restore) or attached, "restore inspection requires the APFS pair")
    libraries = getattr(args, "init_libraries", False)
    require(not libraries or args.init_archiver, "--init-libraries needs --init-archiver")
    info["virtio_kernel"] = bool(args.virtio_kernel)
    info["synthetic_gpt"] = luns
    writable = attached and not args.read_only
    records, disks, views = {}, [], None
    info["writable_disks"] = writable
    if attached:
        files_pair = args.os_image, args.systemos_image
        if restore:
            records, layout = media_audit.manifest(restore, files_pair)
            info["restore_archive_sha256"] = OS["ipsw"]["archive_sha256"]
        else:
            records = volumes.verify_pair(*files_pair)
            layout = {key: media_audit.active(path, records[key])
                      for key, path in zip(block_events.ROOTS, files_pair, strict=True)}
        info["volumes"] = records
        info["apfs_layout"] = layout
    fields = snapshot_fields(image, virtio=info["virtio_kernel"], luns=luns)
    if cpus > 1:
        fields.update(peripherals.cpu_fields(image, cpus))
    clients = LUN_PATH if luns and info["virtio_kernel"] else ()
    watch = native.checkpoints(image, EXTRA + (PUBLICATION + init_trace.EXTRA + ("_VNOP_IOCTL",) if attached else ())
                               + clients)
    if cpus > 1:
        for address, names in image.symbols().items():
            for name in ("_lck_ticket_timeout_panic", "_hw_spin_timeout_panic"):
                if name in names:
                    watch.setdefault(address, name)
    require(set(clients) <= set(watch.values()), "missing Madrid LUN checkpoints")
    require(not modules.keys() & watch.keys(), "extension and kernel entries overlap")
    watch.update(modules)
    require(("_madrid_qemu_storage_start" in watch.values()) == info["virtio_kernel"],
            "mismatched QEMU storage link")
    if attached:
        returns = root_returns(image)
        init_returns = init_trace.sites(image)
        require(not set(init_returns) & watch.keys(), "overlapping init checkpoints")
        watch.update(init_returns)
        init_slot, = (pc for pc, group in image.symbols().items() if "_initproc" in group)
        require(image.section(init_slot)["segment"] == "__DATA" and
                image.section(init_slot+7) == image.section(init_slot), "unexpected initproc slot")
        require(not set(returns.values()) & watch.keys(), "duplicate root checkpoints")
        watch.update({pc: "bsd_init."+name+"_return" for name, pc in returns.items()})
        log_pointer, = (pc for pc, group in image.symbols().items() if "_msgbufp" in group)
        require(image.section(log_pointer)["name"] == "__data" and
                image.section(log_pointer+7) == image.section(log_pointer), "unexpected log pointer")
    require(set(PATH + (WAIT, "_panic", "_halt_all_cpus")) <= set(watch.values()), "required XNU checkpoints")
    locate = native.symbolizer(image)
    args.output.mkdir(parents=True, exist_ok=False)
    if dodge:
        overlays = getattr(args, "dodge_system_overlays", False)
        views = dodge_media.Disks(args.output/"disks", files_pair, records, args.dodge_seed, args.dodge_store,
                                  overlay_qemu=args.qemu if overlays else None)
        disks = views.drives()
    elif writable:
        views = cow_media.Disks(args.output/"disks", args.qemu, files_pair, records, luns=luns)
        disks = views.drives()
        if luns:
            capacities = views.sizes
            info["virtual_luns"] = dict(bytes=capacities, header_sha256=views.header)
    elif luns:
        import ufs_media
        import virtio_read
        disks = virtio_read.lun_drives()
    elif attached:
        disks = volumes.drives(*files_pair)
    if attached:
        disks.extend(block_events.OPTIONS)
    if panel:
        disks.extend(peripherals.devices(network))
    samples = []

    def initial(monitor):
        if panel:
            info["peripherals"] = peripherals.inventory(monitor, cpus, network)
        if views:
            info["before_boot"] = views.inspect(monitor, firmware=args.firmware,
                                                variables=None if embedded else work/"variables.fd")
        else:
            info["before_boot"] = (ufs_media.inspect(monitor, files_pair, capacities, firmware=args.firmware)
                                   if luns else volumes.inspect(monitor, records))
        require(not any(any(row.values()) for row in info["before_boot"].values()), "I/O before guest start")

    def pump(monitor):
        if not peripherals.input_ready(monitor):
            return False
        peripherals.exercise_input(monitor)
        info["peripherals"]["input_injected"] = True
        return True

    def progress(monitor, pc):
        position = locate(pc)
        count = monitor.command("query-replay")["icount"]
        samples.append(dict(instructions=count, position=position, **snapshot(monitor, fields)))
        if cpus > 1:
            samples[-1]["cores"] = peripherals.cpu_positions(monitor, cpus, locate)
        if attached:
            samples[-1]["disks"] = (views.statistics(monitor) if dodge else
                                    volumes.statistics(monitor, capacities if luns else records, writable=writable))
        return position.get("symbol") in HALTS

    initproc = None

    def stopped(monitor):
        nonlocal initproc
        if panel:
            hardware = info["peripherals"]
            hardware["queues"] = peripherals.queue_status(monitor)
            hardware["screen"] = peripherals.capture(monitor, args.output/"firmware.ppm")
            hardware["guest_io"] = peripherals.guest_io(monitor, samples[-1], network, args.output)
        initproc = read_scalar(monitor, init_slot, 8)
        info["boot_markers"] = boot_events.collect(monitor, log_pointer)
        info["live_handoff"] = boot_events.live_handoff(monitor, image, adt["/device-tree/chosen"]["root-matching"])
        if views:
            require(samples[-1]["disks"] == views.inspect(monitor, firmware=args.firmware,
                    variables=None if embedded else work/"variables.fd"), "changed final disks")

    with tempfile.TemporaryDirectory(prefix="madrid-isolated-") as tmp:
        work = Path(tmp)
        if luns and not views:
            header, size = ufs_media.root_header(records)
            capacities = ufs_media.compose(work, files_pair, header, size)
            info["virtual_luns"] = dict(bytes=capacities, header_sha256=sha256(header).hexdigest())
        if attached:
            boot = ["-drive", f"if=pflash,format=raw,readonly=on,file={args.firmware.resolve()}", *disks]
            blob = native.dump_virt(work, cpus, native.RAM, args.firmware, args.qemu, boot)
        info.update(native.prepare(work, args.efi, payload, cpus=cpus, owned=owned, trust=True,
                                   sgi=cpus > 1, volumes=OS if attached else None))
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
                (esp/"EFI/UniXNU/unixnu.toml").read_bytes() == native.kernel_config(sgi=cpus > 1), "unexpected ESP inputs")
        adt = native.adt_nodes((base/"kernel.macho.adt").read_bytes())
        bus = "/device-tree/arm-io"
        require(adt[bus].get("device_type") == b"qemu-virt\0", "QEMU transport parent")
        info["declared_bus_devices"] = sum(key.startswith(bus+"/") and key.count("/") == 3 for key in adt)
        if embedded:
            import fvboot
            boot, crc = fvboot.source_disk(work, args, info, fileset=True, sgi=cpus > 1)
            boot.extend(disks)
            native.dump_virt(work, cpus, native.RAM, args.firmware, args.qemu, boot)
            fvboot.source_tree(work, args.firmware_dtb, crc)
            blob = (work/"virt.dtb").read_bytes()
            boot += ["-dtb", "virt.dtb"]
        if attached or embedded:
            info["virtual_layout"] = native.virtual_layout(blob, adt, cpus)
            if attached:
                info["virtual_layout"].update(volumes.check_tree(blob, adt))
        else:
            info["virtual_layout"] = native.probe(work, cpus, native.RAM, args.firmware, args.qemu)
        if cpus > 1:
            # No guest-facing device or topology change. Only the running
            # VM needs this timer, not the two dumpdtb invocations.
            (boot if embedded else disks).extend(peripherals.scheduling_clock())
            info["tcg_virtual_timer_us"] = peripherals.SLICE_US
        try:
            callbacks = dict(cpus=cpus, tick=tick, display=display, progress=progress, pump=pump if panel else None,
                             initial=initial if attached else None, sample=stopped if attached else None)
            if embedded:
                serial, trace, pc, reason = native.observe(work, args.qemu, boot, watch, args.timeout, **callbacks)
            else:
                serial, trace, pc, reason = native.run_vm(work, args, watch, disks=disks, **callbacks)
        finally:
            if attached:
                require(volumes.verify_pair(args.os_image, args.systemos_image) == records, "guest changed original media")
                info["volumes_rechecked"] = True
                system_views = views.system if dodge else views
                if system_views is not None:
                    info["overlays"] = system_views.check()
    if dodge:
        info["dodge_data"] = views.finish()
    if attached:
        info["after_boot"] = samples[-1]["disks"]
        entry, = (pc for pc, label in watch.items() if label == "_arm_init")
        trace_records = media_audit.trace_inputs(views.records if dodge else records, layout)
        info["block_reads"] = block_events.collect(trace, trace_records, info["after_boot"], entry=entry,
                                                   capacities=capacities if luns else None, esp=not embedded)
        if dodge:
            reads = info["block_reads"]
            last = samples[-1]
            info["dodge_data"]["guest_read_all_three"] = bool(
                reads and last.get("_madrid_qemu_storage_disks") == 3 and
                last.get("_madrid_qemu_storage_error") == last.get("_native_virtio_read_failures") == 0 and
                all(reads["queues"][name]["guest"]["requests"] > 0 for name in trace_records))
        info["root_io"] = block_events.root_io(trace, watch, info["block_reads"])
        events = {name: root_results(trace, pc) for name, pc in returns.items()}
        info["root_returns"] = events
        info["init_program"] = init_trace.observe(image, trace, watch, initproc)
        info["findroot_return"] = events["findroot"][-1] if events["findroot"] else None
        info["mountroot_errno"] = events["mountroot"][-1] if events["mountroot"] else None
        info["rootauth_errno"] = events["rootauth"][0] if len(events["rootauth"]) == 1 else None
        info["publication_requests"] = publication_calls(trace, watch, storage_sections(payload))
    if panel:
        hardware = info["peripherals"]
        hardware["video"] = peripherals.video(serial, hardware["screen"])
        print("DarwinBoot GOP", hardware["video"])
    if cpus > 1:
        info["cpu_timeout"] = peripherals.timeout_site(trace, watch, locate)
        info["secondary_cpus_ready"] = peripherals.secondary_ready(samples[-1], cpus)
        info["secondary_irqs_seen"] = [
            core for core in range(1, cpus)
            if any(samples[-1].get(f"_armcpu_core_{kind}_{core}", 0) for kind in ("timer", "sgi"))]
        # A secondary that took an SGI may have no timer work before mountroot.
        info["core_timer_irqs_seen"] = [
            core for core in range(cpus) if samples[-1].get(f"_armcpu_core_timer_{core}", 0) > 0]
        print("ArmCpu running", samples[-1].get("_armcpu_smp_running"), "/", cpus - 1,
              "secondary CPUs with IRQs", info["secondary_irqs_seen"])
    raw = serial.encode("utf8")
    (args.output/"serial.log").write_bytes(raw)
    info.update(summarize(image, trace, pc, watch, samples), end=reason, serial_sha256=sha256(raw).hexdigest(),
                handoff=native.handoff(payload, serial, owned_mib=owned, firmware_option=embedded, sgi=cpus > 1),
                qemu=subprocess.check_output(
                    [args.qemu, "--version"], text=True).splitlines()[0],
                machine=native.MACHINE, icount=native.CLOCKS[tick], host_timeout_seconds=args.timeout,
                hardware_tested=False, root_volume_supplied=attached, runtime_qualified=False, boot_passed=False)
    info["module_entries"] = [v.removeprefix("kmod.") for v in info["executed"] if v.startswith("kmod.")]
    info["runtime_pages_valid"] = runtime_pages(samples[-1])
    info["bus_publication_complete"] = (samples[-1].get("_armdt_platform_bus_count") == 1 and
                                        samples[-1].get("_armdt_platform_device_count") ==
                                        info["declared_bus_devices"] > 0)
    if attached:
        info["outcome"] = disk_outcome(info)
    (args.output/"observed.json").write_text(json.dumps(info, indent=2, sort_keys=True)+"\n", encoding="utf8")
    print("V57AP", info["outcome"], len(info["executed"]), "first entries. APFS pair attached:", attached)
    if attached and info["rootauth_errno"] is not None:
        status = info["rootauth_errno"]
        print("FSIOC_KERNEL_ROOTAUTH", status, "(EAUTH)" if status == 80 else "")
        if luns and info["virtio_kernel"]:
            print("SystemOS UUID matched beneath its Madrid window:", samples[-1].get(SYSTEMOS_STAGE) == 4)
        for name in boot_events.MOUNT_WORDS:
            if (info["boot_markers"] or {}).get(name):
                print("APFS", name)
    if args.init_archiver:
        import launch_media
        inputs = launch_media.inspect(args.init_archiver, files_pair, trust, libraries=libraries)
        inputs.update(volumes=records, trust_sha256=info["trust_sha256"])
        (args.output/"init-files.json").write_text(json.dumps(inputs, indent=2, sort_keys=True)+"\n", encoding="utf8")
    if panel and not info["peripherals"]["guest_io"]["complete"]:
        raise SystemExit("Incomplete XNU peripheral I/O. See observed.json.")
    if cpus > 1 and not info["secondary_cpus_ready"]:
        raise SystemExit("ArmCpu did not confirm every secondary. See observed.json.")
    if panel and not info["peripherals"]["video"]["handoff"]:
        raise SystemExit("GOP handoff unconfirmed. See observed.json.")
    if not info["runtime_pages_valid"]:
        raise SystemExit("No confirmed 16 KiB kernel task. See observed.json.")
    if not info["bus_publication_complete"]:
        raise SystemExit("ArmDTPlatform did not publish every declared bus child. See observed.json.")
    if info["outcome"] not in {"waiting_for_root", "no_transport_control", "init_load_attempted",
                               "root_authentication_passed", "launchd_exec_succeeded", "launchd_el0_svc"}:
        raise SystemExit("Observation ended without reaching the expected milestone. See observed.json.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("bundle", "linked", "trust-cache", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    firmware = parser.add_mutually_exclusive_group(required=True)
    firmware.add_argument("--aavmf", type=Path, help="Directory containing the pinned AAVMF pair")
    firmware.add_argument("--armvirt", type=Path, help="Matched madrid-qemu-armvirt directory for FV boot")
    parser.add_argument("--compressor-dir", type=Path, help="Directory containing TianoCompress for --armvirt")
    parser.add_argument("--armvirt-efi", type=Path, help="Matched EFI and fv/ EL1 witness for a firmware-only comparison")
    parser.add_argument("--tick", type=int, choices=(0, 1), default=1, help="TCG icount shift, 0 for a 1 ns instruction")
    parser.add_argument("--cpus", type=int, choices=peripherals.CPU_COUNTS, default=1)
    parser.add_argument("--peripherals", action="store_true", help="GOP, USB, dual VirtIO display/input, sound and RNG")
    parser.add_argument("--display", choices=("none", "sdl"), default="none", help="Show the firmware console with SDL")
    parser.add_argument("--isolated-net", action="store_true", help="VirtIO NIC on a restricted user network")
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--virtio-kernel", type=Path, help="Separate madrid-qemu-storage artifact for this build")
    parser.add_argument("--dodge-seed", type=Path, help="Raw 512 MiB Madrid Data seed from dodge_media.py")
    parser.add_argument("--dodge-store", type=Path, help="Persistent SHNGDATA v1 Data page store")
    parser.add_argument("--dodge-system-overlays", action="store_true",
                        help="Present fresh writable OS and SystemOS views alongside persistent Dodge Data")
    parser.add_argument("--virtual-luns", action="store_true", help="Use the synthetic GPT and SHNGROOT mapping with ArmVirt")
    parser.add_argument("--read-only", action="store_true", help="Run a read-only control instead of new writable overlays")
    parser.add_argument("--os-image", type=Path, help="Unmodified 24A446 OS APFS container")
    parser.add_argument("--systemos-image", type=Path, help="Unmodified 24A446 SystemOS APFS container")
    parser.add_argument("--restore-ipsw", type=Path, help="Optional local 24A446 IPSW for APFS and BuildManifest comparison")
    parser.add_argument("--init-libraries", action="store_true", help="Follow launchd library commands in SystemOS after boot")
    parser.add_argument("--init-archiver", help="Optional 7z executable for an offline init and dyld report")
    parser.add_argument("--timeout", type=int, default=120, help="Observation deadline in host seconds")
    run(parser.parse_args())

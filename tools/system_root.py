"""Run the two verified D93AP volumes through the Madrid QEMU ESP and observe Image4."""
import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import re
import shutil
import struct
import sys
import tomllib

from check_board import unpack_adt
import image4_service
from image4_registration import STATE
from kernel_platform import TRAP
from official_boot import handoff, require, revision, run, sha, verify_mmu
from platform_init import check_frequency, console, printed_args, qemu_dt
from qemu_root.archive import validate
from restore_root import collection
from root_stop import ADT, CONFIG, KERNEL, hashes, inputs
from storage_metadata import check_control_tree
from storage_read import ARGUMENT
from system_services import panic_site, service_trace, trace_sites
from system_volume import inspect_apfs, restore_inputs

# The 121 MiB policy bundle lives in the handoff, the loader's protected
# copy and two drivers' snapshots. Leave room for XNU and the APFS caches.
WINDOW = 1024 << 20
RAM_MIB = 2048
VROOT = KERNEL + ".vroot"
CACHE = KERNEL + ".trustcache"
# Generated with scripts/bundle-ipsw-trust.py from the original OS and
# Cryptex1,SystemOS static modules of the D93AP 24A446 identity, in that order.
TRUST = "a2a2566f41c6d3e7a48ba14a0502226c2d85eb2775587ac58c5433116b382d2c"
FIELDS = dict.fromkeys((*image4_service.FIELDS, "_madrid_qemu_storage_phase", "_madrid_qemu_storage_error",
                        "_native_virtio_verified_devices", "_native_virtio_integrity_failures",
                        "_native_virtio_ambiguous_policies", "_native_virtio_read_requests",
                        "_native_virtio_read_failures", "_native_virtio_ready",
                        "_native_verified_block_root_uuid_match"), 4)
FIELDS.update(_native_virtio_verified_blocks=8, _verified_root_policy_count=8)
AUDIT = ("_native_owner_root_apple_autherr", "_native_owner_root_decision", "_native_owner_root_readonly",
         "_native_owner_root_trust_enabled")


def menu(raw, command):
    entry, = tomllib.loads(raw.decode())["entry"]
    key = f'args = "{command}"'.encode()
    forbidden = ("rd=", "rootdev=", "boot-uuid=", ARGUMENT + "=", "madrid-qemu-aes=")
    require(entry["args"] == command and "initrd" not in entry and raw.count(key) == 1
            and not any(s.startswith(forbidden) for s in command.split()), "unexpected root or service argument")
    updated = f"{command} {ARGUMENT}=1 {image4_service.ARG}"
    return raw.replace(key, f'args = "{updated}"'.encode()), updated


def check_tree(original, adt, uuid, system_volume):
    tree = unpack_adt(adt.read_bytes())
    chosen = tree["/device-tree/chosen"]
    require(chosen.pop("system-volume-auth-blob", None) == system_volume, "changed OS root hash")
    rule = chosen.pop("root-matching")
    require(rule.endswith(b"\0") and plistlib.loads(b'<?xml version="1.0"?>' + rule[:-1]) ==
            {"IOProviderClass": "IOMedia", "IOPropertyMatch": {"UUID": uuid}}
            and chosen.pop("osenvironment") == b"main\0"
            and tree["/device-tree/chosen/memory-map"].pop("RootPolicies") == bytes(16),
            "wrong root selector or handoff")
    expected = unpack_adt(original.read_bytes())
    expected["/device-tree/chosen"].update({"darwinboot-memory-size": struct.pack("<Q", WINDOW),
                                            "dram-size": struct.pack("<Q", RAM_MIB << 20)})
    check_control_tree(expected, tree)


def stage(args, baseline, record, policy, digest, system_volume):
    out, upstream = args.out.resolve(), args.upstream.resolve()
    adt = out / "system.adt"
    uuid = policy["windows"]["OS"]["uuid"]
    run(upstream / "scripts/qemu-entry/make-dt.py", "--armvirt", "--armcpu", "--smp", 2,
        "--owned-memory-size", hex(WINDOW), "--dram-size", hex(RAM_MIB << 20), "--trust-cache",
        "--nvram-proxy", "--qemu-vmm-present", "--crypto-hash-method", "sha2-384",
        "--amfi-platform-only", "--virtio-mmio-fdt", args.fdt, "--root-match-volume-uuid", uuid,
        "--osenvironment", "main", "--output", adt)
    check_frequency(qemu_dt(adt, runtime=True, root_policies=True, system_volume=system_volume), 62500000)
    check_tree(baseline / ADT, adt, uuid, system_volume)
    esp = out / "esp"
    shutil.copytree(baseline, esp)
    data, command = menu((baseline / CONFIG).read_bytes(), record["boot_args"])
    (esp / CONFIG).write_bytes(data)
    for src, dst in ((adt, ADT), (args.diagnostic, KERNEL), (args.policy / "kernel.macho.vroot", VROOT),
                     (args.trust, CACHE)):
        shutil.copyfile(src, esp / dst)
    expected = record["sha256"] | {KERNEL: digest, CONFIG: hashlib.sha256(data).hexdigest(),
                                    VROOT: policy["bundle"], CACHE: TRUST, ADT: sha(adt)}
    require(hashes(esp) == expected, "wrong ESP payloads")
    return esp, expected, command


def media(disks, policy):
    results, volumes = {}, {}
    for key, disk, name in zip(("virtio_block_input", "virtio_extra_block_input"), disks, ("OS", "SystemOS"),
                               strict=True):
        window = policy["windows"][name]
        require(disk.is_file() and disk.stat().st_size == window["size"] and sha(disk) == window["sha256"],
                "wrong raw disk for " + name)
        with disk.open("rb") as source:
            first = hashlib.sha256(source.read(512)).hexdigest()
            volumes[name] = inspect_apfs(source, window)
        results[key] = dict(name=disk.name, bytes=window["size"], read_only=True, format="raw",
                            device_attached=True, first_sector_sha256=first)
    return results, volumes


def capture(observer, folder, esp, names, handler, disks, fields, *, probes=None):
    folder.mkdir()
    msg = names["_msgbuf"]
    opts = ["--read-memory", f"{msg:x}:18"]
    for offset in range(0, 32768, 4096):
        opts.extend(["--read-indirect", f"{msg+16:x}:{offset:x}:1000"])
    for name, size in fields.items():
        opts.extend(["--read-memory", f"{names[name]:x}:{size:x}"])
    if probes is None:
        opts.append("--finish-function")
    else:
        # A tracepoint can interrupt --finish-function. Stop at the entry
        # in this separate run and never interpret it as a return.
        for pc in probes.values():
            opts.extend(["--trace-address", hex(pc)])
        opts.extend(["--read-memory", f"{names[STATE]:x}:8"])
    run(observer, hex(handler), "--also-stop", hex(names[TRAP]),
        "--also-stop", hex(names["_panic"]), "--fixture", folder, "--esp", esp,
        "--kernel", esp / KERNEL, "--system-registers", "--timeout", 120, "--qemu-accel", "tcg",
        "--smp", 2, "--gic-version", 3, "--qemu-ramfb", "--qemu-memory-mib", RAM_MIB,
        "--virtio-block-image", disks[0], "--virtio-extra-block-image", disks[1], *opts)


def classify(report, names, points):
    pc = int(report["pc"], 16)
    if report["bounded_timeout_interrupted"]:
        return "timeout", None
    require(report["stop"].startswith("T05"), "unexpected stop")
    if pc == names[TRAP]:
        return "unbound", None
    if pc == names["_panic"]:
        return "panic", None
    result = image4_service.returned(report, names, points, True)
    return "returned", result["errno"]


def boot_state(log, report, uuid, stop, handler):
    roots = re.findall(r"BSD root: (disk[0-9]+s[0-9]+),", log)
    root = roots[0] if len(roots) == 1 else None
    mounted = bool(root and f" {root} vol-uuid: {uuid} " in log and
                   f" {root} mount-complete volume Rave24A446.D93OS," in log)
    panic = report.get("argument_memory", {}).get("x0", "") if stop == "panic" else ""
    magazine_panic = panic.startswith('"Image4: unable to initialize magazine: %u"')
    magazine_status = re.findall(r"\bImage4: magazine status: (\d+)\b", log)
    missing = re.findall(rf" {root} failed to find named root snapshot: [^\n]*?\((\d+)\)", log) if root else []
    boot_xid = re.findall(rf" {root} Release kext, booting xid: (\d+)", log) if root else []
    return dict(bsd_root=root, os_mounted=mounted,
                auth_blob_missing="could not retrieve system-volume-auth-blob from device tree" in log,
                root_hash_import_attempted="importing root hash (basesystem ? 0)" in log,
                root_hash_extract_error="apfs_extract_root_hash_and_manifest failed" in log,
                snapshot_lookup_errno=int(missing[0]) if len(missing) == 1 else None,
                boot_xid=int(boot_xid[0]) if len(boot_xid) == 1 else None,
                snapshot_name_missing="failed to get root-snapshot-name from DT" in log,
                root_auth_panic=panic.startswith("rootvp not authenticated after mounting"),
                image4_magazine_panic=magazine_panic,
                image4_magazine_status=int(magazine_status[0]) if magazine_panic and len(magazine_status) == 1 else None,
                ignition_handler_entered=report.get("finished_function_entry") == hex(handler))


def observe(args):
    baseline, _, record, _, _, _, _, _ = inputs(args)
    upstream, out = args.upstream.resolve(), args.out.resolve()
    source = json.loads(args.kernel.with_suffix(".json").read_bytes())
    image, targets, kernel, names, digest = collection(args.diagnostic, record, source)
    diagnostic = json.loads(args.diagnostic.with_suffix(".json").read_bytes())
    points = image4_service.check_collection(image, names, diagnostic)
    policy = validate(args.policy)
    anchor = image.read(names["_verified_root_key"], 395)
    require(policy["upstream"] == record["upstream"] == revision(upstream) and
            hashlib.sha256(anchor).hexdigest() == policy["anchor"] and sha(args.trust) == TRUST,
            "different upstream, compiled anchor or original trust modules")
    fields = FIELDS | {n: 4 for n in AUDIT if n in names}
    require(set(fields) <= names.keys(), "missing VerifiedRoot or storage counters")
    disks = args.os, args.systemos
    root_hash, components = restore_inputs(args.ipsw, out, policy) if args.ipsw else (None, {})
    expected_media, volumes = media(disks, policy)
    out.mkdir(parents=True)
    esp, expected, command = stage(args, baseline, record, policy, digest, root_hash)
    observer = upstream / "scripts/qemu-entry/gdb-stop.py"

    def sample(label, target, probes=None):
        folder = out / label
        capture(observer, folder, esp, names, target, disks, fields, probes=probes)
        path, uart = folder / "gdb-stop.json", folder / "gdb-uart.log"
        report = json.loads(path.read_bytes())
        transcript = uart.read_text("utf8", errors="replace")
        handoff(transcript, image.base, targets["entry"], window=WINDOW)
        require(hashes(esp) == expected and hashes(baseline) == record["sha256"] and
                report["kernel_sha256"] == expected[KERNEL] and "DARWINBOOT: command line: " + command in transcript
                and report["boot_path"] == "uefi-unixnu-darwinboot" and report["qemu_accelerator"] == "tcg"
                and report["qemu_memory_mib"] == RAM_MIB and report["qemu_cpu_model"] == "cortex-a710"
                and report["skipped_target_hits"] == 0 and all(report[k] == v for k, v in expected_media.items()),
                "unexpected QEMU boot inputs")
        verify_mmu(report, record["page"])
        return report, dict(report=sha(path), uart=sha(uart))

    report, receipt = sample("capture", points["handler"])
    stop, errno = classify(report, names, points)
    counts = {}
    for name, size in fields.items():
        raw = bytes.fromhex(report["memory"][f"{names[name]:x}:{size:x}"])
        require(len(raw) == size, "short storage counter")
        counts[name] = int.from_bytes(raw, "little", signed=name in AUDIT)
    log = console(report, names["_msgbuf"])
    (out / "console.log").write_text(log, encoding="utf8")
    pid1 = "[1(launchd)] check_np(" in log
    state = boot_state(log, report, policy["windows"]["OS"]["uuid"], stop, points["handler"])
    # The upstream audit counter starts at -1. No return has been observed yet.
    autherr = counts.get("_native_owner_root_apple_autherr", -1)
    data = dict(upstream=policy["upstream"], page=record["page"], esp=expected, windows=policy["windows"],
                apfs=volumes, system_volume_inputs=components, forwarded_system_volume=root_hash is not None,
                image4_v2_match_sha256=diagnostic.get("image4_v2"), apple_root_errno=autherr if autherr >= 0 else None,
                observer=sha(observer), **receipt, counters=counts, stop=stop,
                pid1_shared_region_query=pid1, ignition_blob_errno=errno, boot=state)
    (out / "system.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf8")
    print(stop, "ignition_blob errno", errno, counts)
    require(printed_args(log, command), "wrong XNU arguments")
    if args.trace_services and (state["root_auth_panic"] or state["image4_magazine_panic"]):
        probes = trace_sites(kernel, names, points)
        traced, trace_receipt = sample("services", points["handler"], probes)
        require(not traced["bounded_timeout_interrupted"] and traced["stop"].startswith("T05")
                and traced["pc"] == report["pc"] == hex(names["_panic"]) and stop == "panic",
                "service comparison needs two matching panic stops")
        trace_log = console(traced, names["_msgbuf"])
        (out / "services/console.log").write_text(trace_log, encoding="utf8")
        observed = boot_state(trace_log, traced, policy["windows"]["OS"]["uuid"], "panic", points["handler"])
        site = panic_site(report, image, state["image4_magazine_status"])
        require(site and panic_site(traced, image, observed["image4_magazine_status"]) == site
                and printed_args(trace_log, command), "service trace changed the panic site or arguments")
        hits = service_trace(traced, probes, image, names, points)
        client, client_receipt = sample("client", probes["client_start"])
        require(client["stop"].startswith("T05"), "unexpected AppleImage4 client stop")
        started = image4_service.client_return(client, points, probes["dictionary"])
        image4_service.driver_state(client, names)
        comparison = dict(baseline=receipt, panic=site, trace=trace_receipt | hits, client=client_receipt | started)
        (out / "services.json").write_text(json.dumps(comparison, indent=2) + "\n", encoding="utf8")
    if state["image4_magazine_panic"]:
        status = state["image4_magazine_status"]
        raise SystemExit(f"Image4 magazine initialization panic (status {status}). See system.json and console.log")
    image4_service.driver_state(report, names)
    require(counts["_verified_root_policy_count"] == counts["_native_virtio_verified_devices"] == 2
            and counts["_madrid_qemu_storage_phase"] == 6 and counts["_native_virtio_ready"] == 1
            and counts["_native_virtio_verified_blocks"] > 0 and counts["_native_virtio_read_requests"] > 0
            and all(counts[key] == 0 for key in ("_madrid_qemu_storage_error", "_native_virtio_ambiguous_policies",
                    "_native_virtio_read_failures", "_native_virtio_integrity_failures")),
            "dual-disk verification incomplete")
    if state["root_auth_panic"]:
        code = data["apple_root_errno"]
        raise SystemExit(f"XNU rejected the mounted root (Apple errno {code}). See system.json and console.log")
    if stop != "returned":
        raise SystemExit(f"QEMU stopped at {stop} without an ignition return. See system.json and console.log")
    require(data["apple_root_errno"] == 0, "no successful Apple root authentication")
    require(state["os_mounted"] and state["ignition_handler_entered"] and stop == "returned"
            and errno == 0 and pid1, "no successful ignition observation on the OS root")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trace-services", action="store_true",
                        help="compare a known panic with separate first-hit and AppleImage4 start-return boots")
    parser.add_argument("--ipsw", type=Path, help="forward stock SystemVolume from the pinned D93AP IPSW; "
                        "omit only to reproduce the no-blob control")
    for option in ("upstream", "runtime", "kernel", "diagnostic", "policy", "trust", "os", "systemos", "fdt", "out"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    args.esp = None
    sys.path[:0] = [str(args.upstream.resolve() / p) for p in ("scripts", "kits/XnuPrelink")]
    observe(args)

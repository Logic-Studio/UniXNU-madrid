"""Compare BSD media publication with a blank disk and one unformatted GPT partition."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import uuid
import zlib

from kernel_platform import TRAP, diagnostic_policy
from official_boot import handoff, inspect_kernel, require, revision, run, sha, verify_mmu
from platform_init import TRAPS, console, failure_record, printed_args
from storage_metadata import KERNEL, counts, dispatch, identify, stage_control
from storage_read import (ADDRESS, ASYNC, CAPACITY, CONFIG, DIGEST, ERROR, FAILURES, FIELDS, PHASE,
                          READ, READY, REQUESTS, ROOT, SECTORS, configure)

DISK_ID = "783FE101-9711-42DC-80C3-5A635330AB5E"
PART_ID = "3D90CD6E-2BB3-4931-8EA5-6B98754EFED7"
BASIC_DATA = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
APFS_TYPE = "7C3457EF-0000-11AA-AA11-00306543ECAC"
PROPERTY = "__ZN15IORegistryEntry11setPropertyEPKcS1_"


def test_disk(partitioned, kind=BASIC_DATA):
    """Return bytes only. No host disk, partitioning utility or external image input."""
    require(kind == BASIC_DATA or (partitioned and kind == APFS_TYPE), "unknown test disk type")
    disk = bytearray(512 * SECTORS)
    if not partitioned:
        return bytes(disk)
    last = SECTORS - 1
    struct.pack_into("<B3sB3sII", disk, 446, 0, b"\0\x02\0", 0xee, b"\xff" * 3, 1, last)
    disk[510:512] = b"\x55\xaa"
    entries = bytearray(128 * 128)
    struct.pack_into("<16s16sQQQ72s", entries, 0, uuid.UUID(kind).bytes_le, uuid.UUID(PART_ID).bytes_le,
                     2048, 30719, 0, "Madrid offline test".encode("utf-16le"))
    for lba, alternate, table in ((1, last, 2), (last, 1, last - 32)):
        header = bytearray(struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, lba, alternate,
                                       34, last - 33, uuid.UUID(DISK_ID).bytes_le, table, 128, 128, zlib.crc32(entries)))
        struct.pack_into("<I", header, 16, zlib.crc32(header))
        disk[512*lba:512*lba + len(header)] = header
        disk[512*table:512*table + len(entries)] = entries
    return bytes(disk)


def publication(report, start, end, partitioned, kind=BASIC_DATA):
    """Join related properties by live registry entry. Ignore losing partition scheme probes."""
    require(not report["registry_string_log_exhausted"], "incomplete property trace")
    props, names = {}, {}
    for event in report["registry_string_events"]:
        key, value, obj = (event[k] for k in ("key", "value", "entry"))
        if key not in ("Content", "Content Hint", "BSD Name", "UUID"):
            continue
        require(start <= int(event["caller"], 16) - 4 < end and int(obj, 16) >= 0xfffffff000000000,
                "unexpected registry property source")
        props.setdefault(obj, {})[key] = value
        if key == "BSD Name":
            require(value not in names and obj not in names.values(), "ambiguous BSD registration")
            names[value] = obj
    require(set(names) == ({"disk0", "disk0s1"} if partitioned else {"disk0"}), "unexpected BSD media")
    whole = props[names["disk0"]]
    require(whole.get("Content") == ("GUID_partition_scheme" if partitioned else ""), "wrong whole media")
    if partitioned:
        child = props[names["disk0s1"]]
        schemes = [obj for obj, fields in props.items() if fields.get("UUID") == DISK_ID]
        require(len(schemes) == 1 and schemes[0] not in names.values(), "wrong GPT disk identifier")
        require(child.get("UUID") == PART_ID and child.get("Content") == child.get("Content Hint") == kind,
                "BSD partition lacks the test identifier or type")
    else:
        require(not any("UUID" in fields for fields in props.values()), "unexpected UUID on blank disk")
    return {name: props[obj] for name, obj in sorted(names.items())}


def qualify(report, disk, partitioned, digest, page, kernel, names, addresses, text, kind=BASIC_DATA):
    require(report["kernel_sha256"] == digest and report["boot_path"] == "uefi-unixnu-darwinboot"
            and report["qemu_accelerator"] == "tcg" and not report["bounded_timeout_interrupted"]
            and report["skipped_target_hits"] == 0, "incomplete kernel observation")
    verify_mmu(report, page)
    failure = failure_record(report, names, kernel)
    require(failure and failure["reason"] == "Failed to mount root device", "expected root mount failure")
    expected = test_disk(partitioned, kind)
    sector = hashlib.sha256(expected[:512]).hexdigest()
    require(disk.read_bytes() == expected and report["virtio_block_input"] == dict(
        name=disk.name, bytes=len(expected), format="raw", read_only=True, device_attached=True,
        first_sector_sha256=sector), "wrong test media")
    traces = report["trace_events"]
    hits = {int(e["pc"], 16): e for e in traces}
    require(len(traces) == 3 and hits.keys() == {names[k] for k in (READ, ROOT, ASYNC)}
            and int(hits[names[READ]]["x0"], 16) != 0 and hits[names[READ]]["x0"] == hits[names[ASYNC]]["x0"]
            and text["va"] <= int(hits[names[ASYNC]]["lr"], 16) - 4 < text["va"] + text["filesize"],
            "missing root lookup or IOStorageFamily driver request")
    state = {}
    for key, width in FIELDS.items():
        raw = bytes.fromhex(report["memory"][f"{names[key]:x}:{width:x}"])
        require(len(raw) == width, "short driver observation")
        state[key] = raw.hex() if key == DIGEST else int.from_bytes(raw, "little")
    require(state[PHASE] == 6 and state[READY] == 1 and state[ERROR] == state[FAILURES] == 0
            and state[ADDRESS] == 0x0a003e00 and state[CAPACITY] == SECTORS and state[DIGEST] == sector
            and state[REQUESTS] > 1, "driver state differs from attached disk")
    media = publication(report, text["va"], text["va"] + text["filesize"], partitioned, kind)
    instances = counts(report, addresses)
    require(instances["IOBlockStorageDevice"] == instances["IOBlockStorageDriver"] == 1
            and instances["IOMedia"] == instances["IOMediaBSDClient"] == len(media), "media count mismatch")
    return dict(disk=sha(disk), sector=sector, reads=state[REQUESTS], failures=state[FAILURES],
                media=media, instances=instances, failure=failure, events=len(report["registry_string_events"]))


def root_request(log, command):
    """Read the requested media content and retry interval from one XNU clock."""
    require(printed_args(log, command), "kernel did not print the selected boot arguments")
    matches = []
    for line in log.splitlines():
        event = re.fullmatch(r"\[ *(\d+)\.(\d{6})\]: (Waiting on .*|Still waiting for root device)", line)
        if event:
            seconds, micros, message = event.groups()
            matches.append((int(seconds)*1_000_000 + int(micros), message))
    require(len(matches) == 2 and matches[1][1] == "Still waiting for root device"
            and matches[0][0] < matches[1][0], "missing or ambiguous root wait sequence")
    request = re.fullmatch(r'Waiting on <dict ID="\d+"><key>IOProviderClass</key><string ID="\d+">IOMedia</string>'
                           r'<key>Content</key><string ID="\d+">([A-Za-z0-9_-]+)</string></dict>', matches[0][1])
    require(request, "unknown root match dictionary")
    return dict(provider="IOMedia", content=request.group(1), request_us=matches[0][0], retry_us=matches[1][0],
                waited_us=matches[1][0] - matches[0][0])


def root_wait(log, command, media):
    wait = root_request(log, command)
    require(media and all(entry["Content"] != wait["content"] for entry in media.values()),
            "root match overlaps published media")
    return wait


def root_observation(report, names, command, media, adt):
    from check_board import unpack_adt
    chosen = unpack_adt(adt)["/device-tree/chosen"]
    arg = report["indirect_memory"][f"{names['_BootArgs']:x}:6c:100"]
    raw = bytes.fromhex(arg["bytes"])
    require(len(raw) == 256 and raw.startswith(command.encode() + b"\0"), "different live boot arguments")
    wait = root_wait(console(report, names["_msgbuf"]), command, media)
    return wait | dict(root_matching="root-matching" in chosen, boot_uuid="boot-uuid" in chosen,
                       adt=hashlib.sha256(adt).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("upstream", "kernel", "runtime", "virtio-fdt", "out"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--apfs-type-control", type=Path, metavar="BASELINE",
                        help="Use the previous GPT ESP for one unformatted APFS-type partition test")
    args = parser.parse_args()
    upstream = args.upstream.resolve()
    sys.path.insert(0, str(upstream / "kits/XnuPrelink"))
    from kc_image import Image
    plan = json.loads(args.kernel.with_suffix(".json").read_bytes())
    diagnostic_policy(plan, {"com.apple.security.Image4": TRAPS["com.apple.security.Image4"]})
    record = json.loads((args.runtime / "platform.json").read_bytes())
    page = record["page"]
    require(record["runtime"]["model"] == "iPhone17,1" and page in (4096, 16384), "unexpected runtime")
    image, targets = inspect_kernel(args.kernel, page, expected_traps=plan["stubbed"])
    kernel = Image(image.data, image.entries["com.apple.kernel"][1])
    family = Image(image.data, image.entries["com.apple.iokit.IOStorageFamily"][1])
    text, = [s for s in family.segments if s["name"] == "__TEXT_EXEC"]
    symbols, fixups = kernel.symbols(), image.fixups()
    names = {name: pc for pc, labels in symbols.items() for name in labels}
    _, getter = dispatch(family, fixups, symbols)
    addresses, _ = identify(family, fixups, getter, names["__ZN9IOService10gMetaClassE"])
    require({names[n] for n in (PROPERTY, ROOT, READ, ASYNC)} <= set(kernel.function_starts()),
            "unexpected observer address")
    msg = names["_msgbuf"]
    options = ["--read-memory", f"{msg:x}:18", "--read-indirect", f"{names['_BootArgs']:x}:6c:100"]
    for offset in range(0, 8 * 4096, 4096):
        options.extend(["--read-indirect", f"{msg+16:x}:{offset:x}:1000"])
    for addr in addresses.values():
        options.extend(["--read-memory", f"{addr:x}:50"])
    for key, width in FIELDS.items():
        options.extend(["--read-memory", f"{names[key]:x}:{width:x}"])
    for key in (READ, ROOT, ASYNC):
        options.extend(["--trace-address", hex(names[key])])

    def hashes(folder):
        return {p.relative_to(folder).as_posix(): sha(p) for p in folder.rglob("*") if p.is_file()}

    original = (args.runtime / "esp").resolve()
    digest = sha(args.kernel)
    require(hashes(original) == record["sha256"] and record["sha256"][KERNEL] == digest, "wrong runtime ESP")
    out = args.out.resolve()
    require(not out.is_relative_to(original), "choose an output directory outside the input ESP")
    prior = args.apfs_type_control.resolve() if args.apfs_type_control else None
    require(not prior or not out.is_relative_to(prior), "keep the observation separate from its baseline")
    out.mkdir(parents=True)
    fdt = sha(args.virtio_fdt)
    esp, adt = stage_control(upstream, args.virtio_fdt, original, out, record["counter_hz"])
    command = configure(esp, record["boot_args"], True)
    expected = record["sha256"] | {CONFIG: sha(esp / CONFIG), KERNEL + ".adt": adt}
    summary = dict(page=page, kernel=digest, upstream=revision(upstream), fdt=fdt, esp=expected, boot_args=command,
                   apfs_in_collection="com.apple.filesystems.apfs" in image.entries)
    if prior:
        from check_board import unpack_adt
        # Check the new control against the previous menu and payload, then use the
        # actual previous ESP including its seed. Only the synthetic GPT changes.
        base = json.loads((prior / "partition.json").read_bytes())
        previous = prior / "esp"
        tree = KERNEL + ".adt"
        old = hashes(previous)
        require(not summary["apfs_in_collection"] and base["esp"] == old == expected | {tree: old[tree]}
                and all(base[k] == summary[k] for k in ("kernel", "page", "boot_args", "apfs_in_collection", "fdt")),
                "unrelated GPT baseline")
        before, current = (unpack_adt((d / tree).read_bytes()) for d in (previous, esp))
        for nodes in (before, current):
            require(len(nodes["/device-tree/chosen"].pop("random-seed")) == 256, "invalid ADT seed")
        require(before == current, "different GPT device trees")
        gpt = prior / "gpt"
        raw = gpt / "gdb-stop.json"
        saved = qualify(json.loads(raw.read_bytes()), gpt / "gpt.raw", True, digest, page, kernel, names, addresses, text)
        require(base["gpt"]["report"] == sha(raw) and all(base["gpt"][k] == v for k, v in saved.items()),
                "inconsistent GPT baseline")
        esp, expected = previous, old
        summary.update(esp=old, basic_report=sha(raw))
    kind = APFS_TYPE if prior else BASIC_DATA
    for label in (("apfs_type",) if prior else ("blank", "gpt")):
        folder = out / label
        folder.mkdir()
        disk = folder / (label + ".raw")
        with disk.open("xb") as stream:
            stream.write(test_disk(label != "blank", kind))
        require(hashes(esp) == expected, "changed test ESP")
        run(upstream / "scripts/qemu-entry/gdb-stop.py", hex(names["_panic"]), "--also-stop", hex(names[TRAP]),
            "--registry-string-log-address", hex(names[PROPERTY]), "--fixture", folder, "--esp", esp,
            "--kernel", esp / KERNEL, "--system-registers", "--timeout", 120, "--qemu-accel", "tcg", "--smp", 2,
            "--gic-version", 3, "--qemu-ramfb", "--qemu-memory-mib", 1024, "--virtio-block-image", disk, *options)
        require(hashes(esp) == expected and hashes(original) == record["sha256"] and sha(args.virtio_fdt) == fdt,
                "changed boot input")
        uart = folder / "gdb-uart.log"
        handoff(uart.read_text("utf8", errors="replace"), image.base, targets["entry"])
        path = folder / "gdb-stop.json"
        report = json.loads(path.read_bytes())
        row = qualify(report, disk, label != "blank", digest, page, kernel, names, addresses, text, kind)
        wait = root_observation(report, names, command, row["media"], (esp / (KERNEL + ".adt")).read_bytes())
        summary[label] = row | dict(root_wait=wait, report=sha(path), uart=sha(uart))
    (out / "partition.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf8")
    if prior:
        print("Verified the APFS partition type on disk0s1. No filesystem present. Root mount failed.")
    else:
        print("Verified disk0 on both test disks and disk0s1 on the unformatted GPT. Both root mounts failed.")


if __name__ == "__main__":
    main()

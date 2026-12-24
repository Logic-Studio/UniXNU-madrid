"""Compare BSD media publication with a blank disk and one unformatted GPT partition."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import uuid
import zlib

from kernel_platform import TRAP, diagnostic_policy
from official_boot import handoff, inspect_kernel, require, revision, run, sha, verify_mmu
from platform_init import TRAPS, failure_record
from storage_metadata import KERNEL, counts, dispatch, identify, stage_control
from storage_read import (ADDRESS, ASYNC, CAPACITY, CONFIG, DIGEST, ERROR, FAILURES, FIELDS, PHASE,
                          READ, READY, REQUESTS, ROOT, SECTORS, configure)

DISK_ID = "783FE101-9711-42DC-80C3-5A635330AB5E"
PART_ID = "3D90CD6E-2BB3-4931-8EA5-6B98754EFED7"
BASIC_DATA = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
PROPERTY = "__ZN15IORegistryEntry11setPropertyEPKcS1_"


def test_disk(partitioned):
    """Return bytes only. No host disk, partitioning utility or external image input."""
    disk = bytearray(512 * SECTORS)
    if not partitioned:
        return bytes(disk)
    last = SECTORS - 1
    struct.pack_into("<B3sB3sII", disk, 446, 0, b"\0\x02\0", 0xee, b"\xff" * 3, 1, last)
    disk[510:512] = b"\x55\xaa"
    entries = bytearray(128 * 128)
    struct.pack_into("<16s16sQQQ72s", entries, 0, uuid.UUID(BASIC_DATA).bytes_le, uuid.UUID(PART_ID).bytes_le,
                     2048, 30719, 0, "Madrid offline test".encode("utf-16le"))
    for lba, alternate, table in ((1, last, 2), (last, 1, last - 32)):
        header = bytearray(struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, lba, alternate,
                                       34, last - 33, uuid.UUID(DISK_ID).bytes_le, table, 128, 128, zlib.crc32(entries)))
        struct.pack_into("<I", header, 16, zlib.crc32(header))
        disk[512*lba:512*lba + len(header)] = header
        disk[512*table:512*table + len(entries)] = entries
    return bytes(disk)


def publication(report, start, end, partitioned):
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
        require(child.get("UUID") == PART_ID and child.get("Content") == child.get("Content Hint") == BASIC_DATA,
                "BSD partition lacks the test identifier or type")
    else:
        require(not any("UUID" in fields for fields in props.values()), "unexpected UUID on blank disk")
    return {name: props[obj] for name, obj in sorted(names.items())}


def qualify(report, disk, partitioned, digest, page, kernel, names, addresses, text):
    require(report["kernel_sha256"] == digest and report["boot_path"] == "uefi-unixnu-darwinboot"
            and report["qemu_accelerator"] == "tcg" and not report["bounded_timeout_interrupted"]
            and report["skipped_target_hits"] == 0, "incomplete kernel observation")
    verify_mmu(report, page)
    failure = failure_record(report, names, kernel)
    require(failure and failure["reason"] == "Failed to mount root device", "expected root mount failure")
    expected = test_disk(partitioned)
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
    media = publication(report, text["va"], text["va"] + text["filesize"], partitioned)
    instances = counts(report, addresses)
    require(instances["IOBlockStorageDevice"] == instances["IOBlockStorageDriver"] == 1
            and instances["IOMedia"] == instances["IOMediaBSDClient"] == len(media), "media count mismatch")
    return dict(disk=sha(disk), sector=sector, reads=state[REQUESTS], failures=state[FAILURES],
                media=media, instances=instances, failure=failure, events=len(report["registry_string_events"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("upstream", "kernel", "runtime", "virtio-fdt", "out"):
        parser.add_argument("--" + key, type=Path, required=True)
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
    options = []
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
    out.mkdir(parents=True)
    fdt = sha(args.virtio_fdt)
    esp, adt = stage_control(upstream, args.virtio_fdt, original, out, record["counter_hz"])
    command = configure(esp, record["boot_args"], True)
    expected = record["sha256"] | {CONFIG: sha(esp / CONFIG), KERNEL + ".adt": adt}
    summary = dict(page=page, kernel=digest, upstream=revision(upstream), fdt=fdt, esp=expected, boot_args=command,
                   apfs_in_collection="com.apple.filesystems.apfs" in image.entries)
    for label in ("blank", "gpt"):
        folder = out / label
        folder.mkdir()
        disk = folder / (label + ".raw")
        with disk.open("xb") as stream:
            stream.write(test_disk(label == "gpt"))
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
        summary[label] = qualify(json.loads(path.read_bytes()), disk, label == "gpt", digest, page, kernel, names,
                                 addresses, text) | dict(report=sha(path), uart=sha(uart))
    (out / "partition.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf8")
    print("Verified disk0 on both test disks and disk0s1 on the unformatted GPT. Both root mounts failed.")


if __name__ == "__main__":
    main()

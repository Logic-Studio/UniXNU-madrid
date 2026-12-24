"""Observe D93AP storage metadata at root lookup and in the read-only empty disk control."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import sys

from official_boot import DEVICE, handoff, inspect_kernel, require, revision, run, sha, verify_mmu
from kernel_platform import TRAP, diagnostic_policy
from platform_init import TRAPS, failure_record

KERNEL = "EFI/UniXNU/Payloads/kernel.macho"
PURE = [168, 169, 170, *range(172, 182), 184]
CLASSES = {
    "IOBlockStorageDevice": ("IOService", 144),
    "IOStorage": ("IOService", 144),
    "IOBlockStorageDriver": ("IOStorage", 344),
    "IOMedia": ("IOStorage", 208),
    "IOMediaBSDClient": ("IOService", 176),
}
COUNTERS = ("configured", "child_count", "cpu_count", "bus_count", "defaults_count",
            "nvram_proxy", "device_count")


def config_table(image, kernel, names):
    slot = names["_gIOKernelConfigTables"]
    target = image.fixups()[slot][0]
    table = kernel.cstring(target)
    require(table and table.startswith("(") and table.endswith(")"), "missing built-in IOKit table")
    return slot, target, table.encode("ascii") + b"\0"


def publication_ranges(native, digest, image, kernel, names):
    from kc_image import Image
    data = native.read_bytes()
    require(hashlib.sha256(data).hexdigest() == digest, "native kernel does not match the prelink plan")
    original = Image(data)
    labels = {name: va for va, group in original.symbols().items() for name in group}
    before = config_table(original, original, labels)
    slot, target, table = config_table(image, kernel, names)
    require(before[2] == table, "prelink changed the built-in IOKit table")
    base = names["_armdt_platform_configured"]
    require(all(names["_armdt_platform_" + key] == base + 4 * i for i, key in enumerate(COUNTERS)),
            "unexpected ArmDTPlatform counter layout")
    return {f"{slot:x}:8": struct.pack("<Q", target), f"{target:x}:{len(table):x}": table,
            f"{base:x}:{len(COUNTERS) * 4:x}": None}


def publication(memory, ranges):
    pointer, text, counters = ranges
    require(all(bytes.fromhex(memory[key]) == ranges[key] for key in (pointer, text)),
            "live IOKit table or pointer differs from the collection")
    table = ranges[text]
    classes = re.findall(rb"'IOClass'\s*=\s*([a-zA-Z0-9_]+)\s*;", table)
    require(len(classes) == table.count(b"IOClass") and {b"ArmDTPlatform", b"ArmCpu"} <= set(classes),
            "incomplete built-in IOKit class list")
    raw = bytes.fromhex(memory[counters])
    require(len(raw) == 4 * len(COUNTERS), "short ArmDTPlatform counter read")
    values = dict(zip(COUNTERS, struct.unpack("<7I", raw)))
    require(values["configured"] == 1, "ArmDTPlatform is not configured")
    return dict(armdt_platform=values, builtin_classes=[name.decode("ascii") for name in classes],
                table_sha256=hashlib.sha256(table).hexdigest(), ranges=list(ranges))


def family_tables(family, fixups):
    const = next(s for s in family.segments if s["name"] == "__DATA_CONST")
    for site in fixups:
        if not const["va"] + 16 <= site <= const["va"] + const["filesize"] - 190 * 8:
            continue
        if site - 8 in fixups or site + 190 * 8 in fixups or family.read(site - 16, 16) != bytes(16):
            continue
        rows = [fixups.get(site + 8 * i) for i in range(190)]
        if not all(row and row[1] for row in rows):
            continue
        yield site - 16, [row[0] for row in rows]


def dispatch(family, fixups, symbols):
    text = next(s for s in family.segments if s["name"] == "__TEXT_EXEC")
    tables = []
    for table, targets in family_tables(family, fixups):
        local = [v for v in targets if text["va"] <= v < text["va"] + text["filesize"]]
        pure = [i for i, v in enumerate(targets) if "___cxa_pure_virtual" in symbols.get(v, [])]
        if pure == PURE and len(local) == 14 and sum(v in symbols for v in targets) == 176:
            tables.append((table, targets[7]))
    require(len(tables) == 1, "expected one authenticated D93AP block dispatch table")
    return tables[0]


def identify(family, fixups, getter, service, classes=CLASSES):
    from kc_image import scan
    # arm64e adds BTI c before the getter. Resolve addresses using XnuPrelink.
    _, refs, shape = scan(family.read(getter, 16), getter)
    require(shape == [0xd503245f, 0x90000000, 0x91000000, 0xd65f03c0] and len(refs) == 1,
            "unexpected block metaclass getter")
    meta = refs[0][1]
    text = next(s for s in family.segments if s["name"] == "__TEXT_EXEC")
    code = family.read(text["va"], text["filesize"])
    # Initializers pass the metaclass in x0, name in x1, parent in x2 and size in w3.
    # Family-local parents use ADRP/ADD, while IOService uses the kernel import.
    found = {}
    for off in range(24, len(code) - 7, 4):
        mov, = struct.unpack_from("<I", code, off)
        if mov & 0xffe0001f != 0x52800003:
            continue
        start = text["va"] + off - 24
        calls, args, shape = scan(code[off - 24:off + 8], start)
        if len(args) != 3 or len(calls) != 1:
            continue
        name = family.cstring(args[1][1])
        if name not in classes:
            continue
        parent, size = classes[name]
        load = 0xf9400042 if parent == "IOService" else 0x91000042
        if shape != [0x90000000, 0x91000000, 0x90000001, 0x91000021,
                     0x90000002, load, 0x52800003 | (size << 5), 0x94000000]:
            continue
        require(name not in found, "ambiguous storage metaclass")
        ref = args[2][1]
        addr = fixups[ref][0] if parent == "IOService" else ref
        found[name] = (args[0][1], addr, start, calls[0][1])
    addresses = {name: row[0] for name, row in found.items()} | {"IOService": service}
    require(found.keys() == classes.keys() and len(set(addresses.values())) == len(addresses)
            and len({row[3] for row in found.values()}) == 1
            and addresses["IOBlockStorageDevice"] == meta
            and all(found[name][1] == addresses[parent] for name, (parent, _) in classes.items()),
            "storage class initializer, getter or parent mismatch")
    return addresses, found["IOBlockStorageDevice"][2]


def counts(report, addresses):
    result = {}
    for name, addr in addresses.items():
        raw = bytes.fromhex(report["memory"][f"{addr:x}:50"])
        require(len(raw) == 80, "short metaclass read")
        parent, symbol, size, count = struct.unpack_from("<QQII", raw, 16)
        base, expected = CLASSES.get(name, (None, 136))
        require(symbol and size == expected and (base is None or parent == addresses[base]),
                f"uninitialized or mismatched {name} metadata")
        result[name] = count
    require(result["IOService"] > 0, "missing live IOService control")
    return result


def observe(report, digest, stop, meta, service):
    require(report["kernel_sha256"] == digest and report["boot_path"] == "uefi-unixnu-darwinboot"
            and report["qemu_accelerator"] == "tcg" and not report["bounded_timeout_interrupted"]
            and int(report["pc"], 16) == stop, "wrong kernel or incomplete root lookup stop")
    verify_mmu(report, 4096)
    block, base = [bytes.fromhex(report["memory"][f"{addr:x}:50"]) for addr in (meta, service)]
    require(len(block) == len(base) == 0x50 and struct.unpack_from("<Q", block, 16)[0] == service,
            "wrong live IOService parent")
    sizes = [struct.unpack_from("<I", b, 32)[0] for b in (block, base)]
    require(sizes == [0x90, 0x88], "unexpected live instance sizes")
    return dict(IOBlockStorageDevice=sizes[0], IOService=sizes[1])


def physical_address(report, address, slide):
    # gdb-stop walks the guest TTBR1 tables using physical debugger reads.
    span = report["kernel_range_translations"][f"{address:x}:50"]
    require(int(span["address"], 16) == address and span["bytes"] == 80
            and len(span["pages"]) == 1 and (address & 4095) + 80 <= 4096,
            "unexpected metaclass range")
    page = span["pages"][0]
    va, pa = (int(page[key], 16) for key in ("virtual_address", "physical_address"))
    regs = report["system_registers"]
    bits = 64 - ((int(regs["TCR_EL1"], 16) >> 16) & 63)
    mask = 0x0000fffffffff000
    table = int(regs["TTBR1_EL1"], 16) & mask
    require(table and 30 < bits <= 39 and len(page["walk"]) == 3, "expected a three-level TTBR1 walk")
    for level, row in enumerate(page["walk"], 1):
        shift = 12 + 9 * (3 - level)
        index = ((address & ((1 << bits) - 1)) >> shift) & 511
        descriptor = int(row["descriptor"], 16)
        require(row["level"] == level and int(row["descriptor_pa"], 16) == table + 8 * index
                and descriptor & 3 == 3, "discontinuous TTBR1 walk")
        table = descriptor & mask
    require(va == address & ~4095 and page["leaf_bytes"] == 4096 and page["leaf_level"] == 3
            and page["accessed"] and page["pxn"] and page["uxn"]
            and table == pa and all(descriptor & (1 << bit) for bit in (10, 53, 54))
            and va - pa == slide, "unexpected translated metaclass page")
    return hex(pa + (address - va))


def check_control_tree(original, control):
    from block_activity import virtio_windows
    windows = virtio_windows(control)
    require(control.keys() - original.keys() == windows.keys() and original.keys() <= control.keys(),
            "expected only 32 supplemental MMIO nodes")
    for name, props in original.items():
        expected = props.copy()
        if name in ("/device-tree", "/device-tree/arm-io"):
            expected.update({"#address-cells": struct.pack("<I", 2), "#size-cells": struct.pack("<I", 2)})
        if name == "/device-tree/chosen":
            seed = control[name]["random-seed"]
            require(len(seed) == len(props["random-seed"]) == 256, "unexpected seed size")
            expected["random-seed"] = seed
        require(control[name] == expected, "changed baseline ADT node " + name)
    for path in windows:
        props = control[path]
        require(props.keys() == {"name", "reg", "compatible", "dma-coherent"}
                and props["name"] == path.rsplit("/", 1)[1].encode() + b"\0", "invalid VirtIO node")


def stage_control(upstream, fdt, original, out, hz):
    from check_board import unpack_adt
    from official_boot import WINDOW
    from platform_init import check_frequency, qemu_dt
    require(not out.is_relative_to(original), "stage the control outside the input ESP")
    sys.path.insert(0, str(upstream / "scripts"))
    adt = out / "control.adt"
    run(upstream / "scripts/qemu-entry/make-dt.py", "--armvirt", "--armcpu", "--smp", 2,
        "--owned-memory-size", hex(WINDOW), "--dram-size", "0x40000000", "--trust-cache",
        "--nvram-proxy", "--qemu-vmm-present", "--crypto-hash-method", "sha2-384",
        "--amfi-platform-only", "--virtio-mmio-fdt", fdt, "--output", adt)
    check_frequency(qemu_dt(adt, runtime=True), hz)
    check_control_tree(unpack_adt((original / (KERNEL + ".adt")).read_bytes()), unpack_adt(adt.read_bytes()))
    esp = out / "esp"
    shutil.copytree(original, esp)
    shutil.copyfile(adt, esp / (KERNEL + ".adt"))
    return esp, sha(adt)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("upstream", "kernel", "runtime", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--empty-disk-esp", type=Path, help="Use the recorded 4 KiB ESP with a fresh blank disk")
    source.add_argument("--virtio-fdt", type=Path, help="Stage a new MMIO ADT for --catalogue from QEMU's FDT")
    parser.add_argument("--source-block", choices=("on", "off"),
                        help="Observe the 4 KiB source driver with or without its boot argument")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--at-panic", action="store_true", help="Observe the expected root failure in the blank control")
    mode.add_argument("--block-activity", action="store_true", help="Compare per-device QMP counters across one boot")
    mode.add_argument("--catalogue", action="store_true", help="Observe IOCatalogue and the read-only VirtIO MMIO disk")
    mode.add_argument("--publication-native", type=Path, metavar="NATIVE",
                      help="Compare the native kernel's built-in IOKit table with the collection and live memory")
    args = parser.parse_args()
    if args.source_block and not (args.catalogue and args.virtio_fdt):
        parser.error("--source-block requires --catalogue and --virtio-fdt")
    if args.virtio_fdt and not args.catalogue:
        parser.error("--virtio-fdt requires --catalogue")
    if (args.at_panic or args.block_activity or args.catalogue) and not (args.empty_disk_esp or args.virtio_fdt):
        parser.error("a blank disk observation requires --empty-disk-esp")
    upstream = args.upstream.resolve()
    sys.path.insert(0, str(upstream / "kits/XnuPrelink"))
    from kc_image import Image
    esp = (args.empty_disk_esp or args.runtime / "esp").resolve()
    record = json.loads((args.runtime / "platform.json").read_bytes())
    plan = json.loads(args.kernel.with_suffix(".json").read_bytes())
    diagnostic_policy(plan, {"com.apple.security.Image4": TRAPS["com.apple.security.Image4"]})
    page = record["page"]
    require(page == plan["page_size"] and (page == 4096 or (page == 16384 and args.virtio_fdt)),
            "16 KiB supported only with the independent QMP catalogue probe")
    image, targets = inspect_kernel(args.kernel, page, expected_traps=plan["stubbed"])
    digest = plan["candidate_sha256"]
    expected = record["sha256"].copy()
    if args.empty_disk_esp or args.virtio_fdt:
        control = json.loads((DEVICE / "evidence/kernel-runtime.json").read_bytes())["read_only_empty_disk"]
    if args.empty_disk_esp:
        expected[KERNEL + ".adt"] = control["esp"][KERNEL + ".adt"]
        require(expected[KERNEL + ".adt"] != record["sha256"][KERNEL + ".adt"], "expected supplemental MMIO")

    def verify_esp(esp, expected):
        hashes = {p.relative_to(esp).as_posix(): sha(p) for p in esp.rglob("*") if p.is_file()}
        require(record["runtime"]["model"] == "iPhone17,1" and hashes == expected and hashes[KERNEL] == digest,
                "expected unchanged D93AP runtime ESP")

    require(sha(args.kernel) == digest, "wrong prelink input")
    verify_esp(esp, expected)
    family = Image(image.data, image.entries["com.apple.iokit.IOStorageFamily"][1])
    kernel = Image(image.data, image.entries["com.apple.kernel"][1])
    symbols, fixups = kernel.symbols(), image.fixups()
    names = {name: va for va, labels in symbols.items() for name in labels}
    stop, service = names["_IOFindBSDRoot"], names["__ZN9IOService10gMetaClassE"]
    table, getter = dispatch(family, fixups, symbols)
    addresses, init = identify(family, fixups, getter, service)
    meta = addresses["IOBlockStorageDevice"]
    counter = names["__ZNK11OSMetaClass16getInstanceCountEv"]
    # BTI c, LDR W0,[X0,#36], RET. Confirm the compiled instanceCount offset.
    require(kernel.read(counter, 12) == struct.pack("<III", 0xd503245f, 0xb9402400, 0xd65f03c0),
            "unexpected instance count accessor")
    out = args.out.resolve()
    out.mkdir(parents=True)
    options = []
    for addr in addresses.values():
        options.extend(["--read-memory", f"{addr:x}:50"])
    if args.publication_native:
        ranges = publication_ranges(args.publication_native, plan["inputs"]["native_sha256"], image, kernel, names)
        for key in ranges:
            options.extend(["--read-memory", key])
    if args.virtio_fdt:
        original, fdt_digest = esp, sha(args.virtio_fdt)
        esp, expected[KERNEL + ".adt"] = stage_control(upstream, args.virtio_fdt, esp, out, record["counter_hz"])
        verify_esp(esp, expected)
    source_args = None
    if args.source_block:
        from storage_read import CONFIG, configure
        require(page == 4096 and not args.empty_disk_esp, "expected the isolated 4 KiB blank-disk control")
        source_args = configure(esp, record["boot_args"], args.source_block == "on")
        expected[CONFIG] = sha(esp / CONFIG)
        verify_esp(esp, expected)
    if args.empty_disk_esp or args.virtio_fdt:
        disk = out / "empty.raw"
        with disk.open("xb") as stream:
            stream.write(bytes(16 << 20))
        require(sha(disk) == control["disk_sha256"], "unexpected blank disk")
        if args.block_activity or args.catalogue:
            from block_activity import capture
            sys.path.insert(0, str(upstream / "scripts/qemu-entry"))
            result = capture(out, esp, disk, kernel, names, digest, image.base, targets["entry"],
                             int(record["physical_entry"], 16), catalogue=args.catalogue, page=page, addresses=addresses,
                             source_args=source_args)
            verify_esp(esp, expected)
            require(sha(disk) == control["disk_sha256"], "test disk changed")
            result.update(upstream=revision(upstream), disk_sha256=sha(disk), adt_sha256=expected[KERNEL + ".adt"])
            if args.virtio_fdt:
                verify_esp(original, record["sha256"])
                require(sha(args.virtio_fdt) == fdt_digest, "changed QEMU FDT")
                result.update(page=page, fdt_sha256=fdt_digest, esp=expected)
            (out / "activity.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf8")
            print(json.dumps(result))
            return
        options.extend(["--virtio-block-image", disk])
    if args.at_panic:
        options.extend(["--trace-address", hex(stop)])
        stop = names["_panic"]
    else:
        options.extend(["--also-stop", hex(names["_panic"])])
    run(upstream / "scripts/qemu-entry/gdb-stop.py", hex(stop), "--also-stop", hex(names[TRAP]),
        "--fixture", out, "--esp", esp, "--kernel", esp / KERNEL, "--system-registers",
        "--timeout", 110 if args.at_panic else 65, "--qemu-accel", "tcg", "--smp", 2, "--gic-version", 3,
        "--qemu-ramfb", "--qemu-memory-mib", 1024, "--inspect-kernel-range", f"{meta:x}:50",
        "--inspect-kernel-range", f"{service:x}:50", *options)
    verify_esp(esp, expected)
    pa, _, _ = handoff((out / "gdb-uart.log").read_text("utf8", errors="replace"), image.base, targets["entry"])
    path = out / "gdb-stop.json"
    report = json.loads(path.read_bytes())
    sizes = observe(report, digest, stop, meta, service)
    physical = {hex(va): physical_address(report, va, image.base - pa) for va in (meta, service)}
    result = dict(upstream=revision(upstream), kernel=digest, gdb_sha256=sha(path),
                  root_lookup=hex(names["_IOFindBSDRoot"]), vtable=hex(table), authenticated_slots=190, pure_slots=PURE,
                  initializer=hex(init), metaclass=hex(meta), parent=hex(service), live_sizes=sizes,
                  physical=physical, transport_verified=False, first_read_verified=False,
                  stop=hex(stop), instance_counts=counts(report, addresses))
    if args.publication_native:
        require(args.empty_disk_esp or not report.get("virtio_block_input"), "unexpected control disk")
        result.update(publication=publication(report["memory"], ranges),
                      native_sha256=plan["inputs"]["native_sha256"])
    if args.empty_disk_esp:
        require(report["virtio_block_input"] == control["disk"] and sha(disk) == control["disk_sha256"],
                "blank disk changed or was not attached read-only")
        result.update(disk_sha256=sha(disk), adt_sha256=expected[KERNEL + ".adt"])
    if args.at_panic:
        failure = failure_record(report, names, kernel)
        require(failure and failure["reason"] == "Failed to mount root device"
                and any(e["pc"] == result["root_lookup"] for e in report["trace_events"]),
                "expected root lookup followed by the known failure")
        result["failure"] = failure
    (out / "storage.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf8")
    print(json.dumps(result))


if __name__ == "__main__":
    main()

"""Observe D93AP IOBlockStorageDevice metadata on the runtime ESP, without a disk."""
import argparse
import json
from pathlib import Path
import struct
import sys

from official_boot import handoff, inspect_kernel, require, revision, run, sha, verify_mmu
from kernel_platform import TRAP, diagnostic_policy
from platform_init import TRAPS

KERNEL = "EFI/UniXNU/Payloads/kernel.macho"
PURE = [168, 169, 170, *range(172, 182), 184]


def dispatch(family, fixups, symbols):
    segments = {s["name"]: s for s in family.segments}
    const, text = segments["__DATA_CONST"], segments["__TEXT_EXEC"]
    tables = []
    for site in fixups:
        if not const["va"] + 16 <= site <= const["va"] + const["filesize"] - 190 * 8:
            continue
        if site - 8 in fixups or site + 190 * 8 in fixups or family.read(site - 16, 16) != bytes(16):
            continue
        rows = [fixups.get(site + 8 * i) for i in range(190)]
        if not all(row and row[1] for row in rows):
            continue
        targets = [row[0] for row in rows]
        local = [v for v in targets if text["va"] <= v < text["va"] + text["filesize"]]
        pure = [i for i, v in enumerate(targets) if "___cxa_pure_virtual" in symbols.get(v, [])]
        if pure == PURE and len(local) == 14 and sum(v in symbols for v in targets) == 176:
            tables.append((site - 16, targets[7]))
    require(len(tables) == 1, "expected one authenticated D93AP block dispatch table")
    return tables[0]


def identify(family, fixups, getter, service):
    from kc_image import scan
    # arm64e adds BTI c before the getter. Resolve addresses using XnuPrelink.
    _, refs, shape = scan(family.read(getter, 16), getter)
    require(shape == [0xd503245f, 0x90000000, 0x91000000, 0xd65f03c0] and len(refs) == 1,
            "unexpected block metaclass getter")
    meta = refs[0][1]
    text = next(s for s in family.segments if s["name"] == "__TEXT_EXEC")
    code = family.read(text["va"], text["filesize"])
    # The static initializer passes the same object in x0, the class name in x1,
    # the IOService metaclass from a load in x2 and the instance size in w3.
    found = []
    for off in range(24, len(code) - 7, 4):
        if struct.unpack_from("<I", code, off)[0] != 0x52801203:  # mov w3, #0x90
            continue
        start = text["va"] + off - 24
        _, args, shape = scan(code[off - 24:off + 8], start)
        if shape != [0x90000000, 0x91000000, 0x90000001, 0x91000021,
                     0x90000002, 0xf9400042, 0x52801203, 0x94000000] or len(args) != 3:
            continue
        if (args[0][1] == meta and family.cstring(args[1][1]) == "IOBlockStorageDevice"
                and fixups.get(args[2][1], (None,))[0] == service):
            found.append(start)
    require(len(found) == 1, "cannot corroborate class, name, parent and size in initializer")
    return meta, found[0]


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
    require(va == address & ~4095 and page["leaf_bytes"] == 4096 and page["leaf_level"] == 3
            and page["accessed"] and page["pxn"] and page["uxn"]
            and int(page["walk"][-1]["descriptor"], 16) & 0x0000fffffffff003 == pa | 3
            and va - pa == slide, "unexpected translated metaclass page")
    return hex(pa + (address - va))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("upstream", "kernel", "runtime", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    upstream = args.upstream.resolve()
    sys.path.insert(0, str(upstream / "kits/XnuPrelink"))
    from kc_image import Image
    esp = (args.runtime / "esp").resolve()
    record = json.loads((args.runtime / "platform.json").read_bytes())
    plan = json.loads(args.kernel.with_suffix(".json").read_bytes())
    diagnostic_policy(plan, {"com.apple.security.Image4": TRAPS["com.apple.security.Image4"]})
    image, targets = inspect_kernel(args.kernel, 4096, expected_traps=plan["stubbed"])
    digest = plan["candidate_sha256"]

    def verify_esp():
        hashes = {p.relative_to(esp).as_posix(): sha(p) for p in esp.rglob("*") if p.is_file()}
        require(record["page"] == 4096 and record["runtime"]["model"] == "iPhone17,1"
                and hashes == record["sha256"] and hashes[KERNEL] == digest,
                "expected unchanged 4 KiB runtime ESP")

    verify_esp()
    family = Image(image.data, image.entries["com.apple.iokit.IOStorageFamily"][1])
    kernel = Image(image.data, image.entries["com.apple.kernel"][1])
    symbols, fixups = kernel.symbols(), image.fixups()
    names = {name: va for va, labels in symbols.items() for name in labels}
    stop, service = names["_IOFindBSDRoot"], names["__ZN9IOService10gMetaClassE"]
    table, getter = dispatch(family, fixups, symbols)
    meta, init = identify(family, fixups, getter, service)
    out = args.out.resolve()
    out.mkdir(parents=True)
    run(upstream / "scripts/qemu-entry/gdb-stop.py", hex(stop), "--also-stop", hex(names["_panic"]),
        "--also-stop", hex(names[TRAP]),
        "--fixture", out, "--esp", esp, "--kernel", esp / KERNEL, "--system-registers",
        "--timeout", 65, "--qemu-accel", "tcg", "--smp", 2, "--gic-version", 3,
        "--qemu-ramfb", "--qemu-memory-mib", 1024, "--read-memory", f"{meta:x}:50",
        "--read-memory", f"{service:x}:50", "--inspect-kernel-range", f"{meta:x}:50",
        "--inspect-kernel-range", f"{service:x}:50")
    verify_esp()
    pa, _, _ = handoff((out / "gdb-uart.log").read_text("utf8", errors="replace"), image.base, targets["entry"])
    path = out / "gdb-stop.json"
    report = json.loads(path.read_bytes())
    sizes = observe(report, digest, stop, meta, service)
    physical = {hex(va): physical_address(report, va, image.base - pa) for va in (meta, service)}
    result = dict(upstream=revision(upstream), kernel=digest, gdb_sha256=sha(path),
                  root_lookup=hex(stop), vtable=hex(table), authenticated_slots=190, pure_slots=PURE,
                  initializer=hex(init), metaclass=hex(meta), parent=hex(service), live_sizes=sizes,
                  physical=physical, transport_verified=False, first_read_verified=False)
    (out / "storage.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf8")
    print(json.dumps(result))


if __name__ == "__main__":
    main()

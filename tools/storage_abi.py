"""Build-only arm64e IOBlockStorageDevice and VirtioMmioBlock interface check."""
import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tomllib

from official_boot import DEVICE, require, sha
from storage_metadata import PURE

BASE = "IOBlockStorageDevice"
DRIVER = "NativeVirtioBlock"
COMPONENT = "VirtioMmioBlock"


def stage(destination):
    """Select the QEMU component in a disposable device directory, without enabling it in XNU."""
    require(not destination.resolve().is_relative_to(DEVICE), "stage outside the device checkout")
    shutil.copytree(DEVICE, destination, ignore=shutil.ignore_patterns(".git", "__pycache__", "out"))
    path = destination / "board.toml"
    text = path.read_text(encoding="utf8")
    expected = tomllib.loads(text)
    for group, key, value in (("components", "include", COMPONENT),
                              ("kernel", "archives", "component:" + COMPONENT)):
        items = expected[group][key]
        require(value not in items, "component already present in the device build")
        items.append(value)
        # Other kernel arrays can precede archives. Select only the requested table.
        start = text.index("[" + group + "]")
        end = text.index("\n[", start)
        section = text[start:end]
        section, count = re.subn(rf"(?m)^{key} = \[[^\]]*\]", f"{key} = {json.dumps(items)}", section)
        require(count == 1, "ambiguous board setting " + key)
        text = text[:start] + section + text[end:]
    require(tomllib.loads(text) == expected, "unexpected change to the QEMU build inputs")
    path.write_text(text, encoding="utf8")


def object_info(data, cls):
    """Resolve vtable relocations from an arm64e MH_OBJECT, without binding or executing it."""
    magic, cpu, subtype, kind, count, size = struct.unpack_from("<6I", data)
    require((magic, cpu, subtype & 255, kind) == (0xfeedfacf, 0x100000c, 2, 1), "expected arm64e object")
    at, end = 32, 32 + size
    sections, table, version = [], None, None
    require(end <= len(data), "truncated load commands")
    for _ in range(count):
        cmd, length = struct.unpack_from("<II", data, at)
        require(length >= 8 and at + length <= end, "invalid load command")
        if cmd == 0x19:
            n, = struct.unpack_from("<I", data, at + 64)
            require(length == 72 + n * 80, "invalid section list")
            for i in range(n):
                sections.append(struct.unpack_from("<QQ4I", data, at + 72 + i * 80 + 32))
        elif cmd == 2:
            require(table is None and length == 24, "ambiguous symbol table")
            table = struct.unpack_from("<4I", data, at + 8)
        elif cmd == 0x32:
            require(version is None and length >= 24, "ambiguous deployment")
            version = struct.unpack_from("<II", data, at + 8)
        at += length
    require(at == end and table and version == (2, 27 << 16), "expected iOS 27.0 deployment")
    sy, n, st, strings = table
    require(sy + n * 16 <= len(data) and st + strings <= len(data), "truncated symbols")
    symbols, locations, imports = [], [], []
    for index in range(n):
        ix, flags, section, _, va = struct.unpack_from("<IBBHQ", data, sy + index * 16)
        name = data[st + ix:data.index(b"\0", st + ix, st + strings)].decode()
        symbols.append(name)
        if flags & 0xef == 1 and section == 0 and va == 0:
            imports.append(name)
        if name == f"__ZTV{len(cls)}{cls}" and flags & 0xee == 0x0e:
            locations.append((section, va))
    require(len(locations) == 1 and 0 < locations[0][0] <= len(sections), "missing or ambiguous vtable")
    section, va = locations[0]
    start, extent, offset, _, reloc, nreloc = sections[section - 1]
    require(start <= va < start + extent and offset + extent <= len(data)
            and reloc + nreloc * 8 <= len(data), "truncated vtable section")
    slots = {}
    for i in range(nreloc):
        address, info = struct.unpack_from("<II", data, reloc + i * 8)
        # External, absolute, 8-byte UNSIGNED or AUTHENTICATED_POINTER relocations.
        if (info >> 24) & 15 != 14 or info >> 28 not in (0, 11):
            continue
        index = info & 0xffffff
        require(index < n and address + 8 <= extent and address not in slots, "invalid slot relocation")
        slots[address] = (symbols[index], info >> 28)
    result, attributes = [], []
    position = va - start + 16
    while position in slots:
        result.append(slots[position])
        word, = struct.unpack_from("<Q", data, offset + position)
        if slots[position][1] == 11:
            # LLVM AArch64MachObjectWriter encodes the relocation metadata in
            # place. Retain the same field order as XnuPrelink Image.fixups()[site][1:].
            require(word >> 51 == 1 << 12 and word & 0xffffffff == 0,
                    "unexpected authenticated method relocation or nonzero addend")
            attributes.append((1, word >> 49 & 3, word >> 32 & 0xffff, word >> 48 & 1))
        else:
            require(word == 0, "unexpected method addend")
            attributes.append((0, None, None, None))
        position += 8
    require(result, "no method relocations")
    return result, attributes, sorted(imports)


def compare(base, driver, demangle):
    require(len(base) == len(driver) == 190, "unexpected block dispatch length")
    require([i for i, (name, _) in enumerate(base) if name == "___cxa_pure_virtual"] == PURE,
            "abstract method positions changed")
    readable = demangle(sorted({name for name, _ in base + driver}))
    overrides = []
    for index, ((original, kind), (actual, concrete_kind)) in enumerate(zip(base, driver)):
        require(kind == concrete_kind, f"relocation kind mismatch at slot {index}")
        if index not in PURE and original == actual:
            continue
        require(actual.startswith((f"__ZN{len(DRIVER)}{DRIVER}", f"__ZNK{len(DRIVER)}{DRIVER}")),
                f"unexpected implementation at slot {index}")
        if index not in PURE and index not in (0, 1):
            a, b = readable[original].partition("::"), readable[actual].partition("::")
            require(a[1] and b[1] and a[2] == b[2], f"override signature mismatch at slot {index}")
        overrides.append(index)
    return overrides


def demangle(names):
    output = subprocess.check_output(["xcrun", "c++filt"], text=True,
                                     input="".join(name[1:] + "\n" for name in names))
    return dict(zip(names, output.splitlines(), strict=True))


def reference_command(record, tree, source, dest):
    # Follow upstream audit-storage-interface.py, preserving the real XNU target and ABI flags.
    command, args = [], iter(record["arguments"])
    for arg in args:
        if arg == record["file"]:
            command.append(str(source))
        elif arg == "-o":
            next(args)
            command.extend(["-o", str(dest)])
        elif arg in ("-MF", "-MJ"):
            next(args)
        elif arg == "-Xclang":
            option = next(args)
            if not option.startswith("-W"):
                command.extend([arg, option])
        elif arg not in ("-MD", "-MP") and not arg.startswith("-W"):
            command.append(arg)
    require(command.count(str(source)) == command.count(str(dest)) == 1, "unexpected compile record")
    return command + ["-I", str(tree / "build/storage-abi/include"), "-I", str(tree / ".cache/xnu-work/osfmk"),
                      "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-deprecated-declarations",
                      "-Wno-c99-designator", "-Wno-reorder-init-list", "-Wno-unnecessary-virtual-specifier",
                      "-Wno-deprecated-enum-enum-conversion"]


def audit(tree, output):
    obj = tree / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    require((obj / ".page-size-mode").read_text().strip() == "0", "expected 4 KiB XNU record")
    kernel = tree.parent / "kernel/kernel.macho"
    require(b"__ZTV17NativeVirtioBlock" not in kernel.read_bytes(), "expected an isolated driver archive")
    record = json.loads((obj / "iokit/DEVELOPMENT/IOPlatformExpert.cpo.json").read_text().strip().rstrip(","))
    storage = tree / "refer/IOStorageFamily"
    source = storage / (BASE + ".cpp")
    ref = tree / "build/storage-abi/IOBlockStorageDevice-reference.o"
    driver = tree / "build/virtio-mmio-block/NativeVirtioBlock.o"
    headers = json.loads((tree / "build/storage-abi/headers.json").read_bytes())
    require(sha(storage / (BASE + ".h")) == headers["headers"][BASE + ".h"], "storage header mismatch")
    subprocess.run(reference_command(record, tree, source, ref), cwd=record["directory"], check=True)
    base, base_attributes, _ = object_info(ref.read_bytes(), BASE)
    concrete, driver_attributes, imports = object_info(driver.read_bytes(), DRIVER)
    overrides = compare(base, concrete, demangle)
    result = dict(upstream=subprocess.check_output(["git", "-C", str(tree.parents[4]), "rev-parse", "HEAD"],
                                                   text=True).strip(), page=4096, source=headers["source_revision"],
                  native=sha(kernel), base_source=sha(source),
                  driver_source=sha(tree / "drivers" / COMPONENT / (DRIVER + ".cpp")),
                  reference_object=sha(ref), driver_object=sha(driver), overrides=overrides,
                  base=base, driver=concrete, base_attributes=base_attributes,
                  driver_attributes=driver_attributes, driver_imports=imports, linked=False, runtime_verified=False)
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf8")
    print(f"{len(base)} source slots, {len(PURE)} abstract methods, {len(overrides)} overrides")
    print(f"{len(imports)} driver imports, {sum(BASE in name for name in imports)} storage class references")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--stage", type=Path)
    mode.add_argument("--tree", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.stage:
        stage(args.stage)
    else:
        if not args.output:
            parser.error("--tree requires --output")
        audit(args.tree.resolve(), args.output)

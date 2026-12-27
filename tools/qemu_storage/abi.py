"""Build-only arm64e IOBlockStorageDevice and VirtioMmioBlock interface check."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tomllib

from extract import check as require
from check_board import ROOT as DEVICE

PURE = [168, 169, 170, *range(172, 182), 184]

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


def object_info(data, cls, *, ios=27):
    """Resolve vtable relocations from an arm64e MH_OBJECT, without binding or executing it."""
    require(ios in (26, 27) and len(data) >= 32, "invalid storage target or header")
    magic, cpu, subtype, kind, count, size = struct.unpack_from("<6I", data)
    require((magic, cpu, subtype & 0xffffff, kind) == (0xfeedfacf, 0x100000c, 2, 1), "expected arm64e object")
    at, end = 32, 32 + size
    sections, table, version = [], None, None
    require(end <= len(data), "truncated load commands")
    for _ in range(count):
        require(at + 8 <= end, "truncated storage load command")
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
    require(at == end and table and version == (2, ios << 16), f"expected iOS {ios}.0 deployment")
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


def compare_methods(base, concrete, expected_overrides, record):
    """Check actual method declarations without borrowing another build's page size or identity."""
    require(len(base) == len(concrete) == 190, "unexpected method count")
    local = record["local_slots"]
    names, overrides, storage = [], [], []
    for i, ((method, kind), (actual, driver_kind)) in enumerate(zip(base, concrete)):
        require(kind == driver_kind == 11, "expected authenticated arm64e method relocations")
        if method != actual:
            require(re.match(r"__ZNK?17NativeVirtioBlock", actual), "unexpected driver method owner")
            overrides.append(i)
        if i in local:
            require(re.match(r"__ZNK?20IOBlockStorageDevice", method), "unexpected local method owner")
            names.append(None)
            storage.append(method)
        else:
            names.append(method)
    require(overrides == expected_overrides and set(PURE) <= set(overrides), "incomplete driver overrides")
    require(hashlib.sha256(json.dumps(names).encode()).hexdigest() == record["methods_sha256"],
            "inherited or abstract method differs from the collection")
    return dict(overrides=overrides, local_declarations=storage, relocation_kind=11,
                inherited_and_pure_sha256=record["methods_sha256"])

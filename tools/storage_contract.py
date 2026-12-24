"""Check D93AP block class inheritance and base calls without modifying a collection."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import tomllib

from official_boot import DEVICE, PROFILE, require, sha
from storage_metadata import CLASSES, PURE, dispatch, family_tables, identify

FAMILY = "com.apple.iokit.IOStorageFamily"
CHILD = "IOUserBlockStorageDevice"
OVERRIDES = (0, 1, 7, 21, 33, 44)


def compare_source(probe, record):
    """Compare the isolated compiler report to independently decoded D93AP slots."""
    require(probe["page"] == 4096 and not probe["linked"] and not probe["runtime_verified"],
            "expected an unlinked 4 KiB compiler report")
    result = {key: probe[key] for key in ("upstream", "source", "page", "native", "base_source",
              "driver_source", "reference_object", "driver_object", "linked", "runtime_verified")}
    return result | compare_methods(probe["base"], probe["driver"], probe["overrides"], record)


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


def compare_imports(probe, record, symbols):
    """Inventory symbol names only. Matching a kernel label does not establish a usable binding."""
    for key in ("base_attributes", "driver_attributes"):
        rows = probe[key]
        require(len(rows) == 190 and hashlib.sha256(json.dumps(rows).encode()).hexdigest() ==
                record["attributes_sha256"], "method metadata differs from D93AP: " + key)
    imports = probe["driver_imports"]
    require(imports and sorted(set(imports)) == imports, "missing or duplicate object imports")
    require(not any(name.endswith(("IOBlockStorageDeviceD1Ev", "IOBlockStorageDeviceD0Ev"))
                    for name in imports), "driver calls an abstract destructor")
    labels = Counter(name for names in symbols.values() for name in names)
    carried = {i: row[0] for i, row in enumerate(probe["driver"]) if i not in probe["overrides"]}
    require(set(carried.values()) <= set(imports), "inherited driver methods missing from imports")
    family = [name for name in imports if "IOBlockStorageDevice" in name]
    remaining = [name for name in imports if name not in family]
    return dict(import_count=len(imports), imports_sha256=hashlib.sha256(json.dumps(imports).encode()).hexdigest(),
                storage_imports=family, local_method_slots=[i for i, name in carried.items() if name in family],
                unique_kernel_labels=sum(labels[name] == 1 for name in remaining),
                other_unconfirmed=[name for name in remaining if labels[name] != 1],
                attributes_sha256=record["attributes_sha256"])


def inheritance(rows, parent, symbols, starts):
    require(len(rows) == 190 and len(parent) == 168, "unexpected block or IOService dispatch length")
    shared, local, methods = [], [], []
    for i, row in enumerate(rows):
        target = row[0]
        require(row[1], "missing authenticated method slot")
        if i < len(parent):
            require(row[1:] == parent[i][1:], "IOService slot metadata differs")
        if i < len(parent) and i not in OVERRIDES:
            require(target == parent[i][0] and len(symbols.get(target, [])) == 1, "wrong inherited method")
            shared.append(i)
            methods.append(symbols[target][0])
        elif i in PURE:
            require(symbols.get(target) == ["___cxa_pure_virtual"], "wrong abstract slot")
            methods.append("___cxa_pure_virtual")
        else:
            require(target in starts and target not in symbols, "expected a storage method entry")
            local.append(i)
            methods.append(None)
    require(len(shared) == 162 and len(local) == 14, "unexpected storage dispatch split")
    return methods, local


def constructors(family, starts, tables):
    from kc_image import scan
    # The protected constructors first call the parent and then install the
    # class vtable address point (+16). Identify each via its own table.
    result = {}
    shape = [0xd503245f, 0xd503237f, 0xa9bf7bfd, 0x910003fd, 0x94000000,
             0x90000010, 0x91000210, 0x91004210, 0xaa0003f1, 0xf2f9b431,
             0xdac10a30, 0xf9000010, 0xa8c17bfd, 0xd65f0fff]
    for pc, end in zip(starts, starts[1:]):
        if end - pc != len(shape) * 4:
            continue
        calls, refs, words = scan(family.read(pc, end - pc), pc)
        if words != shape or len(refs) != 1 or refs[0][1] not in tables:
            continue
        table = refs[0][1]
        require(table not in result and len(calls) == 1 and calls[0][2], "ambiguous base constructor")
        result[table] = (pc, calls[0][1])
    require(result.keys() == set(tables), "missing block or child constructor")
    return result


def child_destructor(complete, deleting):
    # The complete destructor tail-calls D2. The deleting destructor calls
    # the same D2 before releasing storage. Neither address comes from proximity.
    require(len(complete) == 1 and not complete[0][2] and len(deleting) == 2
            and deleting[0][2] and not deleting[1][2] and complete[0][1] == deleting[0][1]
            and deleting[1][1] != complete[0][1], "child destructors disagree on the base call")
    return complete[0][1]


def check_thunk(family, pc, fixups, symbols, expected):
    from kc_image import scan
    _, refs, shape = scan(family.read(pc, 16), pc)
    require(shape == [0x90000011, 0x91000231, 0xf9400230, 0xd71f0a11] and len(refs) == 1,
            "unexpected arm64e import thunk")
    row = fixups[refs[0][1]]
    require(row[1] and expected in symbols.get(row[0], []), "wrong IOService import")


def contract(kernel, family, fixups):
    from kc_image import scan
    symbols = kernel.symbols()
    names = {n: va for va, labels in symbols.items() for n in labels}
    base, getter = dispatch(family, fixups, symbols)
    addresses, _ = identify(family, fixups, getter, names["__ZN9IOService10gMetaClassE"],
                            CLASSES | {CHILD: ("IOBlockStorageDevice", 280)})
    starts = family.function_starts()
    ends = dict(zip(starts, starts[1:]))
    children = []
    for table, targets in family_tables(family, fixups):
        pc = targets[7]
        if pc not in ends or ends[pc] - pc != 16:
            continue
        _, refs, shape = scan(family.read(pc, 16), pc)
        if (shape == [0xd503245f, 0x90000000, 0x91000000, 0xd65f03c0]
                and len(refs) == 1 and refs[0][1] == addresses[CHILD]):
            children.append((table, targets))
    require(len(children) == 1, "missing or ambiguous IOUserBlockStorageDevice dispatch")
    child, targets = children[0]
    parent = names["__ZTV9IOService"] + 16
    require(parent + 168 * 8 not in fixups, "unexpected additional IOService method")
    rows = [fixups[base + 16 + i * 8] for i in range(190)]
    inherited = [fixups[parent + i * 8] for i in range(168)]
    methods, local = inheritance(rows, inherited, symbols, set(starts))
    ctors = constructors(family, starts, (base, child))
    c2, service_ctor = ctors[base]
    require(ctors[child][1] == c2, "child does not use the base constructor")
    check_thunk(family, service_ctor, fixups, symbols, "__ZN9IOServiceC2EPK11OSMetaClass")

    def function(pc):
        return scan(family.read(pc, ends[pc] - pc), pc)

    complete, deleting = targets[:2]
    d2 = child_destructor(function(complete)[0], function(deleting)[0])
    calls, _, shape = function(d2)
    require(shape == [0xd503245f, 0x14000000] and len(calls) == 1, "unexpected base destructor")
    check_thunk(family, calls[0][1], fixups, symbols, "__ZN9IOServiceD2Ev")
    require(all(family.read(row[0], 8) == struct.pack("<II", 0xd503245f, 0xd4200020)
                and d2 != row[0] for row in rows[:2]), "unexpected abstract destructors")
    attributes = [row[1:] for row in rows]
    return dict(block_table=hex(base), child_table=hex(child), child_meta=hex(addresses[CHILD]),
                child_ctor=hex(ctors[child][0]), child_complete=hex(complete), child_deleting=hex(deleting),
                base_ctor=hex(c2), base_dtor=hex(d2), inherited=162, overrides=list(OVERRIDES),
                local_slots=local, pure_slots=PURE, methods_sha256=hashlib.sha256(json.dumps(methods).encode()).hexdigest(),
                attributes_sha256=hashlib.sha256(json.dumps(attributes).encode()).hexdigest())


def inspect(path, stock, expected, original_fixups, probe=None):
    from kc_image import Image
    plan = json.loads(path.with_suffix(".json").read_bytes())
    require(plan["inputs"]["kernelcache_sha256"] == expected and sha(path) == plan["candidate_sha256"],
            "wrong collection provenance")
    img = Image(path.read_bytes())
    kernel = Image(img.data, img.entries["com.apple.kernel"][1])
    family = Image(img.data, img.entries[FAMILY][1])
    text = next(s for s in family.segments if s["name"] == "__TEXT_EXEC")
    require(family.read(text["va"], text["filesize"]) == stock, "storage executable differs from D93AP")
    fixups = img.fixups()
    result = contract(kernel, family, fixups)
    for name in ("block_table", "child_table"):
        for index in range(190):
            site = int(result[name], 16) + 16 + 8 * index
            original = original_fixups[site]
            require(fixups[site][1:] == original[1:], "storage relocation attributes changed")
            if text["va"] <= original[0] < text["va"] + text["filesize"]:
                require(fixups[site][0] == original[0], "storage method target changed")
    if probe and "driver_imports" in probe:
        result["object_imports"] = compare_imports(probe, result, kernel.symbols())
    return dict(page=plan["page_size"], kernel=plan["candidate_sha256"], **result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    parser.add_argument("--phone", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True, action="append")
    parser.add_argument("--objects", type=Path, help="Cross-check an unlinked storage-abi.json report")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.upstream / "kits/XnuPrelink"))
    from kc_image import Image
    profile = tomllib.loads((DEVICE / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))
    digest = profile["kernel"]["prelink"]["kernelcache_sha256"]
    require(sha(args.phone) == digest, "expected 24A446 D93AP")
    original = Image(args.phone.read_bytes())
    ext = Image(original.data, original.entries[FAMILY][1])
    segment = next(s for s in ext.segments if s["name"] == "__TEXT_EXEC")
    code = ext.read(segment["va"], segment["filesize"])
    original_fixups = original.fixups()
    probe = json.loads(args.objects.read_bytes()) if args.objects else None
    entries = [inspect(path, code, digest, original_fixups, probe) for path in args.kernel]
    require(len({row["kernel"] for row in entries}) == len(entries), "duplicate input")
    observations = [{k: v for k, v in entry.items() if k not in ("page", "kernel")} for entry in entries]
    require(all(row == observations[0] for row in observations), "storage contracts differ between builds")
    report = dict(stock=digest, text_sha256=hashlib.sha256(code).hexdigest(), text_bytes=len(code),
                  inputs={row["kernel"]: row["page"] for row in entries}, **observations[0])
    if args.objects:
        report["source_comparison"] = compare_source(probe, report)
        report["source_comparison"]["report_sha256"] = sha(args.objects)
    with args.out.open("x", encoding="utf8") as out:
        json.dump(report, out, indent=2)
        out.write("\n")
    print(f"{len(entries)} D93AP collections checked, no driver linked or executed")

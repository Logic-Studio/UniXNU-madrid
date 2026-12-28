"""Build a separate iOS IOBlockStorageDevice client and compare its actual dispatch table."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

import build_drivers
import hid_abi as abi
import hid_link
import hid_target as target
from check_board import DEVICE, UPSTREAM
from fileset_budget import object_usage
from wiring import require

FAMILY = "IOStorageFamily"
PROVIDER = "com.apple.iokit." + FAMILY
PUBLIC = "IOKit/storage/IOBlockStorageDevice.h"
HEADER = "afe6609327355c84a70f764c55291d41931e47dedbfb49dc9a2b3601902cdd9c"
HEADERS = {PUBLIC: HEADER,
           "IOKit/storage/IOMedia.h": "f8d96b002ec37bdc32e8b715394b8324e399f73ede88ac5d2d9770780e7a3bab",
           "IOKit/storage/IOStorage.h": "28a83281984b4ba81e1bbb2455b6e55c3881095de06c5b92c32d1b64536da123"}
TABLE = "__ZTV20IOBlockStorageDevice"
METHODS = "ee50180a12dfe77d1aad5d225ef8608482be83c6a61be8411965f183be13f434"
TEXT = "5690500a7824dda43ddbd6d6255d019cef89acd925d03a4c6d92410c4a0fc5f1"
CLIENT = target.Client("MadridRootDevice", "root-device",
                       frozenset(("_madrid_roots_open", "_madrid_roots_close")),
                       frozenset(("_madrid_root_blocks", "_madrid_root_read")))
SLOTS, INSTANCE = 190, 144
PURE = {168, 169, 170, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 184}
OVERRIDES = PURE | {0, 1, 7, 14}  # destructors, getMetaClass, free
OWNED = {21, 33, 44, 171, 182, 183, 185, 186, 187, 188, 189}


def dispatch(raw):
    # Clang may emit the 13 inline overrides as N_SECT locals in __TEXT,__text.
    methods = abi.dispatch_slots(CLIENT, raw, SLOTS, local_slots=PURE - {184})
    names = [name for name, _ in methods]
    require(sha256("\n".join(names).encode("ascii")).hexdigest() == METHODS
            and {i for i, n in enumerate(names) if CLIENT.name in n} == OVERRIDES,
            "storage method order, implementation or prototype")
    return methods


def check_headers(headers):
    for name, digest in HEADERS.items():
        require(headers.get(name) == digest, "mismatched storage header " + name)
    require("TargetConditionals.h" in headers and all(re.fullmatch("[0-9a-f]{64}", h) for h in headers.values()),
            "storage SDK header provenance")


def describe(raw, kernel, headers):
    check_headers(headers)
    defined, imports = target.symbols(CLIENT, raw)
    native = abi.kernel_names(kernel)
    require(CLIENT.entries | {CLIENT.vtable} <= defined and CLIENT.bridge <= imports & native.keys()
            and not (CLIENT.entries | {CLIENT.vtable}) & native.keys(), "storage kernel boundary")
    methods = dispatch(raw)
    required = imports - native.keys()
    require(TABLE in required and len(required) == len(OWNED)+4 and all("20IOBlockStorageDevice" in n for n in required),
            "storage family import set " + str(sorted(required)))
    require({i for i, (n, _) in enumerate(methods) if n in required} == OWNED
            and "___cxa_pure_virtual" not in imports, "abstract storage implementation")
    sources = (CLIENT.source, DEVICE/"drivers/MadridRootDevice.h", DEVICE/"drivers/MadridStorage.h")
    return dict(sources={p.name: sha256(p.read_bytes()).hexdigest() for p in sources},
                object_sha256=sha256(raw).hexdigest(), sections=object_usage(raw), revision=target.revision(FAMILY),
                triple=build_drivers.TRIPLE, imports=sorted(imports), headers=headers,
                slots=SLOTS, overrides=sorted(OVERRIDES), installed=False, hardware_tested=False)


def audit(directory, native):
    raw = (directory/CLIENT.obj).read_bytes()
    report = json.loads((directory/"root-device.json").read_bytes())
    require(report == describe(raw, native, report["headers"]), "root device object mismatch")
    return raw


def provider(collection):
    from kc_image import Image
    image = Image(collection.data, collection.entries[PROVIDER][1])
    kernel = Image(collection.data, collection.entries["com.apple.kernel"][1])
    names = abi.kernel_names(kernel)
    pointers = collection.fixups()
    section = abi.section(image, "__DATA_CONST", "__const")
    code = abi.section(image, "__TEXT_EXEC", "__text")
    require(sha256(image.read(code["va"], code["size"])).hexdigest() == TEXT, "IOStorageFamily code")
    pure = names["___cxa_pure_virtual"]
    options = []
    for first in range(section["va"]+16, section["va"]+section["size"]-8*SLOTS+1, 8):
        if first in pointers and first-8 not in pointers and first-16 not in pointers and first+8*SLOTS not in pointers:
            entries = [pointers.get(first+8*i) for i in range(SLOTS)]
            if all(p and (p[0] == pure) == (i in PURE) for i, p in enumerate(entries)):
                options.append((first, entries))
    table, rows = abi.one(options, "IOBlockStorageDevice table")
    base = names["__ZTV9IOService"] + 16
    require(image.read(table-16, 16) == bytes(16) and base+8*abi.SERVICE_SLOTS not in pointers,
            "storage base class table")
    starts = set(image.function_starts())
    for i, row in enumerate(rows):
        if i in OWNED | {0, 1, 7}:
            require(row[0] in starts and abi.inside(code, row[0], 4), "storage method outside family")
        elif i not in PURE:
            require(i < abi.SERVICE_SLOTS and pointers.get(base+i*8) == row, "storage inheritance")
    special = abi.class_metadata(image, pointers, table, rows[7][0], starts, names, "IOBlockStorageDevice", INSTANCE)
    # class_metadata verified the exact vtable reference in the base constructor.
    special[TABLE] = table - 16
    return image, rows, special, names


def inspect(collection, raw):
    image, rows, family, native = provider(collection)
    _, imports = target.symbols(CLIENT, raw)
    methods = dispatch(raw)
    for i, ((name, tag), row) in enumerate(zip(methods, rows, strict=True)):
        require(row[1:] == (1, 0, tag, 1), f"storage method prototype {i}")
        if i in OVERRIDES:
            require(name not in imports, f"missing root override {i}")
        elif i in OWNED:
            require(name not in family and name in imports and "20IOBlockStorageDevice" in name,
                    f"storage method {i}")
            family[name] = row[0]
        else:
            require(native.get(name) == row[0], f"IOService method {i}")
    require(imports - native.keys() == family.keys(), "storage provider coverage")
    targets = {n: native[n] if n in native else family[n] for n in imports}
    relative = {n: va-image.base for n, va in family.items()}
    record = dict(provider=PROVIDER, text_sha256=TEXT, object_sha256=sha256(raw).hexdigest(),
                  map_sha256=sha256(json.dumps(relative, sort_keys=True).encode("ascii")).hexdigest(),
                  slots=len(rows), instance_bytes=INSTANCE, overrides=len(OVERRIDES),
                  inherited=SLOTS-len(OVERRIDES)-len(OWNED), provider_methods=len(OWNED),
                  provider_imports=len(family), kernel_imports=len(imports)-len(family),
                  installed=False, runtime_qualified=False, hardware_tested=False)
    return record, targets


def link_report(raw, record, digest):
    _, imports = target.symbols(CLIENT, raw)
    require(re.fullmatch("[0-9a-f]{64}", record["map_sha256"])
            and record == dict(provider=PROVIDER, text_sha256=TEXT, object_sha256=sha256(raw).hexdigest(),
                               map_sha256=record["map_sha256"], slots=190, instance_bytes=144,
                               overrides=18, inherited=161, provider_methods=11, provider_imports=15,
                               kernel_imports=len(imports)-15, installed=False, runtime_qualified=False,
                               hardware_tested=False), "storage dispatch evidence")
    return dict(linker="ld-classic -r", output="MH_OBJECT", fileset_sha256=digest,
                object_sha256=record["object_sha256"], map_sha256=record["map_sha256"],
                distinct_imports=len(imports), undefined=0, installed=False, runtime_qualified=False)


def link(directory, tree, candidate, raw, record, targets):
    output = directory/"storage-link.json"
    output.unlink(missing_ok=True)
    evidence = link_report(raw, record, sha256(candidate.data).hexdigest())
    hid_link.relocatable({CLIENT.label: raw}, targets, tree, (CLIENT,))
    output.write_text(json.dumps(evidence, indent=2, sort_keys=True)+"\n", encoding="utf8")


def compile_object(tree, source, out, temporary):
    require(build_drivers.identity(source) == target.revision(FAMILY) and not subprocess.check_output(
        ["git", "-C", source, "status", "--porcelain", "--untracked-files=all"]), "dirty IOStorageFamily source")
    recipe, cwd = target.kernel_recipe(tree)
    include = temporary/"include"
    headers = include/"IOKit/storage"
    headers.mkdir(parents=True)
    for path in sorted(source.glob("*.h")):
        shutil.copyfile(path, headers/path.name)
    sdk = Path(subprocess.check_output(["xcrun", "--sdk", "macosx", "--show-sdk-path"], text=True).strip())
    shutil.copyfile(sdk/"usr/include/TargetConditionals.h", include/"TargetConditionals.h")
    obj, deps = temporary/CLIENT.obj, temporary/"storage.d"
    cmd = build_drivers.service_command(recipe, tree, obj, CLIENT.source)
    cmd[1:1] = ["-I", str(include), "-idirafter", str(sdk/"System/Library/Frameworks/Kernel.framework/Versions/A/Headers")]
    cmd.extend(["-DMADRID_KERNEL=1", "-mgeneral-regs-only", "-MD", "-MF", str(deps)])
    subprocess.run(cmd, check=True, cwd=cwd)
    sys.path.insert(0, str(UPSTREAM/"kits/XnuPrelink"))
    from kc_image import Image
    kernel = Image((out/"madrid.development.macho").read_bytes())
    shutil.copyfile(obj, out/CLIENT.obj)
    report = describe(obj.read_bytes(), kernel, target.dependencies(deps, cwd, include))
    (out/"root-device.json").write_text(json.dumps(report, sort_keys=True, indent=2)+"\n", encoding="utf8")
    print("Compiled MadridRootDevice against IOStorageFamily, offline object only")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("tree", "family", "out"):
        cli.add_argument("--"+key, type=Path, required=True)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        compile_object(args.tree.resolve(), args.family.resolve(), args.out.resolve(), Path(tmp).resolve())

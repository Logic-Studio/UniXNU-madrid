"""Build and examine an isolated arm64e IOHIDDevice client from source."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib

import build_drivers
from check_board import DEVICE, PROFILE, UPSTREAM
from fileset_budget import object_usage
from wiring import require

SOURCE = DEVICE / "drivers/MadridDigitizer.cpp"
PUBLIC = "IOKit/hid/IOHIDDevice.h"
GENERATED = "HIDDriverKit/IOHIDDevice.h"
FAMILY = "IOHIDFamily"
OBJECT = "MadridDigitizer.o"
BRIDGE = {"_madrid_hid_" + key for key in ("irq_open", "descriptor", "feature", "irq", "retry", "close")}
ENTRY = {"_madrid_digitizer_" + key for key in ("open", "irq", "retry", "close")}
VTABLE = "__ZTV15MadridDigitizer"


def revision():
    profile = tomllib.loads((DEVICE / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))
    pins = [s for s in profile["source"] if s["name"] == FAMILY]
    lock = tomllib.loads((DEVICE / "unixnu.lock").read_text("utf8"))["source"][FAMILY]["commit"]
    require(len(pins) == 1 and pins[0]["commit"] == lock and re.fullmatch("[0-9a-f]{40}", lock)
            and pins[0]["git"] == "https://github.com/apple-oss-distributions/IOHIDFamily.git",
            "IOHIDFamily lock and OS profile")
    return lock


def symbols(raw):
    """Read nlist_64 in the actual object, including private external definitions."""
    build_drivers.check_object_data(OBJECT, raw)
    count, extent = struct.unpack_from("<II", raw, 16)
    pos, table = 32, None
    for _ in range(count):
        cmd, size = struct.unpack_from("<II", raw, pos)
        if cmd == 2:  # LC_SYMTAB
            require(table is None and size == 24, "ambiguous symbol table")
            table = struct.unpack_from("<4I", raw, pos + 8)
        pos += size
    require(table, "missing symbol table")
    offset, n, start, length = table
    require(n and length and 32 + extent <= offset < offset + 16*n <= start < start + length <= len(raw)
            and raw[start] == 0, "invalid external symbol bounds")
    defined, imports = set(), set()
    for i in range(n):
        at, kind, section, _, value = struct.unpack_from("<IBBHQ", raw, offset + 16*i)
        if kind & 0xe0 or not kind & 1:  # STAB or local
            continue
        require(0 < at < length, "invalid symbol name")
        end = raw.find(b"\0", start + at, start + length)
        require(end > start + at, "unterminated symbol")
        name = raw[start + at:end].decode("ascii")
        if kind & 0xe == 0:
            require(section == value == 0, "unexpected common symbol")
            imports.add(name)
        elif kind & 0xe == 0xe:
            require(section, "missing external section")
            defined.add(name)
    require(not (defined & imports), "conflicting external symbol")
    return defined, imports


def describe(raw, kernel, headers):
    defined, imports = symbols(raw)
    require(ENTRY | {VTABLE} <= defined and BRIDGE <= imports, "Goodix entry points or HID bridge missing")
    native = {s for values in kernel.symbols().values() for s in values}
    required = sorted(imports - native)
    require(BRIDGE <= native and not (ENTRY | {VTABLE}) & native
            and any("11IOHIDDevice" in s for s in required), "incorrect family link boundary")
    require({PUBLIC, GENERATED, "TargetConditionals.h"} <= headers.keys()
            and all(re.fullmatch(r"[0-9a-f]{64}", h) for h in headers.values()), "HID header evidence")
    return dict(source=SOURCE.name, source_sha256=sha256(SOURCE.read_bytes()).hexdigest(),
                revision=revision(), headers=headers, triple=build_drivers.TRIPLE, object=OBJECT,
                sha256=sha256(raw).hexdigest(), sections=object_usage(raw), entries=sorted(ENTRY),
                vtable=VTABLE, imports=sorted(imports), missing_in_development=required,
                bridge=sorted(BRIDGE), linked=False, abi_qualified=False, hardware_tested=False)


def audit(raw, kernel, report):
    require(report == describe(raw, kernel, report["headers"]), "IOHIDFamily compile audit mismatch")
    return dict(sha256=report["sha256"], revision=report["revision"], imports=len(report["imports"]),
                missing_in_development=len(report["missing_in_development"]), bridge=len(BRIDGE),
                linked=False, abi_qualified=False, hardware_tested=False)


def dependencies(path, cwd, include):
    text = path.read_text("utf8").replace("\\\n", "")
    used = {}
    for item in shlex.split(text.split(":", 1)[1]):
        file = (cwd / item).resolve()
        if file.is_relative_to(include):
            name = file.relative_to(include).as_posix()
        elif file.as_posix().endswith("/" + GENERATED):
            name = GENERATED
        else:
            continue
        used[name] = sha256(file.read_bytes()).hexdigest()
    return used


def compile_object(tree, family, out, temp):
    require(build_drivers.identity(family) == revision() and not subprocess.check_output(
        ["git", "-C", family, "status", "--porcelain", "--untracked-files=all"]), "dirty IOHIDFamily source")
    recipe = tree / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json"
    record = json.loads(recipe.read_text("utf8").strip().rstrip(","))
    cwd = Path(record["directory"])
    build_drivers.check_object(cwd / "IOPlatformExpert.cpo")
    include = temp / "include"
    for source, name in (("IOHIDFamily", "IOKit/hid"), ("IOHIDSystem/IOKit/hidsystem", "IOKit/hidsystem")):
        headers = include / name
        headers.mkdir(parents=True)
        for path in sorted((family / source).glob("*.h")):
            shutil.copyfile(path, headers / path.name)
    sdk = Path(subprocess.check_output(["xcrun", "--sdk", "macosx", "--show-sdk-path"], text=True).strip())
    shutil.copyfile(sdk / "usr/include/TargetConditionals.h", include / "TargetConditionals.h")
    fallback = sdk / "System/Library/Frameworks/Kernel.framework/Versions/A/Headers"
    obj, deps = temp / OBJECT, temp / "digitizer.d"
    command = build_drivers.service_command(record, tree, obj, SOURCE)
    command[1:1] = ["-I", str(include), "-idirafter", str(fallback)]
    command.extend(["-mgeneral-regs-only", "-MD", "-MF", str(deps)])
    for name in ("drivers/NativeIOA2Audio/include", "drivers/QcomGeniSpi", "kits/ArmSmmu4K", "refer/QcomQshSensors"):
        command.extend(["-I", str(tree / name)])
    subprocess.run(command, check=True, cwd=cwd)
    sys.path.insert(0, str(UPSTREAM / "kits/XnuPrelink"))
    from kc_image import Image
    kernel = Image((out / "madrid.development.macho").read_bytes())
    raw = obj.read_bytes()
    report = describe(raw, kernel, dependencies(deps, cwd, include))
    shutil.copyfile(obj, out / OBJECT)
    (out / "digitizer.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf8")
    print("Goodix IOHIDDevice compile audit", audit(raw, kernel, report))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for arg in ("tree", "family", "out"):
        cli.add_argument("--" + arg, type=Path, required=True)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as scratch:
        compile_object(args.tree.resolve(), args.family.resolve(), args.out.resolve(), Path(scratch).resolve())

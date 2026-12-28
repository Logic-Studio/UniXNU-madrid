"""Build and examine isolated arm64e IOHIDDevice clients from source."""
import argparse
from dataclasses import dataclass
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

PUBLIC = "IOKit/hid/IOHIDDevice.h"
GENERATED = "HIDDriverKit/IOHIDDevice.h"
FAMILY = "IOHIDFamily"


@dataclass(frozen=True)
class Client:
    name: str
    label: str
    entries: frozenset
    bridge: frozenset

    @property
    def source(self):
        return DEVICE / "drivers" / (self.name + ".cpp")

    @property
    def obj(self):
        return self.name + ".o"

    @property
    def vtable(self):
        return "__ZTV" + str(len(self.name)) + self.name


DIGITIZER = Client("MadridDigitizer", "digitizer",
                   frozenset("_madrid_digitizer_" + key for key in ("open", "capture", "drain", "irq", "retry", "close")),
                   frozenset("_madrid_hid_" + key for key in ("irq_open", "descriptor", "feature", "irq", "retry", "close")) |
                   frozenset("_madrid_irq_" + key for key in ("arm", "capture", "drain", "stop")))
SENSOR = Client("MadridQshDevice", "qsh-device",
                frozenset("_madrid_qsh_device_" + key for key in ("open", "update", "offer", "drain", "close")),
                frozenset({"_madrid_sensor_hid_bind", "_madrid_sensor_hid_descriptor", "_madrid_sensor_hid_demand",
                           "_madrid_sensor_feature", "_madrid_sensor_interval", "_madrid_sensor_offer",
                           "_madrid_sensor_drain", "_sns_hid_kind"}))
CLIENTS = (DIGITIZER, SENSOR)


def revision(family=FAMILY):
    profile = tomllib.loads((DEVICE / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))
    pins = [s for s in profile["source"] if s["name"] == family]
    lock = tomllib.loads((DEVICE / "unixnu.lock").read_text("utf8"))["source"][family]["commit"]
    require(len(pins) == 1 and pins[0]["commit"] == lock and re.fullmatch("[0-9a-f]{40}", lock)
            and pins[0]["git"] == f"https://github.com/apple-oss-distributions/{family}.git",
            family + " lock and OS profile")
    return lock


def external_records(client, raw, *, local_methods=None):
    """Read nlist_64 and optionally collect class-local methods separately from exports."""
    build_drivers.check_object_data(client.obj, raw)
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
    require(n and length and 32 + extent <= offset < offset + 16*n <= start < start + length <= len(raw),
            "invalid external symbol bounds")
    # Apple ld64 LinkEditClassic.hpp StringPoolAtom reserves offset zero
    # with a space. Clang starts the pool with an empty string instead.
    prefix = 2 if length >= 2 and raw[start:start+2] == b" \0" else 1
    require(prefix == 2 or raw[start] == 0, "invalid external string pool")
    records = {}
    for i in range(n):
        at, kind, section, _, value = struct.unpack_from("<IBBHQ", raw, offset + 16*i)
        local = kind == 0xe and local_methods is not None
        if kind & 0xe0 or (not kind & 1 and not local):  # STAB or unrelated local
            continue
        require(prefix <= at < length, "invalid symbol name")
        end = raw.find(b"\0", start + at, start + length)
        require(end > start + at, "unterminated symbol")
        name = raw[start + at:end].decode("ascii")
        if local:
            stem = str(len(client.name)) + client.name
            if name.startswith(("__ZN"+stem, "__ZNK"+stem)):
                local_methods[i] = name, kind, section, value
            continue
        if kind & 0xe == 0:
            require(section == value == 0, "unexpected common symbol")
        elif kind & 0xe == 0xe:
            require(section, "missing external section")
        records[i] = name, kind & 0xe, section, value
    return records


def symbols(client, raw):
    records = external_records(client, raw)
    defined = {name for name, kind, _, _ in records.values() if kind == 0xe}
    imports = {name for name, kind, _, _ in records.values() if kind == 0}
    require(not (defined & imports), "conflicting external symbol")
    return defined, imports


def describe(client, raw, kernel, headers):
    defined, imports = symbols(client, raw)
    require(client.entries | {client.vtable} <= defined and client.bridge <= imports, client.name + " entry points or HID bridge missing")
    native = {s for values in kernel.symbols().values() for s in values}
    required = sorted(imports - native)
    require(client.bridge <= native and not (client.entries | {client.vtable}) & native
            and any("11IOHIDDevice" in s for s in required), "incorrect family link boundary")
    require({PUBLIC, GENERATED, "TargetConditionals.h"} <= headers.keys()
            and all(re.fullmatch(r"[0-9a-f]{64}", h) for h in headers.values()), "HID header evidence")
    return dict(source=client.source.name, source_sha256=sha256(client.source.read_bytes()).hexdigest(),
                revision=revision(), headers=headers, triple=build_drivers.TRIPLE, object=client.obj,
                sha256=sha256(raw).hexdigest(), sections=object_usage(raw), entries=sorted(client.entries),
                vtable=client.vtable, imports=sorted(imports), missing_in_development=required,
                bridge=sorted(client.bridge), linked=False, abi_qualified=False, hardware_tested=False)


def audit(client, raw, kernel, report):
    require(report == describe(client, raw, kernel, report["headers"]), "IOHIDFamily compile audit mismatch")
    return dict(sha256=report["sha256"], revision=report["revision"], imports=len(report["imports"]),
                missing_in_development=len(report["missing_in_development"]), bridge=len(client.bridge),
                linked=False, abi_qualified=False, hardware_tested=False)


def dependencies(path, cwd, include):
    # On macOS the temporary directory can be spelled /var or /private/var.
    include = include.resolve(strict=True)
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


def kernel_recipe(tree):
    recipe = tree / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json"
    record = json.loads(recipe.read_text("utf8").strip().rstrip(","))
    cwd = Path(record["directory"])
    build_drivers.check_object(cwd / "IOPlatformExpert.cpo")
    return record, cwd


def compile_objects(tree, family, out, temp):
    require(build_drivers.identity(family) == revision() and not subprocess.check_output(
        ["git", "-C", family, "status", "--porcelain", "--untracked-files=all"]), "dirty IOHIDFamily source")
    record, cwd = kernel_recipe(tree)
    include = temp / "include"
    for source, name in (("IOHIDFamily", "IOKit/hid"), ("IOHIDSystem/IOKit/hidsystem", "IOKit/hidsystem")):
        headers = include / name
        headers.mkdir(parents=True)
        for path in sorted((family / source).glob("*.h")):
            shutil.copyfile(path, headers / path.name)
    sdk = Path(subprocess.check_output(["xcrun", "--sdk", "macosx", "--show-sdk-path"], text=True).strip())
    shutil.copyfile(sdk / "usr/include/TargetConditionals.h", include / "TargetConditionals.h")
    fallback = sdk / "System/Library/Frameworks/Kernel.framework/Versions/A/Headers"
    sys.path.insert(0, str(UPSTREAM / "kits/XnuPrelink"))
    from kc_image import Image
    kernel = Image((out / "madrid.development.macho").read_bytes())
    for client in CLIENTS:
        obj, deps = temp / client.obj, temp / (client.label + ".d")
        command = build_drivers.service_command(record, tree, obj, client.source)
        command[1:1] = ["-I", str(include), "-idirafter", str(fallback)]
        command.extend(["-mgeneral-regs-only", "-MD", "-MF", str(deps)])
        for name in ("drivers/NativeIOA2Audio/include", "drivers/QcomGeniSpi", "kits/ArmSmmu4K", "refer/QcomQshSensors"):
            command.extend(["-I", str(tree / name)])
        subprocess.run(command, check=True, cwd=cwd)
        raw = obj.read_bytes()
        report = describe(client, raw, kernel, dependencies(deps, cwd, include))
        shutil.copyfile(obj, out / client.obj)
        (out / (client.label + ".json")).write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf8")
        print(client.name, "IOHIDDevice compile audit", audit(client, raw, kernel, report))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for arg in ("tree", "family", "out"):
        cli.add_argument("--" + arg, type=Path, required=True)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as scratch:
        compile_objects(args.tree.resolve(), args.family.resolve(), args.out.resolve(), Path(scratch).resolve())

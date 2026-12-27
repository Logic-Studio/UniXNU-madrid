"""Build an isolated QEMU-only source block transport using the XNU compile records."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tomllib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from check_board import ROOT as DEVICE, PROFILE
from extract import check as require
from stage5 import sha
from qemu_storage.abi import BASE, DRIVER, compare, compare_methods, demangle, object_info, reference_command, stage
from qemu_storage.policy import compile_verified, validate
from qemu_storage.software_aes import archive_objects

RECIPE = "device:tools/qemu_storage/build.py --archive"
ARCHIVE = "build/madrid-qemu-storage/libMadridQemuStorage.a"
REGISTRATION = "OSDefineMetaClassAndAbstractStructors(IOBlockStorageDevice,IOService)"
# Same source-class registration strategy as scripts/build-sheng-source-storage.py.
# Keep the C++ type name intact and give the new metaclass its own registry name.
LATE_BASE = """
extern "C" const OSMetaClass *madrid_block_parent(void);
OSDefineMetaClassWithInit(IOBlockStorageDevice, IOService, )
IOBlockStorageDevice::MetaClass::MetaClass()
    : OSMetaClass("MadridQemuBlockStorageDevice", madrid_block_parent(), sizeof(IOBlockStorageDevice)) {}
OSDefineAbstractStructors(IOBlockStorageDevice, IOService)
OSDefineOperatorMethods(IOBlockStorageDevice)
"""


def prepare(dest):
    stage(dest)
    board = dest / "board.toml"
    text = board.read_text("utf8")
    expected = tomllib.loads(text)
    entries = expected["kernel"]["archives"]
    require(entries[-1] == "component:VirtioMmioBlock", "missing driver recipe")
    before = json.dumps(entries)
    entries.append(RECIPE)
    updated = text.replace(before, json.dumps(entries))
    require(tomllib.loads(updated) == expected, "wrong staged archive order")
    board.write_text(updated, encoding="utf8")
    folder = dest / "patches/xnu"
    shutil.copyfile(HERE / "start.patch", folder / "madrid-qemu-storage.patch")
    series = folder / "series"
    series.write_text(series.read_text("utf8").rstrip() + "\nmadrid-qemu-storage.patch\n", encoding="utf8")


def defer(obj, cls):
    """Use the same LLVM late-initializer transformation as the arm64e source storage builder."""
    late = obj.with_suffix(".late.o")
    symbol = "__GLOBAL__sub_I_" + obj.stem + ".cpp"
    subprocess.run(["llvm-objcopy", "--remove-section=__DATA,__mod_init_func",
                    "--globalize-symbol=" + symbol, obj, late], check=True)
    names = subprocess.check_output(["llvm-nm", "--defined-only", "--extern-only", late], text=True)
    require(sum(line.endswith(" T " + symbol) for line in names.splitlines()) == 1, "missing late initializer")
    sections = subprocess.check_output(["llvm-objdump", "--section-headers", late], text=True)
    require("__mod_init_func" not in sections and "__init_offsets" not in sections, "automatic initializer remains")
    require(object_info(obj.read_bytes(), cls) == object_info(late.read_bytes(), cls),
            "late registration changed the method table or imports")
    return late


def build_page(work):
    stamp = work / "tree/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/.page-size-mode"
    require(work.name == "madrid" and stamp.read_text().strip() == "1", "arm64e 16 KiB required")
    return 16384


def build(tree):
    require(os.environ.get("XNU_OWNER_ROOT_TRUST", "0") == "0" and
            os.environ.get("XNU_SOURCE_STORAGE") == os.environ.get("XNU_OWNER_ROOT_AUDIT") == "1",
            "expected source storage and audit only")
    require(os.environ.get("XNU_EXTRA_LD_ARCHIVES") == "-Wl,-force_load," + str(tree / ARCHIVE),
            "unexpected link inputs")
    build_dir = tree / "build"
    out = (tree / ARCHIVE).parent
    out.mkdir(parents=True, exist_ok=True)
    obj = build_dir / "xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    page = build_page(tree.parent)
    record = json.loads((obj / "iokit/DEVELOPMENT/IOPlatformExpert.cpo.json").read_text().strip().rstrip(","))
    evidence = json.loads((DEVICE / "evidence/d93-storage-abi.json").read_bytes())
    abi = evidence["storage_objects"]
    storage = tree / "refer/IOStorageFamily"
    source = storage / (BASE + ".cpp")
    driver = build_dir / "virtio-mmio-block" / (DRIVER + ".o")
    require(sha(source) == abi["base_source"] and
            sha(tree / "drivers/VirtioMmioBlock" / (DRIVER + ".cpp")) == abi["driver_source"],
            "review the changed block sources first")
    headers = json.loads((build_dir / "storage-abi/headers.json").read_bytes())
    require(headers["source_revision"] == abi["source"] and
            sha(storage / (BASE + ".h")) == headers["headers"][BASE + ".h"], "unexpected storage headers")
    text = source.read_text("utf8")
    require(text.count(REGISTRATION) == 1, "unexpected class registration")
    local = out / source.name
    local.write_text(text.replace(REGISTRATION, LATE_BASE), encoding="utf8")

    verified = Path(os.environ["MADRID_QEMU_ROOT"]).resolve()

    def compile_cpp(path, *flags):
        dest = out / (path.stem + ".o")
        subprocess.run(reference_command(record, tree, path, dest) + list(flags), cwd=record["directory"], check=True)
        return dest

    base = compile_cpp(local)
    from root_media import root_uuid
    profile = tomllib.loads((DEVICE / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))
    root_uuid(profile)
    volume = profile["root"]["systemos_volume_uuid"]
    bridge = compile_cpp(HERE / "MadridQemuStorage.cpp", '-DMADRID_SYSTEMOS_UUID="' + volume + '"')
    original, attrs, _ = object_info(base.read_bytes(), BASE)
    concrete, actual, imports = object_info(driver.read_bytes(), DRIVER)
    changes = compare(original, concrete, demangle)
    expected = evidence["storage_contract"]
    compared = compare_methods(original, concrete, changes, expected)
    require(compared["overrides"] == abi["overrides"] and compared["local_declarations"] == abi["local_declarations"],
            "unexpected storage class declarations")
    require(attrs == actual and hashlib.sha256(json.dumps(attrs).encode()).hexdigest() == expected["attributes_sha256"],
            "method metadata differs from D93AP")
    require(imports and not any(n.endswith(("IOBlockStorageDeviceD1Ev", "IOBlockStorageDeviceD0Ev")) for n in imports),
            "unexpected abstract destructor import")
    inventory = evidence["storage_import_check"]
    require(hashlib.sha256(json.dumps(imports).encode()).hexdigest() == inventory["imports_sha256"],
            "driver imports changed since the D93AP comparison")
    driver, extra, media = compile_verified(verified, tree, record, driver, out)
    _, _, imports = object_info(driver.read_bytes(), DRIVER)
    objects = [defer(base, BASE), defer(driver, DRIVER), bridge, compile_cpp(HERE / "MadridQemuAes.cpp")]
    objects.append(compile_cpp(HERE / "MadridQemuClock.cpp"))
    objects.extend(extra)
    objects.extend(archive_objects(tree, record, out, defer))
    definitions = subprocess.check_output(["llvm-nm", "--defined-only", "--extern-only", objects[0]], text=True)
    exported = {line.split()[-1] for line in definitions.splitlines() if line.strip()}
    require(set(inventory["storage_imports"]) <= exported, "source base lacks a driver import")
    archive = tree / ARCHIVE
    require(not archive.exists(), "expected a fresh QEMU build tree")
    subprocess.run(["xcrun", "ar", "rcs", archive, *objects], check=True)
    info = dict(inputs={o.name: sha(o) for o in objects}, archive=sha(archive), method_count=len(original),
                overrides=changes, driver_imports=imports, page=page, runtime_verified=False,
                attributes_sha256=expected["attributes_sha256"], compile_record=sha(obj / "iokit/DEVELOPMENT/IOPlatformExpert.cpo.json"))
    info["verified_root"] = media
    (out / "archive.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf8")
    print(f"QEMU source storage archive: {page} byte pages, {len(original)} methods, {len(changes)} overrides", flush=True)


def check(work):
    """Require the actual arm64e kernel definitions before retaining that build."""
    sys.path.insert(0, str(work / "tree/kits/XnuPrelink"))
    from kc_image import Image
    manifest = json.loads((work / "tree" / ARCHIVE).with_name("archive.json").read_bytes())
    require(manifest["page"] == build_page(work), "archive does not match built kernel configuration")
    path = work / "kernel/kernel.macho"
    image = Image(path.read_bytes())
    labels = {n: pc for pc, names in image.symbols().items() for n in names}
    pointers = image.fixups()
    require(pointers, "missing chained fixups")
    # The calendar is initialized before the late storage code runs.
    # This initializer must survive the final kernel link exactly once.
    init = labels["__GLOBAL__sub_I_MadridQemuClock.cpp"]
    table = [pointers[pc][0] for sec in image.sections if sec["name"] == "__mod_init_func"
             for pc in range(sec["va"], sec["va"] + sec["size"], 8) if pc in pointers]
    require(table.count(init) == 1 and init in image.function_starts()
            and "MadridQemuClock.o" in manifest["inputs"]
            and {"_armdt_platform_clock_register", "_armdt_platform_clock_floor",
                 "_madrid_rtc_registered", "_madrid_rtc_reads", "_madrid_rtc_error", "_madrid_rtc_first"}
            <= labels.keys(), "missing QEMU calendar registration")
    require(validate(Path(os.environ["MADRID_QEMU_ROOT"])) == manifest["verified_root"]
                and {"_native_source_root_policies_load", "_verified_root_policy_count", "_vr_open",
                     "_verified_root_key", "_native_virtio_verified_devices", "_native_virtio_integrity_failures",
                     "_native_verified_block_root_authorized", "_native_verified_block_manifest_sha384"} <= labels.keys(),
                "verified root archive or native symbols missing")
    require("_native_owner_root_apple_autherr" in labels and "_native_owner_root_trust_enabled" in labels,
            "missing original root audit")
    for name in ("_madrid_qemu_storage_phase", "_madrid_qemu_storage_error",
                 "_madrid_qemu_aes_phase", "_madrid_qemu_aes_error", "_native_aes_registered",
                 "_native_aes_kat_status", "__ZTV9NativeAES",
                 "_native_virtio_sectors", "_native_virtio_ready", "_native_virtio_mmio_physical",
                 "_native_virtio_first_sector_sha256", "__ZTV17NativeVirtioBlock",
                 "__ZTV20IOBlockStorageDevice", "_native_virtio_read_checkpoint"):
        require(name in labels, "missing QEMU storage symbol " + name)
    for name in ("_native_virtio_read_checkpoint", "_madrid_qemu_systemos_checkpoint"):
        require(labels[name] in image.function_starts(), "invalid checkpoint " + name)
    require({"_madrid_userdata_begin", "_madrid_userdata_publish_os", "_madrid_userdata_system",
             "_madrid_userdata_header_verified", "_madrid_userdata_header_sha256",
             "_madrid_userdata_capacity", "_madrid_userdata_offset",
             "_madrid_userdata_requests", "_madrid_userdata_bytes"} <= labels.keys(),
            "missing partition adapter or accounting")
    require(sha(path) == json.loads(path.with_suffix(".json").read_bytes())["native_sha256"],
            "native kernel identity changed")
    print("QEMU source storage symbols linked. No runtime result.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--stage", type=Path)
    modes.add_argument("--check", type=Path)
    modes.add_argument("--archive", action="store_true")
    args = parser.parse_args()
    if args.stage:
        prepare(args.stage)
    elif args.check:
        check(args.check.resolve())
    else:
        build(Path.cwd())

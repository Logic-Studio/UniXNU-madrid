"""Compile the official read-only VirtIO transport with the two-volume policy handoff."""
import hashlib
import json
from pathlib import Path
import runpy
import subprocess

from official_boot import require, sha
from storage_abi import object_info
from qemu_root.media import check_profile


def validate(directory):
    meta = json.loads((directory / "media.json").read_bytes())
    check_profile(meta)
    require(sha(directory / "RootAnchor.o") == meta["anchor_object"]
            and sha(directory / "kernel.macho.vroot") == meta["bundle"], "mismatched policy artifacts")
    return meta


def compile_verified(directory, tree, record, driver, out):
    root = directory.parent / "upstream"
    kit = root / "kits/VerifiedRoot"
    handoff = directory.parent / "sheng/package/SourceRootPolicies.cpp"
    data = handoff.read_bytes()
    require(hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() ==
            "38c066b99a52e4be976a65b7db91d19f29809447", "unreviewed policy loader")
    meta = validate(directory)
    require(subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip() ==
            meta["upstream"], "policy and kernel builds use different upstream revisions")
    compile_command = runpy.run_path(str(root / "scripts/build-sheng-source-drivers.py"))["compile_command"]
    c_record = tree / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/osfmk/DEVELOPMENT/startup.o.json"
    c = json.loads(c_record.read_text().strip().rstrip(","))
    transport = tree / "drivers/VirtioMmioBlock"
    inc = ["-I", str(tree / "build/storage-abi/include"), "-I", str(kit / "include"),
           "-I", str(transport), "-I", str(tree / ".cache/xnu-work/osfmk")]
    flags = ["-DNATIVE_VERIFIED_BLOCK=1", "-DNATIVE_VERIFIED_BLOCK_MULTI_POLICY=1",
             "-DNATIVE_VERIFIED_POLICY_HANDOFF=1", "-Wno-deprecated-declarations"]
    objects = []
    for src in (transport / "NativeVirtioBlock.cpp", handoff, kit / "src/verified_root.c",
                kit / "adapters/xnu_crypto.c"):
        rec = c if src.suffix == ".c" else record
        obj = out / (src.stem + ".o")
        options = flags
        if src.name == "NativeVirtioBlock.cpp":
            options = flags + ["-include", str(Path(__file__).resolve().with_name("VirtioVm.h"))]
        subprocess.run(compile_command(rec, src, obj, inc, options), cwd=rec["directory"], check=True)
        objects.append(obj)
    ordinary, attrs, imports = object_info(driver.read_bytes(), "NativeVirtioBlock")
    verified, actual, used = object_info(objects[0].read_bytes(), "NativeVirtioBlock")
    storage = lambda names: {n for n in names if "IOBlockStorageDevice" in n}
    require((ordinary, attrs) == (verified, actual) and storage(used) == storage(imports)
            and {"_vr_open", "_verified_root_policies", "_verified_root_key"} <= set(used),
            "unexpected verified driver dispatch, storage ABI or verification imports")
    return objects[0], objects[1:] + [directory / "RootAnchor.o"], meta

"""Compile two unmodified storage objects using the 23F77 XNU development record.

The probe is outside the kernel build. It does not link, load, or ship either object.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import tomllib

from check_board import ROOT
from extract import check
from phone_prelink26 import PROFILE, deployment
from qemu_storage import abi
from stage5 import sha

NEEDED = {"IOBlockStorageDevice.h", "IOStorageDeviceCharacteristics.h", "IOMedia.h", "IOStorage.h"}


def revision(path):
    return subprocess.check_output(["git", "-C", path, "rev-parse", "HEAD"], text=True).strip()


def verify_headers(deps, cwd, directory, manifest):
    """Use the actual dependencies written by clang, not just the include search order."""
    target, sep, body = deps.replace("\\\n", " ").partition(":")
    check(sep and target.split() and target.split()[-1] == "abi", "unexpected dependency target")
    selected = {}
    for part in shlex.split(body):
        path = (cwd / part).resolve(strict=True)
        name = Path(part).name
        # A second header can be selected from any include directory. Check
        # both the spelling in the dependency list and the resolved target.
        if name in manifest or path.name in manifest:
            check(name == path.name and path == directory / name and name not in selected
                  and sha(path) == manifest[name],
                  "mixed storage headers")
            selected[name] = manifest[name]
    check(NEEDED <= selected.keys(), "missing storage headers from the actual compile")
    return selected


def target(argv):
    options = []
    for i, arg in enumerate(argv):
        if arg in ("-target", "--target"):
            check(i + 1 < len(argv), "incomplete target")
            options.append(argv[i + 1])
        elif arg.startswith(("-target=", "--target=")):
            options.append(arg.partition("=")[2])
    check(len(set(options)) == 1 and re.fullmatch(r"arm64e-apple-ios26(?:\.0){0,2}", options[0]),
          "unexpected clang target for 23F77")
    return options[0]


def definitions(base):
    result = subprocess.check_output(["xcrun", "nm", "-g", "-U", base], text=True)
    return {line.split()[-1] for line in result.splitlines() if line.strip()}


def probe(work, upstream, bundle, temp):
    tree = work / "tree"
    status = json.loads((bundle / "status.json").read_bytes())
    board = status["board"]
    profile = tomllib.loads((ROOT / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))
    check(work.parent.name == PROFILE and status["configured"] and status["configuration"] == "madrid_defconfig"
          and board["os"] == profile["os"] and board["ipsw"] == profile["ipsw"]
          and board["arch"] == {"name": "arm64e", "page_size": 16384}
          and abi.COMPONENT not in board["components"]["include"], "expected the unmodified 23F77 profile")
    native = bundle / "kernel.macho"
    deployment(native.read_bytes())
    check(sha(native) == json.loads((bundle / "kernel.json").read_bytes())["native_sha256"],
          "native input does not match compile")
    evidence = json.loads((ROOT / "evidence/d93-storage-abi.json").read_bytes())
    contract = evidence["storage_contract"]
    stock = json.loads((ROOT / "evidence/23f77-prelink.json").read_bytes())
    check(stock["phone"] == profile["kernel"]["prelink"]["kernelcache_sha256"]
          and stock["block_table"]["slots"] == 190
          and all(stock["block_table"][k] == contract[k] for k in ("methods_sha256", "attributes_sha256")),
          "the stock 23F77 method table needs review")
    obj = tree / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    check((obj / ".page-size-mode").read_text().strip() == "1", "wrong XNU page size")
    path = obj / "iokit/DEVELOPMENT/IOPlatformExpert.cpo.json"
    record = json.loads(path.read_text().strip().rstrip(","))
    triple = target(record["arguments"])
    sources = evidence["storage_objects"]
    storage = (tree / "refer/IOStorageFamily").resolve(strict=True)
    module, = [m for m in status["modules"] if m["name"] == "IOStorageFamily"]
    catalog = tomllib.loads((upstream / "components.toml").read_text("utf8"))
    component, = [c for c in catalog["component"] if c["id"] == abi.COMPONENT]
    driver = upstream / "drivers" / abi.COMPONENT
    headers = tree / "build/storage-abi"
    manifest = json.loads((headers / "headers.json").read_bytes())
    check(revision(storage) == module["revision"] == sources["source"] == manifest["source_revision"]
          and Path(manifest["source"]).resolve(strict=True) == storage
          and revision(driver) == component["revision"], "component source drift")
    include = (headers / "include/IOKit/storage").resolve(strict=True)
    for name, expected in manifest["headers"].items():
        check(Path(name).name == name and sha(storage / name) == expected == sha(include / name),
              "changed generated header")

    def compile_one(cls, directory, digest):
        src = directory / (cls + ".cpp")
        check(sha(src) == digest, "unreviewed source " + cls)
        dest, deps = temp / (cls + ".o"), temp / (cls + ".d")
        cmd = abi.reference_command(record, tree, src, dest) + ["-MD", "-MF", str(deps), "-MT", "abi"]
        check(target(cmd) == triple, "changed target")
        cwd = Path(record["directory"])
        subprocess.run(cmd, cwd=cwd, check=True)
        used = verify_headers(deps.read_text(), cwd, include, manifest["headers"])
        methods, attributes, imports = abi.object_info(dest.read_bytes(), cls, ios=26)
        return dest, methods, attributes, imports, used

    base, parent, attrs, _, one = compile_one(abi.BASE, storage, sources["base_source"])
    block, methods, other, imports, two = compile_one(abi.DRIVER, driver, sources["driver_source"])
    changes = abi.compare(parent, methods, abi.demangle)
    comparison = abi.compare_methods(parent, methods, changes, contract)
    check(changes == sources["overrides"] and comparison["local_declarations"] == sources["local_declarations"],
          "block declarations changed")
    check(attrs == other and hashlib.sha256(json.dumps(attrs).encode()).hexdigest()
          == stock["block_table"]["attributes_sha256"], "wrong method attributes")
    expected = evidence["storage_import_check"]
    bound = [name for name in imports if abi.BASE in name]
    check(bound == expected["storage_imports"] and set(bound) <= definitions(base),
          "unknown or unresolved storage imports")
    identity = hashlib.sha256(json.dumps(imports).encode()).hexdigest()
    check(identity == expected["imports_sha256"], "driver import set changed")
    return dict(profile=PROFILE, target=triple, deployment="26.0", page_size=16384,
                upstream=revision(upstream), device=(bundle / "device.txt").read_text().strip(),
                storage=module["revision"], driver=component["revision"], compile_record=sha(path),
                base_source=sources["base_source"], driver_source=sources["driver_source"],
                base_headers=one, driver_headers=two, native=sha(native),
                base_object=sha(base), driver_object=sha(block), method_count=len(parent),
                methods_sha256=comparison["inherited_and_pure_sha256"],
                attributes_sha256=stock["block_table"]["attributes_sha256"],
                overrides=changes, pure_slots=abi.PURE, imports_sha256=identity,
                storage_imports=len(bound), imported_symbols=len(imports),
                linked=False, boot_verified=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("work", "upstream", "bundle"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    bundle = args.bundle.resolve(strict=True)
    with tempfile.TemporaryDirectory() as temp:
        report = probe(args.work.resolve(strict=True), args.upstream.resolve(strict=True), bundle, Path(temp))
    with (bundle / "virtio-abi.json").open("x", encoding="utf8", newline="\n") as stream:
        stream.write(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print("Checked both 23F77 objects and", report["storage_imports"], "storage references")


if __name__ == "__main__":
    main()

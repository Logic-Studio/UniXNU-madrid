"""Prepare a 24A446 platform diagnostic collection from a fully linked source build."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import sys
import tomllib

from kernel_inputs import derive, imports, EXTENSIONS
from kernel_registration import AMFI, matched_initializer, verify
from official_boot import DEVICE, PROFILE, require, sha

# D93AP 24A446 only. These are offsets into each named extension's
# __DATA_CONST, never guest addresses. The two whole-cache hashes pin the
# tables. Compare J820AP's reviewed entries and named 23F77 import neighbors.
IMPORTS = {
    "AppleARMPlatform": {
        0x9a98: "__ZN21IOInterruptController16getInterruptTypeEP9IOServiceiPi",
        0x9aa8: "__ZN21IOInterruptController16disableInterruptEP9IOServicei",
        0x18ad8: "__ZN9IOService15publishResourceEPK8OSSymbolP8OSObject",
        0x18bc8: "_cpu_number",
        0x18c10: "_ml_arm_sleep",
        0x18c58: "_ml_get_wake_timebase",
        0x18e90: "_gIOAllCPUInitializedKey",
        0x18e98: "_gIODTPHandleKey",
    },
    "AppleMobileFileIntegrity": {
        0x6960: "_csm_resolve_os_entitlements_from_proc",
        0x6a68: "_kern_os_zfree",
        0x6bd8: "_proc_name",
        0x6c00: "_proc_ppid",
        0x6db0: "_zone_require_ro",
    },
    "ApplePMGR": {
        0xd938: "_ml_set_reset_time",
        0xd950: "_sched_disable_acc_rail",
        0xd958: "_sched_enable_acc_rail",
        0xda58: "_gIOParentMatchKey",
    },
    "CoreAnalyticsFamily": {
        0x2088: "_task_reference_external",
    },
    "IOCryptoAcceleratorFamily": {
        0x1688: "_ml_stack_remaining",
    },
    "AppleImage4": {
        0xd770: "_xnu_image4_storage_data",
    },
}
TRAP = "_unixnu_fileset_unmapped"
RPC = "_madrid_platform_rpc"
RPC_TARGET = 0xfffffff00b2ab224
RPC_SLOT = 0xfffffff007f0c090
RPC_OWNER = "com.apple.driver.AppleARMPlatform"
RPC_SHA = "3f21607e62db53e169f450e71e5709d99c453f12a5b7660017fe5b0217d36d94"


def rpc_address(kernel):
    matches = [a for a, names in kernel.symbols().items() if RPC in names]
    require(len(matches) == 1 and matches[0] in kernel.function_starts(), "missing or ambiguous platform RPC")
    return matches[0]


def verify_rpc(image, address):
    require(image.fixups().get(RPC_SLOT) == (address, 1, 0, 0, 1), "wrong platform RPC fixup")


def linked_rpc(native, collection):
    from kc_image import Image
    # XnuPrelink moves each native segment independently. collection_slide
    # describes the donor, not the new address of native __TEXT_EXEC.
    def displacement(kernel):
        address = rpc_address(kernel)
        text, = [s for s in kernel.segments if s["name"] == "__TEXT_EXEC"]
        offset = address - text["va"]
        require(0 <= offset < text["size"], "RPC outside executable text")
        return address, offset

    linked = Image(collection.data, collection.entries["com.apple.kernel"][1])
    address, offset = displacement(linked)
    require(displacement(native)[1] == offset, "moved RPC inside executable text")
    verify_rpc(collection, address)
    return address


def review_rpc(phone, kernel, target, size):
    require(target == RPC_TARGET and size == 480 and
            hashlib.sha256(kernel.read(target, size)).hexdigest() == RPC_SHA, "unknown RPC implementation")
    verify_rpc(phone, target)
    require(kernel.read(0xfffffff00700ffa0, 16) == struct.pack("<QQ", 0xbf66f4287c60ef85, 0x100)
            and kernel.read(0xfffffff00700e700, 8) == struct.pack("<II", 140, 152), "changed RPC constants")


def diagnostic_policy(report, allowed):
    require(not report["missing"] and report["mapping_complete"], "incomplete collection")
    for owner, counts in report["stubbed"].items():
        for target, count in counts.items():
            require(allowed.get(owner, {}).get(target) == count, "unreviewed reporting trap")
    require(not report["runtime_qualified"] and not report["loadable"], "diagnostic only")


def identities(phone, tablet, kit, upstream, roots, *, platform_rpc=False):
    from fileset_emit import dependency_closure

    fixtures = kit / "fixtures"
    reviewed = json.loads((fixtures / "fileset-24A446-symbols.json").read_bytes())
    owners = sorted(dependency_closure(phone, roots + EXTENSIONS) & phone.entries.keys())
    record = derive(phone.data, tablet.data, reviewed, owners)
    kernel, sites = imports(phone.data, owners)
    _, reference = imports(tablet.data, owners)
    starts = sorted(kernel.function_starts())
    length = {a: b - a for a, b in zip(starts, starts[1:])}
    known = {int(row["original"], 16): row["native_symbol"]
             for group in ("functions", "data") for row in reviewed[group]}
    policy = json.loads((upstream / "scripts/policies/ipados-27.0.1-24A446/prelink-regression.json").read_bytes())
    require(policy["kernelcache_sha256"] == reviewed["inputs"]["kernelcache_sha256"], "wrong policy")
    allowed, found = {}, set()
    for site, target in sites.items():
        owner, _, offset = site
        short = owner.rsplit(".", 1)[-1]
        origin = reference.get(site)
        if origin is None:
            continue
        bind_rpc = platform_rpc and owner == RPC_OWNER and offset == 0x18b18
        if bind_rpc:
            review_rpc(phone, kernel, target, length[target])
        elif hex(origin) in policy["stubbed"].get(owner, {}):
            allowed.setdefault(owner, {})[hex(target)] = policy["stubbed"][owner][hex(origin)]
        symbol = RPC if bind_rpc else IMPORTS.get(short, {}).get(offset)
        if not symbol:
            continue
        require(known.get(origin, symbol) == symbol, "upstream identity changed")
        found.add((short, offset))
        row = dict(original=hex(target), native_symbol=symbol,
                   evidence=f"Reviewed D93AP/J820AP 24A446 {owner} constant slot {offset:#x}")
        if symbol.startswith("_gIO"):
            require(target not in length and known.get(origin) == symbol, "unverified data identity")
            record["data"].append(dict(row, addend=0))
        else:
            size = length[target]
            record["functions"].append(dict(row, original_size=size,
                original_sha256=hashlib.sha256(kernel.read(target, size)).hexdigest()))
    require(len(found) == sum(map(len, IMPORTS.values())) + platform_rpc, "missing D93AP import slots")
    (fixtures / "fileset-d93ap-symbols.json").write_text(json.dumps(record, indent=2) + "\n",
                                                        encoding="utf8", newline="\n")
    return allowed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("upstream", "native", "reference", "phone", "tablet", "out"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--page", type=int, choices=(4096, 16384), required=True)
    parser.add_argument("--platform-rpc", action="store_true", help="Require the 24A446 dictionary RPC")
    args = parser.parse_args()
    root, out = args.upstream.resolve(), args.out.resolve()
    spec = tomllib.loads((DEVICE / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))["kernel"]["prelink"]
    upstream = root / "profiles/os/ipados-27.0.1-24A446/profile.toml"
    ref = tomllib.loads(upstream.read_text("utf8"))["kernel"]["prelink"]
    require(sha(args.phone) == spec["kernelcache_sha256"] and sha(args.tablet) == ref["kernelcache_sha256"],
            "wrong D93AP or J820AP cache")
    metadata = json.loads(args.native.with_suffix(".json").read_bytes())
    config = "madrid_ios27" if args.page == 16384 else "madrid_ios27_4k"
    require(metadata["mode"] == "native-only" and f"/{PROFILE}/{config}/" in metadata["native"]
            and sha(args.native) == metadata["native_sha256"] == metadata["candidate_sha256"],
            "native input mismatch")
    out.mkdir(parents=True)
    kit = out / "XnuPrelink"
    # Upstream reads device identities beside the matcher. Isolate the inputs
    # and leave the source checkout and all upstream Python files intact.
    shutil.copytree(root / "kits/XnuPrelink", kit, ignore=shutil.ignore_patterns(".git", "__pycache__"))
    sys.path.insert(0, str(kit))
    from fileset_emit import Image, emit_images, write_candidate
    from fileset_match import match_images
    from kernel_layout import PlatformLayout, extended_layout

    native = Image(args.native.read_bytes())
    require(native.kind == 2 and native.fixups(), "need a fully linked arm64e source executable")
    phone, tablet = Image(args.phone.read_bytes()), Image(args.tablet.read_bytes())
    roots = list(dict.fromkeys([*spec["roots"], AMFI]))
    if args.platform_rpc:
        rpc_address(native)
    allowed = identities(phone, tablet, kit, root, roots, platform_rpc=args.platform_rpc)
    owner, value = ref["early_security_init"].split("=")
    require(owner == AMFI, "wrong registration owner")
    init = matched_initializer(phone, tablet, int(value, 16), words=8, edges=16)
    pairing = match_images(phone.data, native.data, reference_data=args.reference.read_bytes())
    (out / "kernel.map.json").write_text(json.dumps(pairing), encoding="utf8")
    with extended_layout(PlatformLayout):
        result, report = emit_images(phone.data, native.data, pairing, roots, stub_symbol=TRAP,
                                     early_security_init=init, page_size=args.page)
    verify(Image(result), init, int(report["collection_slide"], 16))
    diagnostic_policy(report, allowed)
    report["platform_probe"] = {"profile": PROFILE, "reference_cache": ref["kernelcache_sha256"]}
    if args.platform_rpc:
        require(int(report["collection_slide"], 16) == 0, "unexpected D93AP slide")
        address = linked_rpc(native, Image(result))
        report["platform_probe"]["rpc"] = hex(address)
    write_candidate(result, report, out / "kernel.macho", out / "kernel.json")


if __name__ == "__main__":
    main()

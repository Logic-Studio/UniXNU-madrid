"""Replay a D93AP collection without reporting traps. Never write the replay image."""
import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import shutil
import sys
import tempfile
import tomllib

from kernel_inputs import imports
from kernel_platform import RPC_OWNER, linked_rpc
from kernel_registration import AMFI
from official_boot import DEVICE, PROFILE, require, sha
from platform_init import TRAPS, TRAP


def image4_kpi(image):
    """Read declarations from this kernel's section, never from residual fileset strings."""
    sections = [s for s in image.sections if (s["segment"], s["name"]) == ("__LINKINFO", "__symbolsets")]
    require(len(sections) == 1, "expected one kernel symbol set section")
    section, = sections
    blob = image.read(section["va"], section["size"])
    declarations = {}
    for group in plistlib.loads(blob)["SymbolsSets"]:
        for entry in group["Symbols"]:
            name = entry.get("SymbolName", "")
            if name.startswith("_image4_v2_"):
                require(name not in declarations, "ambiguous Image4 V2 declaration")
                declarations[name] = (group["CFBundleIdentifier"], group["CFBundleVersion"])
    require("_image4_v2_interface_register" in declarations, "missing Image4 V2 registration declaration")
    return dict(sha256=hashlib.sha256(blob).hexdigest(), declarations=declarations)


def compare_image4_kpi(phone, tablet, native, emitted):
    stock, source = image4_kpi(phone), image4_kpi(native)
    require(stock == image4_kpi(tablet), "D93AP and J820AP KPI declarations differ")
    require(source == image4_kpi(emitted), "native symbol sets changed in the collection")
    # This measures name availability. A declaration has no import address or ABI.
    names = set(stock["declarations"])
    def defined(image):
        return {s for group in image.symbols().values() for s in group if s in names}
    available = defined(native)
    require(available == defined(emitted) and "_image4_v2_interface_register" in available,
            "Image4 V2 registration lost in the collection")
    return dict(stock=stock, source=source, defined=sorted(available),
                absent_definitions=sorted(names - available))


def check_replay(original, strict):
    for field in ("inputs", "reference_sha256", "page_size", "closure", "early_security_init",
                  "collection_slide", "matcher_signature"):
        require(original[field] == strict[field], f"different replay {field}")
    require(not original["missing"] and not strict["stubbed"] and strict["stub_symbol"] is None,
            "unexpected partial input or reporting trap in strict replay")
    require(original["stubbed"] == strict["missing"], "unexplained import change")
    require(strict["mapping_complete"] == (not strict["missing"]), "incorrect strict mapping state")
    for owner, missing in strict["missing"].items():
        require(owner in TRAPS and all(TRAPS[owner].get(slot) == count for slot, count in missing.items()),
                "unexpected unresolved slot")


def audit(args):
    from fileset_emit import Image, emit_images
    from kernel_layout import PlatformLayout, extended_layout
    from kc_image import scan

    config = tomllib.loads((DEVICE / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))
    spec = config["kernel"]["prelink"]
    policy_path = args.upstream / "scripts/policies/ipados-27.0.1-24A446/prelink-regression.json"
    policy = json.loads(policy_path.read_bytes())
    meta = json.loads(args.kernel.with_suffix(".json").read_bytes())
    require(sha(args.kernel) == meta["candidate_sha256"] and meta["stub_symbol"] in (None, TRAP)
            and sha(args.native) == meta["inputs"]["native_sha256"] and meta["platform_probe"]["profile"] == PROFILE,
            "wrong candidate")
    require(sha(args.phone) == spec["kernelcache_sha256"] and
            sha(args.tablet) == policy["kernelcache_sha256"], "incorrect 24A446 caches")
    raw = args.phone.read_bytes()
    kernel, sites = imports(raw, TRAPS)
    other, reference = imports(args.tablet.read_bytes(), TRAPS)
    native = Image(args.native.read_bytes())
    collection = Image(args.kernel.read_bytes())
    emitted = Image(collection.data, collection.entries["com.apple.kernel"][1])
    kpi = compare_image4_kpi(kernel, other, native, emitted)
    ends = {}
    for image in (kernel, other):
        starts = sorted(image.function_starts())
        ends[image] = dict(zip(starts, starts[1:]))
    pairs = json.loads(args.kernel.with_suffix(".map.json").read_bytes())
    init = {key: int(addr, 16) for key, addr in meta["early_security_init"].items()}
    require(set(init) == {AMFI}, "unexpected registration set")
    with extended_layout(PlatformLayout):
        _, strict = emit_images(raw, native.data, pairs, [*spec["roots"], AMFI],
                                early_security_init=init, page_size=meta["page_size"])
    check_replay(meta, strict)
    require(int(strict["collection_slide"], 16) == 0, "expected native D93AP addresses")
    rows = []
    for site, target in sorted(sites.items()):
        owner, _, offset = site
        if hex(target) not in TRAPS[owner]:
            continue
        peer = reference[site]
        require(policy["stubbed"].get(owner, {}).get(hex(peer)) == 1, "unknown upstream slot")
        size = ends[kernel][target] - target
        same = size == ends[other][peer] - peer and (
            scan(kernel.read(target, size), target)[2] == scan(other.read(peer, size), peer)[2])
        require(same, "different 24A446 wrappers")
        unresolved = strict["missing"].get(owner, {}).get(hex(target), 0)
        if owner == RPC_OWNER and not unresolved:
            address = linked_rpc(native, collection)
            require(hex(address) == meta["platform_probe"]["rpc"], "RPC symbol mismatch")
        rows.append(dict(owner=owner, offset=hex(offset), d93ap=hex(target), j820ap=hex(peer),
                         same_masked_code=same, bytes=size, unresolved=unresolved))
    require(len(rows) == sum(map(len, TRAPS.values())) and
            sum(r["unresolved"] for r in rows) == sum(sum(v.values()) for v in strict["missing"].values()),
            "unexpected strict import list")
    return dict(page=meta["page_size"], candidate=meta["candidate_sha256"],
                strict_mapping_complete=strict["mapping_complete"], slots=rows, image4_kpi=kpi)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("upstream", "native", "phone", "tablet", "kernel", "out"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    # Load executable code only from the selected upstream. Bring over just
    # the device symbol table so expected_signature can reproduce the pairing.
    with tempfile.TemporaryDirectory(dir=args.out.resolve().parent) as work:
        kit = Path(work) / "XnuPrelink"
        shutil.copytree(args.upstream / "kits/XnuPrelink", kit, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        fixture = "fixtures/fileset-d93ap-symbols.json"
        shutil.copyfile(args.kernel.resolve().parent / "XnuPrelink" / fixture, kit / fixture)
        sys.path.insert(0, str(kit))
        report = audit(args)
    with args.out.open("x", encoding="utf8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    if not report["strict_mapping_complete"]:
        raise SystemExit("Strict prelink incomplete. See " + str(args.out))

"""Report unresolved D93AP trust-provider dependencies without exporting mappings."""

import argparse
import json
import sys
import tomllib
from pathlib import Path

from kernel_collection import digest


PROVIDERS = {
    "com.apple.kext.CoreTrust": "_coretrust_interface_register",
    "com.apple.security.AppleImage4": "_img4_interface_register",
    "com.apple.security.Image4": "_image4_v2_interface_register",
    "com.apple.driver.AppleMobileFileIntegrity": "_amfi_interface_register",
}


def check_slots(before, after, functions, symbols, layout, providers):
    slide = int(layout["new"], 16) - int(layout["old"], 16)
    verified = {}
    for owner, symbol in providers.items():
        sites = [site for site, value in before.items() if site[0] == owner
                 and functions.get(hex(value), {}).get("name") == symbol]
        if len(sites) != 1:
            raise ValueError(f"{owner}: expected one registration import")
        site = sites[0]
        target = int(functions[hex(before[site])]["native"], 16)
        if symbol not in symbols.get(target, ()) or after.get(site) != target + slide:
            raise ValueError(f"{owner}: invalid registration relocation")
        verified[owner] = symbol
    return verified


def counts(missing, closure):
    groups = {key: sum(refs.values()) for key, refs in missing.items() if key in closure}
    targets = {addr for key in groups for addr in missing[key]}
    return {"references": sum(groups.values()), "targets": len(targets), "owners": groups}


def audit(work):
    tree = work / "tree"
    sys.path.insert(0, str(tree / "kits/XnuPrelink"))
    from fileset_emit import Image, dependency_closure, emit_images
    from kernel_inputs import EXTENSIONS, imports
    from kernel_registration import initializer, verify
    from kernel_layout import extended_layout

    board = Path(__file__).resolve().parents[1]
    profile = board / "profiles/os/ios-27.0.1-24A446/profile.toml"
    spec = tomllib.loads(profile.read_text())["kernel"]["prelink"]
    cache = (work.parents[2] / "ipsw/24A446/kernelcache.decompressed").read_bytes()
    native = (tree / spec["kernel"]).read_bytes()
    report = json.loads((work / "kernel/kernel.json").read_bytes())
    pairing = json.loads((work / "kernel/kernel.map.json").read_bytes())
    if (digest(cache) != spec["kernelcache_sha256"]
            or digest(native) != report["inputs"]["native_sha256"]
            or report["inputs"]["kernelcache_sha256"] != digest(cache)):
        raise ValueError("unexpected prelink inputs")
    page = report["page_size"]
    roots = spec["roots"] + EXTENSIONS
    image = Image(cache)
    init = initializer(image, work.parents[3])
    with extended_layout():
        expanded, record = emit_images(cache, native, pairing, roots, page_size=page,
                                       early_security_init=init)
    verify(Image(expanded), init, int(record["collection_slide"], 16))
    if record["stubbed"]:
        raise ValueError("unexpected stub in expanded set")
    primary = (work / "kernel/kernel.macho").read_bytes()
    if digest(primary) != report["candidate_sha256"]:
        raise ValueError("primary digest mismatch")
    before = imports(cache, PROVIDERS)[1]
    symbols = Image(native).symbols()
    verified = {}
    for label, data, meta, providers in (
        ("primary", primary, report, {"com.apple.kext.CoreTrust": "_coretrust_interface_register"}),
        ("extended", expanded, record, PROVIDERS),
    ):
        after = imports(data, providers)[1]
        layout = meta["statistics"]["segment_layout"]["__TEXT_EXEC"]
        verified[label] = check_slots(before, after, pairing["functions"], symbols, layout, providers)
    full = dependency_closure(image, roots)
    results = {"extended": counts(record["missing"], full)}
    for root in ("com.apple.security.AppleImage4", "com.apple.security.Image4",
                 "com.apple.driver.AppleMobileFileIntegrity"):
        closure = dependency_closure(image, [root])
        if root not in closure or not closure <= full:
            raise ValueError("provider not covered by expanded set")
        results[root] = counts(record["missing"], closure)
    print(json.dumps({"page_size": page, "verified_imports": verified, "closures": results}, indent=2))
    if results["extended"]["references"]:
        raise SystemExit("expanded set has unresolved references")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    audit(parser.parse_args().work.resolve())

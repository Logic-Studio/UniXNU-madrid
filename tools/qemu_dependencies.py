"""Report unresolved D93AP trust-provider dependencies without exporting mappings."""

import argparse
import json
import sys
import tomllib
from pathlib import Path

from kernel_collection import digest


def counts(missing, closure):
    groups = {key: sum(refs.values()) for key, refs in missing.items() if key in closure}
    targets = {addr for key in groups for addr in missing[key]}
    return {"references": sum(groups.values()), "targets": len(targets), "owners": groups}


def audit(work):
    tree = work / "tree"
    sys.path.insert(0, str(tree / "kits/XnuPrelink"))
    from fileset_emit import Image, dependency_closure, emit_images
    from kernel_inputs import EXTENSIONS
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
    with extended_layout():
        _, record = emit_images(cache, native, pairing, roots, page_size=page)
    if record["stubbed"]:
        raise ValueError("unexpected stub in expanded set")
    image = Image(cache)
    full = dependency_closure(image, roots)
    results = {"extended": counts(record["missing"], full)}
    for root in ("com.apple.security.AppleImage4", "com.apple.security.Image4",
                 "com.apple.driver.AppleMobileFileIntegrity"):
        closure = dependency_closure(image, [root])
        if root not in closure or not closure <= full:
            raise ValueError("provider not covered by expanded set")
        results[root] = counts(record["missing"], closure)
    print(json.dumps({"page_size": page, "closures": results}, indent=2))
    if results["extended"]["references"]:
        raise SystemExit("expanded set has unresolved references")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    audit(parser.parse_args().work.resolve())

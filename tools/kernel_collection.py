"""Check the staged fileset and audit a broader closure without publishing Apple bytes."""
import hashlib
import json
from pathlib import Path
import sys
import tomllib


def digest(data):
    return hashlib.sha256(data).hexdigest()


def audit(work, page):
    tree = work / "tree"
    directory = work / "kernel"
    sys.path.insert(0, str(tree / "kits/XnuPrelink"))
    from fileset_emit import Image, dependency_closure, emit_images

    profile = Path(__file__).resolve().parents[1] / "profiles/os/ios-26.5-23F77/profile.toml"
    spec = tomllib.loads(profile.read_text())["kernel"]["prelink"]
    cache = (work.parents[2] / "ipsw/23F77/kernelcache.decompressed").read_bytes()
    native = (tree / spec["kernel"]).read_bytes()
    reference = (tree / spec["extra_args"][1]).read_bytes()
    if digest(cache) != spec["kernelcache_sha256"]:
        raise ValueError("D93AP cache mismatch")
    source = Image(cache)
    pairing = json.loads((directory / "kernel.map.json").read_text())
    expected = {"kernelcache_sha256": digest(cache), "native_sha256": digest(native),
                "entry": "com.apple.kernel"}

    def check(label, data, record, roots):
        closure = dependency_closure(source, roots)
        image = Image(data)
        entries = (closure & set(source.entries)) | {"com.apple.kernel"}
        if (record["inputs"] != expected or record["reference_sha256"] != digest(reference)
                or record["candidate_sha256"] != digest(data) or record["candidate_bytes"] != len(data)
                or record["page_size"] != page or image.kind != 12 or set(image.entries) != entries
                or set(record["closure"]) != closure):
            raise ValueError(f"{label}: input, layout or closure mismatch")
        summary = {k: record[k] for k in ("inputs", "reference_sha256", "candidate_sha256",
                   "candidate_bytes", "page_size", "closure", "missing", "stubbed", "collection_slide",
                   "mapping_complete", "runtime_qualified", "loadable")}
        summary["entries"] = len(entries)
        summary["closure"] = len(closure)
        for group in ("missing", "stubbed"):
            summary[group] = sum(sum(t.values()) for t in record[group].values())
        summary.pop("collection_slide")
        (directory / f"{label}.summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        counts = summary["missing"]
        print(label, "entries", len(entries), "missing", counts,
              "sha256", digest(data), flush=True)
        return record["mapping_complete"] and not record["missing"] and not record["stubbed"]

    roots = spec["roots"]
    from kernel_inputs import EXTENSIONS
    full = roots + EXTENSIONS
    from kernel_layout import extended_layout
    from kernel_registration import initializer, verify
    init = initializer(source, work.parents[3])
    with extended_layout():
        data, record = emit_images(cache, native, pairing, full, page_size=page,
                                   early_security_init=init)
    verify(Image(data), init, int(record["collection_slide"], 16))
    check("extended", data, record, full)
    from kernel_registration import AMFI
    from qemu_dependencies import counts
    providers = dependency_closure(source, [AMFI])
    if AMFI not in providers or not providers <= set(record["closure"]):
        raise ValueError("incomplete AMFI dependency audit")
    gaps_by_provider = counts(record["missing"], providers)
    print("AMFI dependency gaps", gaps_by_provider, flush=True)
    (directory / "amfi.summary.json").write_text(json.dumps({
        "page_size": page, "candidate": False, "unresolved": gaps_by_provider,
        "native_sha256": digest(native), "reference_sha256": digest(reference),
    }, indent=2) + "\n")
    # Never substitute this diagnostic output for the strict primary file.
    gaps = sum(sum(t.values()) for t in record["missing"].values())
    # 23F77 first measured 584/561 unresolved uses in the expanded audit.
    # Require elimination of at least 400 uses and complete primary providers.
    baseline = {4096: 584, 16384: 561}[page]
    if (gaps > baseline - 400 or record["stubbed"]
            or set(roots).intersection(record["missing"])):
        raise ValueError("extended collection mapping regression")
    if "--diagnose" in sys.argv:
        return
    record = json.loads((directory / "kernel.json").read_text())
    if not record.get("candidate_written") or not check(
            "primary", (directory / "kernel.macho").read_bytes(), record, roots):
        raise ValueError("primary collection is incomplete")


if __name__ == "__main__":
    audit(Path(sys.argv[1]), int(sys.argv[2]))

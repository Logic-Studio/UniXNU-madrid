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

    profile = Path(__file__).resolve().parents[1] / "profiles/os/ios-27.0.1-24A446/profile.toml"
    spec = tomllib.loads(profile.read_text())["kernel"]["prelink"]
    cache = (work.parents[2] / "ipsw/24A446/kernelcache.decompressed").read_bytes()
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
        summary["entries"] = sorted(entries)
        (directory / f"{label}.summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(label, json.dumps(summary), flush=True)
        return record["mapping_complete"] and not record["missing"] and not record["stubbed"]

    roots = spec["roots"]
    full = roots + ["com.apple.filesystems.apfs", "com.apple.driver.AppleMobileFileIntegrity",
                    "com.apple.security.sandbox", "com.apple.iokit.IOHIDFamily", "com.apple.iokit.IOSurface"]
    for label, group in (("extended", full), ("crypto", roots[:2]), ("libm", roots[:1])):
        try:
            data, record = emit_images(cache, native, pairing, group, page_size=page)
        except ValueError as exc:
            if label != "extended" or "overlaps a retained segment" not in str(exc):
                raise
            failure = {"roots": group, "error": str(exc), "candidate_written": False}
            (directory / "extended.summary.json").write_text(json.dumps(failure))
            print("extended rejected", exc)
        else:
            check(label, data, record, group)
    if "--diagnose" in sys.argv:
        return
    record = json.loads((directory / "kernel.json").read_text())
    if not record.get("candidate_written") or not check(
            "primary", (directory / "kernel.macho").read_bytes(), record, roots):
        raise ValueError("primary collection is incomplete")


if __name__ == "__main__":
    audit(Path(sys.argv[1]), int(sys.argv[2]))

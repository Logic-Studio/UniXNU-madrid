"""Check an upstream fileset result against the current inputs. Never publish a donor or partial image."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
import tomllib

from check_board import DEVICE, PROFILE, UPSTREAM
import boot_extensions
import fileset_budget
import hid_abi
import hid_link
import storage_target
import hid_target
from wiring import require

# An independent ABI test. These are the three framework imports used by the
# storage, IOAudio2 and scanout code. No file from this test can be packaged.
LIBRARIES = ["com.apple.iokit." + name for name in ("IOStorageFamily", "IOAudio2Family", "IOSurface")]


def summarize(record, expected, reference, closure):
    require(record["inputs"] == expected and record["reference_sha256"] == reference, "stale fileset inputs")
    require(record["format"] == "MH_FILESET" and record["page_size"] == 16384
            and record["statistics"]["page_size"] == 16384, "fileset page size")
    require(record["closure"] == sorted(closure), "fileset dependency closure")
    require(record["stub_symbol"] is None and not record["stubbed"]
            and not record.get("allow_missing", False), "unresolved-reference fallback")
    counts = {}
    for bundle, addresses in record["missing"].items():
        require(bundle in closure and addresses and all(type(n) is int and n > 0 for n in addresses.values()),
                "inconsistent missing reference")
        counts[bundle] = sum(addresses.values())
    total = sum(counts.values())
    require(record["mapping_complete"] is (total == 0), "contradictory mapping result")
    require(not record["loadable"] and not record["runtime_qualified"], "unexpected hardware claim")
    return {"inputs": expected, "reference_sha256": reference, "page_size": 16384,
            "closure_count": len(closure), "mapping_complete": total == 0, "unresolved": total,
            "per_component": counts, "runtime_qualified": False, "candidate_written": False}


def collection_info(source, candidate, roots, closure, dropped):
    """Independently verify the retained load commands and prelink metadata."""
    from fileset_emit import dependency_closure, prelink_info
    from kc_image import Image, LC_FILESET_ENTRY
    mask = (1 << 64) - 1
    def entries(image):
        rows = prelink_info(image)[1]["_PrelinkInfoDictionary"]
        by_name = {row["CFBundleIdentifier"]: row for row in rows}
        require(len(by_name) == len(rows), "duplicate prelink identifier")
        return by_name

    original, linked = entries(source), entries(candidate)
    executable = set(closure).intersection(source.entries)
    metadata = set(closure) - executable
    require(sorted(linked) == sorted(closure) and sorted(dependency_closure(candidate, roots)) == sorted(closure),
            "actual prelink dependency set")
    require(len(metadata) == 7 and all(n.startswith("com.apple.kpi.") for n in metadata)
            and len(executable) == boot_extensions.EXECUTABLES and set(roots) <= executable,
            "unexpected codeless dependency")
    count = sum(1 for cmd, _, _ in candidate.commands if cmd == LC_FILESET_ENTRY)
    require(count == len(candidate.entries) and set(candidate.entries) == executable | {"com.apple.kernel"},
            "duplicate, missing or unexpected fileset image")
    slide = candidate.base - source.base
    omitted, retained = [], 0
    for name, (va, offset) in candidate.entries.items():
        child = Image(candidate.data, offset)
        require(child.kind == (2 if name == "com.apple.kernel" else 11) and child.base == va
                and offset == candidate.offset(va) == child.segments[0]["fileoff"]
                and child.segments[0]["name"] == "__TEXT", "invalid embedded Mach-O " + name)
        if name == "com.apple.kernel":
            continue
        old_va, old_offset = source.entries[name]
        row = linked[name]
        require(va == old_va + slide and offset == old_offset
                and va == (row["_PrelinkExecutableLoadAddr"] & mask) == (row["_PrelinkExecutableSourceAddr"] & mask),
                "inconsistent fileset addresses " + name)
        wanted = original[name].copy()
        for field in ("_PrelinkExecutableLoadAddr", "_PrelinkExecutableSourceAddr", "_PrelinkKmodInfo"):
            require(((row[field] - wanted[field]) & mask) == (slide & mask), "inconsistent slide " + name)
            wanted[field] = row[field]
        if name not in roots and wanted.pop("IOKitPersonalities", None):
            omitted.append(name)
        require(row == wanted, "changed retained metadata " + name)
        retained += len(row.get("IOKitPersonalities", {}))
    require(all(linked[name] == original[name] for name in metadata)
            and sorted(omitted) == sorted(dropped), "KPI or personality mismatch")
    startup = boot_extensions.inspect(source, candidate, original, linked, roots)
    return {"retained_kexts": len(executable), "metadata_only": len(metadata),
            "root_personalities": retained, "dependencies_without_matching": len(omitted),
            "apple_image4_match": startup["image4_match"], "startup": startup}


def check(cache, products, report, libraries, *, link_hid=None, qemu_lun_parent=None):
    from fileset_emit import dependency_closure, emit_images
    from kc_image import Image
    require(not qemu_lun_parent or (not libraries and not link_hid), "QEMU-only LUN check")
    spec = tomllib.loads((DEVICE / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))["kernel"]["prelink"]
    data, native = cache.read_bytes(), (products / "madrid.development.macho").read_bytes()
    reference = sha256((products / "madrid.release.noctf").read_bytes()).hexdigest()
    require(sha256(data).hexdigest() == spec["kernelcache_sha256"], "V57AP kernelcache")
    expected = {"kernelcache_sha256": spec["kernelcache_sha256"], "native_sha256": sha256(native).hexdigest(),
                "entry": "com.apple.kernel"}
    roots = LIBRARIES if libraries else spec["roots"]
    boot_extensions.check_roots(spec["roots"])
    require(all(name.startswith("com.apple.") for name in roots), "excluded dependency")
    closure = dependency_closure(Image(data), roots)
    require(len(closure) == (9 if libraries else boot_extensions.CLOSURE),
            "unexpected V57AP dependency count")
    src = json.loads(report.read_bytes())
    if libraries:
        require(src["reference_sha256"] == reference, "reference kernel")
        image, record = emit_images(data, native, src, roots, page_size=16384)
        require(sha256(image).hexdigest() == record["candidate_sha256"] and Image(image).kind == 12,
                "framework link result")
    else:
        record = src
    result = summarize(record, expected, reference, closure)
    result["scope"] = "framework ABI test" if libraries else PROFILE
    result["roots"] = roots
    if not libraries:
        result.update(monitor_available=False, loadable=False)
        require(record["candidate_written"] is result["mapping_complete"], "candidate publication")
        if record["candidate_written"]:
            output = report.with_suffix(".macho").read_bytes()
            require(len(output) == record["candidate_bytes"] and sha256(output).hexdigest() == record["candidate_sha256"]
                    and Image(output).kind == 12, "candidate hash or format")
            candidate = Image(output)
            result["collection"] = collection_info(Image(data), candidate, roots, closure,
                                                   record["personalities_dropped"])
            result["layout"] = fileset_budget.validate(fileset_budget.collection(candidate), Image(native))
            objects = {c.label: (products / c.obj).read_bytes() for c in hid_target.CLIENTS}
            reports = {c.label: json.loads((products / (c.label + ".json")).read_bytes())
                       for c in hid_target.CLIENTS}
            require(reports["digitizer"]["headers"] == reports["qsh-device"]["headers"],
                    "mixed IOHIDFamily headers")
            clients = {c.label: hid_target.audit(c, objects[c.label], Image(native), reports[c.label])
                       for c in hid_target.CLIENTS}
            abi, bindings = hid_abi.inspect(candidate, objects, Image(data))
            hid_abi.verify(abi, clients)
            result["hid_abi"] = abi
            if qemu_lun_parent:
                sys.path.insert(0, str(DEVICE / "tests/qemu"))
                from virtio_relink import root_object
                root = root_object(qemu_lun_parent, products)
            else:
                root = storage_target.audit(products, Image(native))
            storage, providers = storage_target.inspect(candidate, root)
            result["storage_abi"] = storage
            if link_hid:
                hid_link.write(products, candidate, objects, abi, bindings, link_hid)
                storage_target.link(products, link_hid, candidate, root, storage, providers)
            result.update(candidate_written=True, bytes=len(output), sha256=record["candidate_sha256"])
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernelcache", type=Path)
    parser.add_argument("products", type=Path, help="directory with the DEVELOPMENT and RELEASE kernels")
    parser.add_argument("report", type=Path, help="kernel.json or kernel.failed.json, or kernel.map.json for --libraries")
    parser.add_argument("--libraries", action="store_true", help="run the separate in-memory framework test")
    parser.add_argument("--upstream", type=Path, default=UPSTREAM)
    parser.add_argument("--link-hid", type=Path, metavar="TREE", help="use this XNU build for the ld-classic test")
    parser.add_argument("--qemu-lun-parent", type=Path, help="verify a QEMU LUN variant against its device parent")
    args = parser.parse_args()
    sys.path.insert(0, str(args.upstream / "kits/XnuPrelink"))
    require(not (args.link_hid and args.libraries), "HID needs a complete fileset")
    summary = check(args.kernelcache, args.products, args.report, args.libraries, link_hid=args.link_hid,
                    qemu_lun_parent=args.qemu_lun_parent)
    print(json.dumps(summary, indent=2))
    sys.exit(0 if summary["mapping_complete"] else 1)

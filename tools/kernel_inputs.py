"""Build local-only XnuPrelink identities from two independently pinned inputs."""
import hashlib
import json
from pathlib import Path
import sys
import tomllib
from types import SimpleNamespace


def read_cache(profile, out):
    from unixnu.ipsw import Ipsw, kernelcache

    config = tomllib.loads(profile.read_text())
    ctx = SimpleNamespace(board=config, out_root=out)
    source = Ipsw(ctx, config["ipsw"]["url"])
    # Keep the 23F84 comparison separate from 23F77. Give each product its own cache root.
    raw = kernelcache(ctx, source).read_bytes()
    if hashlib.sha256(raw).hexdigest() != config["kernel"]["prelink"]["kernelcache_sha256"]:
        raise ValueError("unqualified kernelcache")
    return raw


def imports(raw, owners):
    from kc_image import Image

    image = Image(raw)
    kernel = Image(raw, image.entries["com.apple.kernel"][1])
    slots = {}
    fixups = image.fixups()
    for owner in owners:
        child = Image(raw, image.entries[owner][1])
        for segment in child.segments:
            if segment["name"] != "__DATA_CONST":
                continue
            for va, (target, *_) in fixups.items():
                offset = va - segment["va"]
                if 0 <= offset < segment["size"]:
                    slots[owner, segment["size"], offset] = target
    return kernel, slots


# Only these reviewed imports differ solely in repeated unsigned LDR/STR
# displacements. Both cache digests are pinned before this comparison.
OFFSET_IMPORTS = {
    "_code_signing_configuration", "_vnode_setmountedon", "_vnode_clearmountedon",
    "_cp_os_version", "_csfg_get_teamid", "_proc_parent", "_proc_getexecutablevnode",
    "_proc_getexecutablevnode_noblock",
}


def offset_match(symbol, phone, reference):
    if symbol == "_kprintf" and len(phone) == len(reference) == 100:
        changes = [(a, b) for a, b in zip(phone, reference) if a != b]
        return (len(changes) == 1 and changes[0][0] & 0xffc00000 == 0xb9000000
                and not (changes[0][0] ^ changes[0][1]) & ~0x3ffc00)
    if symbol not in OFFSET_IMPORTS or len(phone) != len(reference):
        return False
    changes = [(a, b) for a, b in zip(phone, reference) if a != b]
    # Require the same displacement change for every differing access.
    return (2 <= len(changes) <= 4
            and len({a - b for a, b in changes}) == 1
            and all(a & 0xff800000 == 0xb9000000 and not (a ^ b) & ~0x3ffc00
                    for a, b in changes))


def derive(phone, reference, fixture, owners):
    from kc_image import scan

    if hashlib.sha256(reference).hexdigest() != fixture["inputs"]["kernelcache_sha256"]:
        raise ValueError("upstream fixture mismatch")
    kernel, slots = imports(phone, owners)
    other, comparison = imports(reference, owners)
    starts = sorted(kernel.function_starts())
    ends = dict(zip(starts, starts[1:]))
    reviewed = {int(item["original"], 16): item for key in ("functions", "data")
                for item in fixture[key]}
    by_target = {}
    for site, target in slots.items():
        by_target.setdefault(target, set()).add(comparison.get(site))
    result = {"inputs": {"entry": "com.apple.kernel",
                         "kernelcache_sha256": hashlib.sha256(phone).hexdigest()},
              "functions": [], "data": []}
    for target, alternatives in sorted(by_target.items()):
        if len(alternatives) != 1:
            continue
        origin = next(iter(alternatives))
        item = reviewed.get(origin)
        if item is None:
            continue
        row = dict(original=hex(target), native_symbol=item["native_symbol"])
        if "original_size" in item:
            if ends.get(target, 0) - target != item["original_size"]:
                continue
            code = kernel.read(target, item["original_size"])
            baseline = other.read(origin, item["original_size"])
            if hashlib.sha256(baseline).hexdigest() != item["original_sha256"]:
                raise ValueError("reference function mismatch")
            left, right = scan(code, target)[2], scan(baseline, origin)[2]
            evidence = "Same reviewed import slot and identical relocation-masked code"
            if left != right:
                if not offset_match(item["native_symbol"], left, right):
                    continue
                evidence = "Same reviewed import slot and reviewed LDR/STR displacement change"
            row.update(original_size=len(code), original_sha256=hashlib.sha256(code).hexdigest(),
                       evidence=evidence)
            result["functions"].append(row)
        elif item["native_symbol"].endswith("9metaClassE") and item.get("addend") == 0:
            row.update(addend=0, evidence="Same reviewed metaclass slot in equal-sized extension constant segments")
            result["data"].append(row)
    return result


EXTENSIONS = ["com.apple.filesystems.apfs", "com.apple.driver.AppleMobileFileIntegrity",
              "com.apple.security.sandbox", "com.apple.iokit.IOHIDFamily", "com.apple.iokit.IOSurface"]


def complete_imports(phone, native, pairing, owners, result):
    """Check D93AP pointer indirection and an inherited IOKit virtual method."""
    from kc_image import Image

    kernel, slots = imports(phone, owners)
    targets = set(slots.values())
    fix = Image(phone).fixups()
    image = Image(native)
    symbols, pointers = image.symbols(), image.fixups()
    names = {s: addr for addr, group in symbols.items() for s in group}
    for addr in targets & fix.keys():
        row = pairing["data"].get(hex(fix[addr][0]))
        if not row or row["how"] != "reference-data":
            continue
        obj = row["name"]
        if obj not in {"__ZN" + cls + "10gMetaClassE" for cls in
                       ("9IOService", "8OSString", "7OSArray", "5IOCPU")}:
            continue
        name = obj.replace("10gMetaClassE", "9metaClassE")
        pointer = pointers.get(names.get(name))
        if (not pointer or pointer[0] != int(row["native"], 16)
                or obj not in symbols.get(pointer[0], ())):
            continue
        result["data"].append(dict(original=hex(addr), native_symbol=name, addend=0,
                                   evidence="Both constant pointers resolve to the same named gMetaClass"))

    method = "__ZN21IOSubMemoryDescriptor8redirectEP4taskb"
    offsets = range(-24, 32, 8)
    sites = [site for site, ptr in pointers.items() if ptr[0] == names[method]]
    site, = sites
    matches = set()
    for loc, ptr in fix.items():
        if ptr[0] not in targets or ptr[1:] != pointers[site][1:]:
            continue
        for off in offsets:
            orig = fix.get(loc + off)
            dest = pointers[site + off]
            if not orig or orig[1:] != dest[1:]:
                break
            if off:
                row = pairing["functions"].get(hex(orig[0]))
                if not row or int(row["native"], 16) != dest[0]:
                    break
        else:
            matches.add(ptr[0])
    target, = matches
    size = min(v for v in kernel.function_starts() if v > target) - target
    result["functions"].append(dict(
        original=hex(target), native_symbol=method, original_size=size,
        original_sha256=hashlib.sha256(kernel.read(target, size)).hexdigest(),
        evidence="Unique imported redirect with six matched neighbors and seven matching slot descriptors"))


def main(kit, tree):
    sys.path[:0] = [str(kit), str(Path("scripts").resolve())]
    profile = Path("profiles/os/ios-26.5-23F77/profile.toml")
    phone = read_cache(profile, Path("out"))
    reference = read_cache(Path("profiles/os/ipados-26.5.2-23F84/profile.toml"), Path("out/reference"))
    fixture = json.loads((kit / "fixtures/fileset-23F84-symbols.json").read_text())
    roots = tomllib.loads(profile.read_text())["kernel"]["prelink"]["roots"]
    from fileset_emit import Image, dependency_closure
    image = Image(phone)
    owners = dependency_closure(image, roots + EXTENSIONS) & image.entries.keys()
    result = derive(phone, reference, fixture, sorted(owners))
    from fileset_match import match_images
    (kit / "fixtures/fileset-d93ap-symbols.json").write_text(json.dumps(result, indent=2) + "\n")
    spec = tomllib.loads(profile.read_text())["kernel"]["prelink"]
    native = (tree / spec["kernel"]).read_bytes()
    pairing = match_images(phone, native, reference_data=(tree / spec["extra_args"][1]).read_bytes())
    complete_imports(phone, native, pairing, sorted(owners), result)
    from kernel_providers import extend
    extend(phone, reference, native, pairing, result)
    print("Local function/data identities:", len(result["functions"]), len(result["data"]))
    (kit / "fixtures/fileset-d93ap-symbols.json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))

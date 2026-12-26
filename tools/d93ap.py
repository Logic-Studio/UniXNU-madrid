"""D93AP 24A446 symbol provenance and original module registration checks."""
import hashlib
import json
import struct

from extract import check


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


# D93AP 24A446 only. These are offsets into each named extension's
# __DATA_CONST, never guest addresses. The two whole-cache hashes pin the
# tables. Compare J820AP's reviewed entries and named 23F77 import neighbors.
IMPORTS = {
    "AppleARMPlatform": {
        0x9a98: "__ZN21IOInterruptController16getInterruptTypeEP9IOServiceiPi",
        0x9aa8: "__ZN21IOInterruptController16disableInterruptEP9IOServicei",
        0x18ad8: "__ZN9IOService15publishResourceEPK8OSSymbolP8OSObject",
        0x18b18: "_madrid_platform_rpc",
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


def platform_call(kernel, address):
    """Check the DriverKit method, descriptors and buffer sizes in each stock cache."""
    from kc_image import scan

    starts = kernel.function_starts()
    check(starts[starts.index(address) + 1] - address == 480, "unexpected platform client size")
    _, refs, words = scan(kernel.read(address, 480), address)
    check(hashlib.sha256(struct.pack("<120I", *words)).hexdigest() ==
          "6e10469b7fdc62e5652af719f7e5e99567ffce3c54574356b167e2751ce59d80",
          "unreviewed platform client")
    loads = {pc - address: dest for pc, dest, kind in refs if kind == "ldst"}
    check(kernel.read(loads[0x48], 16) == struct.pack("<QQ", 0xbf66f4287c60ef85, 0x100) and
          kernel.read(loads[0x60], 8) == struct.pack("<II", 0x4da2b68c, 3) and
          loads[0xb4] == loads[0xdc] and
          kernel.read(loads[0xdc], 8) == struct.pack("<II", 140, 152),
          "wrong CallPlatformFunction message")


def identities(phone, tablet, kit, upstream, roots):
    from fileset_emit import dependency_closure

    fixtures = kit / "fixtures"
    reviewed = json.loads((fixtures / "fileset-24A446-symbols.json").read_bytes())
    owners = sorted(dependency_closure(phone, roots) & phone.entries.keys())
    record = derive(phone.data, tablet.data, reviewed, owners)
    kernel, sites = imports(phone.data, owners)
    other, reference = imports(tablet.data, owners)
    starts = sorted(kernel.function_starts())
    length = {a: b - a for a, b in zip(starts, starts[1:])}
    known = {int(row["original"], 16): row["native_symbol"]
             for group in ("functions", "data") for row in reviewed[group]}
    policy = json.loads((upstream / "scripts/policies/ipados-27.0.1-24A446/prelink-regression.json").read_bytes())
    check(policy["kernelcache_sha256"] == reviewed["inputs"]["kernelcache_sha256"], "wrong policy")
    allowed, found = {}, set()
    for site, target in sites.items():
        owner, _, offset = site
        short = owner.rsplit(".", 1)[-1]
        origin = reference.get(site)
        if origin is None:
            continue
        if hex(origin) in policy["stubbed"].get(owner, {}):
            allowed.setdefault(owner, {})[hex(target)] = policy["stubbed"][owner][hex(origin)]
        symbol = IMPORTS.get(short, {}).get(offset)
        if not symbol:
            continue
        check(known.get(origin, symbol) == symbol, "upstream identity changed")
        found.add((short, offset))
        row = dict(original=hex(target), native_symbol=symbol,
                   evidence=f"Reviewed D93AP/J820AP 24A446 {owner} constant slot {offset:#x}")
        if symbol == "_madrid_platform_rpc":
            platform_call(kernel, target)
            platform_call(other, origin)
            row["evidence"] += ", DriverKit CallPlatformFunction 0xbf66f4287c60ef85"
            # Reporting a missing client is no longer an acceptable fallback.
            allowed.get(owner, {}).pop(hex(target), None)
        if symbol.startswith("_gIO"):
            check(target not in length and known.get(origin) == symbol, "unverified data identity")
            record["data"].append(dict(row, addend=0))
        else:
            size = length[target]
            record["functions"].append(dict(row, original_size=size,
                original_sha256=hashlib.sha256(kernel.read(target, size)).hexdigest()))
    check(len(found) == sum(map(len, IMPORTS.values())), "missing D93AP import slots")
    (fixtures / "fileset-d93ap-symbols.json").write_text(json.dumps(record, indent=2) + "\n",
                                                        encoding="utf8", newline="\n")
    return allowed


AMFI = "com.apple.driver.AppleMobileFileIntegrity"


def registration(image, starts, index, *, words=7, edges=15):
    from kc_image import scan

    def body(i):
        start = starts[i]
        return scan(image.read(start, starts[i + 1] - start), start)

    calls, refs, shape = body(index)
    if len(calls) != 1 or not calls[0][2] or refs or len(shape) != words:
        raise ValueError("unexpected registration wrapper")
    target = starts.index(calls[0][1])
    calls, _, inner = body(target)
    local = [(site - starts[target], starts.index(dest), link)
             for site, dest, link in calls if dest in starts]
    if len(local) != edges:
        raise ValueError("insufficient local registration edges")
    return (shape, target, local, len(calls)), inner


def same_body(phone, reference):
    # Permit only unsigned byte / pointer access offsets in this one callee.
    if len(phone) != len(reference):
        return False
    changes = [(a, b) for a, b in zip(phone, reference) if a != b]
    return len(changes) <= 3 and all(
        a & 0xffc00000 in (0x39000000, 0x39400000, 0xf9400000)
        and not (a ^ b) & ~0x3ffc00 for a, b in changes)


def matched_initializer(source, ref, address, **shape):
    from kc_image import Image

    owner = AMFI
    original = Image(ref.data, ref.entries[owner][1])
    phone = Image(source.data, source.entries[owner][1])
    before = sorted(original.function_starts())
    after = sorted(phone.function_starts())
    if [v - before[0] for v in before] != [v - after[0] for v in after]:
        raise ValueError("AMFI function boundaries differ")
    index = before.index(address)
    expected, baseline = registration(original, before, index, **shape)
    actual, code = registration(phone, after, index, **shape)
    if actual != expected or not same_body(code, baseline):
        raise ValueError("AMFI registration call graph mismatch")
    return {owner: after[index]}


def verify(image, init, slide):
    from fileset_emit import prelink_info
    from kc_image import Image

    _, metadata = prelink_info(image)
    key = "_NativePrelinkEarlySecurityInit"
    found = [(item["CFBundleIdentifier"], item[key] % (1 << 64))
             for item in metadata["_PrelinkInfoDictionary"] if key in item]
    if found != [(AMFI, (init[AMFI] + slide) % (1 << 64))]:
        raise ValueError("AMFI initializer metadata mismatch")
    arm = Image(image.data, image.entries["com.apple.driver.AppleARMPlatform"][1])
    kernel = Image(image.data, image.entries["com.apple.kernel"][1])
    clients = [addr for addr, names in kernel.symbols().items() if "_madrid_platform_rpc" in names]
    base = next(seg["va"] for seg in arm.segments if seg["name"] == "__DATA_CONST")
    check(len(clients) == 1 and image.fixups().get(base + 0x18b18) == (clients[0], 1, 0, 0, 1),
          "AppleARMPlatform did not bind the DriverKit client with expected pointer attributes")

"""Audit D93AP storage import identities in a temporary XnuPrelink fixture.

The source of the reviewed slots is Madrid c147e8f tools/storage_prelink.py.
Recheck the actual caches, matching RELEASE and native kernel on every use.
"""
from collections import Counter
import hashlib
import json
import plistlib
import struct

from d93ap import imports
from extract import check as require

IMAGE4 = "com.apple.security.Image4"
APFS = "com.apple.filesystems.apfs"
WATCHDOG = "com.apple.driver.AppleARMWatchdogTimer"
SMR = "_apfs_smr"
HOOK = "_PE_arm_debug_panic_hook"
# These offsets are in equal-sized D93AP/J820AP 24A446 __DATA_CONST segments.
# The size column describes the original D93AP function, never the replacement.
SITES = {
    (WATCHDOG, 0x1ae8, 0x1a30): (HOOK, None, "_vm_kernel_addrperm_external", "_PE_halt_restart"),
    (APFS, 0xfbd8, 0x5228): (SMR, None, None, None),
    (APFS, 0xfbd8, 0xede0): ("_cluster_max_io_size", 120, "_cluster_lock_direct_read", "_cluster_pagein"),
    (APFS, 0xfbd8, 0xef18): ("_decmpfs_cnode_free", 84, "_decmpfs_cnode_destroy", "_decmpfs_cnode_get_vnode_cached_nchildren"),
    (APFS, 0xfbd8, 0xf128): ("_ktriage_record", 416, "_kernel_thread_start", "_ktriage_register_subsystem_strings"),
    (APFS, 0xfbd8, 0xf4d0): ("_thread_tid", 16, "_thread_terminate", "_throttle_info_reset_window"),
    (APFS, 0xfbd8, 0xf4e8): ("_throttle_lowpri_window", 20, "_throttle_lowpri_io", "_throttle_set_thread_io_policy"),
    (APFS, 0xfbd8, 0xfa68): ("_zfree", 80, "_zdestroy", "_zone_create"),
    (APFS, 0xfbd8, 0xfb48): (SMR, None, "___stack_chk_guard", "_bdevsw"),
}


def same_free_body(phone, reference):
    for args in ([0xaa0103e0, 0xaa1603e1], [0xaa1603e1]):
        sequence = [0xd503419f, *args, 0x94000000, 0xd503409f]
        for i in range(len(reference) - len(sequence) + 1):
            if reference[i:i+len(sequence)] == sequence:
                return phone == reference[:i] + sequence[1:-1] + reference[i+len(sequence):]
    return False


def compare(symbol, phone, reference, original, other, size, ref_size):
    from kc_image import scan

    def analyze(image, start, length):
        calls, refs, code = scan(image.read(start, length), start)
        external = [link for _, target, link in calls if not start <= target < start + length]
        return code, external, len(refs)

    a, b = analyze(phone, original, size), analyze(reference, other, ref_size)
    if symbol in ("_zfree", "_decmpfs_cnode_free"):
        # The other release surrounds bzero with two extra instructions.
        return same_free_body(a[0], b[0]) and a[1:] == b[1:]
    if symbol == "_cluster_max_io_size":
        # Both are leaf functions. The companion fixture and two adjacent
        # functions in the kernel identify the page-size-specific variant.
        return ref_size == 100 and a[1:] == b[1:] == ([], 0)
    return False


def sizes(image):
    starts = sorted(image.function_starts())
    return {a: b-a for a, b in zip(starts, starts[1:])}


def verify_short(name, code, peer):
    # A single field displacement differs in each pair of these leaf functions.
    if name == "_thread_tid":
        expected = [0xd503245f, 0xb4000040, 0xf9427400, 0xd65f03c0]
        other = 0xf9427800
    else:
        require(name == "_throttle_lowpri_window", "unexpected leaf function")
        expected = [0xd503245f, 0xd538d088, 0x395cc508, 0x12000100, 0xd65f03c0]
        other = 0x395d0508
    require(code == expected and peer == expected[:2] + [other] + expected[3:], "unexpected thread field access")


def verify_clock(native, labels, fixups):
    # The exported APFS alias is the clock object. The native _vfs_smr is a
    # pointer to that object, so using the latter directly would add a load.
    address = labels[SMR]
    require(labels["__vfs_smr"] == address != labels["_vfs_smr"]
            and fixups[labels["_vfs_smr"]][0] == address
            and native.read(address, 16) == struct.pack("<QQ", 2, 2), "incorrect APFS SMR indirection")


def verify_triage(left, right, names):
    calls, refs, code = left
    peer_calls, peer_refs, peer = right
    require(len(code) == 104 and len(peer) == 105 and code[70:] == peer[71:]
            and [i for i in range(65) if code[i] != peer[i]] == [15, 24, 43, 47],
            "unexpected ktriage code shape")
    require([names.get(dst) for _, dst, link in calls if link] == ["_kdebug_storage_alloc", "__enable_preemption_underflow"]
            and [link for _, _, link in calls] == [link for _, _, link in peer_calls]
            and len(refs) == len(peer_refs) == 5
            and [a[0] - refs[0][0] for a in refs] == [b[0] - peer_refs[0][0] for b in peer_refs],
            "unexpected ktriage calls or references")


def reference_binding(pairing, target, name, native):
    """Preserve an upstream match only after validating the native definition."""
    key = hex(target)
    require(key not in pairing["data"], "unexpected existing data binding for " + name)
    row = pairing["functions"].get(key)
    if row is None:
        return False
    require(name == "_cluster_max_io_size" and row["name"] == name and row["how"] == "reference-order"
            and row["addend"] == 0 and int(row["native"], 16) == native, "conflicting source match for " + name)
    return True


def review(phone, tablet, native, pairing, fixture):
    from fileset_names import external_definitions
    from kc_image import scan
    kernel, slots = imports(phone.data, (APFS, WATCHDOG))
    other, peers = imports(tablet.data, (APFS, WATCHDOG))
    labels, pointers = external_definitions(native), native.fixups()
    known = {int(row["original"], 16): row for key in ("data", "functions") for row in fixture[key]}
    mapped = {int(addr, 16): row["name"] for key in ("data", "functions") for addr, row in pairing[key].items()}
    lengths, other_lengths = sizes(kernel), sizes(other)
    result = dict(inputs=fixture["inputs"] | dict(kernelcache_sha256=hashlib.sha256(phone.data).hexdigest()),
                  functions=[], data=[])
    checked, existing = {}, {}
    for site, (name, size, before, after) in SITES.items():
        owner, length, offset = site
        target, peer = slots[site], peers[site]
        require(name in labels and lengths.get(target) == size, "absent native symbol or wrong length for " + name)
        if before:
            require((mapped.get(slots[owner, length, offset-8]), mapped.get(slots[owner, length, offset+8]))
                    == (before, after), "unexpected neighboring imports for " + name)
        reviewed = known.get(peer)
        if name in (SMR, "_ktriage_record", "_throttle_lowpri_window", "_cluster_max_io_size"):
            require(reviewed and reviewed["native_symbol"] == ("_vfs_smr" if name == SMR else name),
                    "different upstream identity for " + name)
        if name in checked:
            require(checked[name] == (target, peer), "inconsistent APFS SMR sites")
            continue
        checked[name] = target, peer
        row = dict(original=hex(target), native_symbol=name, evidence=f"Reviewed D93AP/J820AP {owner} slot {offset:#x}")
        if name == SMR:
            verify_clock(native, labels, pointers)
            require(kernel.read(target, 16) == other.read(peer, 16) == struct.pack("<QQ", 2, 2), "wrong VFS clock")
            refs = {symbol for addr, symbol in mapped.items() if symbol in (
                "_nchinit", "_resize_namecache", "_vntblinit", "_vfs_mountroot", "_mount_common", "_dounmount")
                and any(ref[1] == target for ref in scan(kernel.read(addr, lengths[addr]), addr)[1])}
            require(len(refs) == 6, "missing VFS clock references")
        elif name == HOOK:
            require(kernel.read(target, 8) == other.read(peer, 8) == bytes(8)
                    and pointers[labels[HOOK]][0] == labels["_PE_arm_panic_hook"], "wrong watchdog hook")
        else:
            code = kernel.read(target, size)
            ref_size = other_lengths[peer]
            reference = other.read(peer, ref_size)
            if reviewed:
                require(reviewed["original_size"] == ref_size
                        and reviewed["original_sha256"] == hashlib.sha256(reference).hexdigest(), "changed J820AP body")
            left, right = scan(code, target), scan(reference, peer)
            if name in ("_thread_tid", "_throttle_lowpri_window"):
                verify_short(name, left[2], right[2])
            elif name == "_ktriage_record":
                verify_triage(left, right, mapped)
            else:
                require(compare(name, kernel, other, target, peer, size, ref_size), "invalid provider " + name)
                if name in ("_decmpfs_cnode_free", "_zfree"):
                    require([mapped.get(dst) for _, dst, _ in left[0]] == ["___bzero", "_zfree_ext"],
                            "unexpected deallocation calls")
                else:
                    require(name == "_cluster_max_io_size" and mapped.get(target + size) == "_cluster_throttle_io_limit",
                            "unexpected cluster routine order")
            row.update(original_size=size, original_sha256=hashlib.sha256(code).hexdigest())
        if size is None:
            row["addend"] = 0
        if reference_binding(pairing, target, name, labels[name]):
            existing[target] = name
        else:
            result["data" if size is None else "functions"].append(row)
    return result, {site: slots[site] for site in SITES}, existing


def verify_sites(image, original, targets):
    from kc_image import Image
    from fileset_names import external_definitions
    kernel = Image(image.data, image.entries["com.apple.kernel"][1])
    labels = external_definitions(kernel)
    old, new = original.fixups(), image.fixups()
    verify_clock(kernel, labels, new)
    require(new[labels[HOOK]][0] == labels["_PE_arm_panic_hook"], "watchdog callback moved after prelink")
    checked = {}
    # Release inlines two gate helpers. Their callers still need the public rw-gate ABI.
    gates = {0xf1b8: "_lck_rw_gate_close", 0xf1c0: "_lck_rw_gate_destroy"}
    for owner in (APFS, WATCHDOG):
        def segment(cache):
            child = Image(cache.data, cache.entries[owner][1])
            const, = [s for s in child.segments if s["name"] == "__DATA_CONST"]
            return const

        source, dest = segment(original), segment(image)
        if owner == APFS:
            for offset, name in gates.items():
                require(new[dest["va"] + offset] == (labels[name], 1, 0, 0, 1),
                        "wrong read-write gate ABI: " + name)
        for site, target in targets.items():
            identifier, size, offset = site
            if identifier != owner:
                continue
            name, length, _, _ = SITES[site]
            attrs = (1, 0, 0, 1) if length else (0, None, None, None)
            require(source["size"] == dest["size"] == size and offset + 8 <= size
                    and old[source["va"] + offset] == (target, *attrs)
                    and new[dest["va"] + offset] == (labels[name], *attrs), "incorrect linked site for " + name)
            checked.setdefault(owner, {})[hex(offset)] = name
    require(sum(map(len, checked.values())) == len(SITES), "incomplete storage site coverage")
    return checked


FAMILY = "com.apple.iokit.IOStorageFamily"
EFFACEABLE = "com.apple.driver.AppleEffaceableStorage"


def extend(kit, phone, tablet, native, mapping, initial):
    """Write only verified names that the normal upstream run did not resolve."""
    fixture = json.loads((kit / "fixtures/fileset-24A446-symbols.json").read_bytes())
    extra, targets, existing = review(phone, tablet, native, mapping, fixture)
    for owner in (APFS, WATCHDOG):
        expected = Counter(hex(t) for site, t in targets.items() if site[0] == owner and t not in existing)
        require(initial["missing"].get(owner, {}) == dict(expected), "unexpected missing imports for " + owner)
    # XnuPrelink includes the fixtures in the pairing signature. The caller
    # recomputes the whole mapping after this file is added to the local copy.
    path = kit / "fixtures/fileset-madrid-storage-symbols.json"
    with path.open("x", encoding="utf8", newline="\n") as stream:
        json.dump(extra, stream, indent=2)
    return targets


def check_scope(phone, closure, initial, updated, targets):
    """A heuristic name outside the retained kexts is not an imported pointer."""
    from kc_image import Image

    def identities(mapping):
        return {int(address, 16): (row["native"], row.get("addend", 0))
                for group in ("functions", "data") for address, row in mapping[group].items()}

    old, new = identities(initial), identities(updated)
    changed = {t for t in old.keys() | new.keys() if old.get(t) != new.get(t)}
    other = changed - set(targets.values())
    pointers = [slot for slot, fix in phone.fixups().items() if fix[0] in other]
    for owner in set(closure) & phone.entries.keys():
        for segment in Image(phone.data, phone.entries[owner][1]).segments:
            require(not any(0 <= slot - segment["va"] < segment["size"] for slot in pointers),
                    "changed an unrelated retained import: " + owner)


def verify_matching(original, image):
    from fileset_emit import prelink_info

    def entries(cache):
        _, data = prelink_info(cache)
        rows = data["_PrelinkInfoDictionary"]
        return {row["CFBundleIdentifier"]: row for row in rows}

    before, after = entries(original), entries(image)
    result = {}
    for owner, count in ((FAMILY, 5), (APFS, 7)):
        require(before[owner]["OSBundleRequired"] == after[owner]["OSBundleRequired"] == "Local-Root",
                "changed root driver requirement")
        rules = after[owner]["IOKitPersonalities"]
        require(len(rules) == count and rules == before[owner]["IOKitPersonalities"]
                and all(r["CFBundleIdentifier"] == r["IOPersonalityPublisher"] == owner for r in rules.values()),
                "changed original matching rules: " + owner)
        result[owner] = hashlib.sha256(plistlib.dumps(rules, fmt=plistlib.FMT_BINARY)).hexdigest()
    # Follow the 24A446 reference roots. Both kexts are retained. Only AppleImage4
    # publishes a matching rule for the IOPlatformDevice defaults node.
    legacy = "com.apple.security.AppleImage4"
    rules = before[legacy]["IOKitPersonalities"]
    require(set(rules) == {"AppleImage4"} and rules == after[legacy]["IOKitPersonalities"]
            and rules["AppleImage4"]["IOProviderClass"] == "IOPlatformDevice"
            and rules["AppleImage4"]["IONameMatch"] == "defaults", "changed AppleImage4 matching")
    result[legacy] = hashlib.sha256(plistlib.dumps(rules, fmt=plistlib.FMT_BINARY)).hexdigest()
    for owner in (WATCHDOG, EFFACEABLE, IMAGE4):
        require(not after[owner].get("IOKitPersonalities"), "unexpected other driver match: " + owner)
    return result

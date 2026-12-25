"""Replay D93AP APFS imports with XnuPrelink. Optionally stage a separate QEMU restore diagnostic."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import plistlib
import shutil
import struct
import sys
import tempfile
import tomllib

from kernel_inputs import imports
from kernel_platform import TRAP, diagnostic_policy, linked_rpc
from kernel_providers import APFS, WATCHDOG, compare
from kernel_registration import AMFI, verify
from official_boot import DEVICE, PROFILE, require, revision, sha
from platform_init import TRAPS

ZLIB = "com.apple.AppleFSCompression.AppleFSCompressionTypeZlib"
IMAGE4 = "com.apple.security.Image4"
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

def check_strict(report, expected):
    require(not report["stubbed"] and report["stub_symbol"] is None and not report["loadable"]
            and not report["runtime_qualified"] and not report["mapping_complete"]
            and report["missing"] == expected and int(report["collection_slide"], 16) == 0,
            "unexpected strict prelink result")


def verify_sites(image, original, targets):
    from kc_image import Image
    from fileset_names import external_definitions
    kernel = Image(image.data, image.entries["com.apple.kernel"][1])
    labels = external_definitions(kernel)
    old, new = original.fixups(), image.fixups()
    verify_clock(kernel, labels, new)
    require(new[labels[HOOK]][0] == labels["_PE_arm_panic_hook"], "watchdog callback moved after prelink")
    checked = {}
    for owner in (APFS, WATCHDOG):
        def segment(cache):
            child = Image(cache.data, cache.entries[owner][1])
            const, = [s for s in child.segments if s["name"] == "__DATA_CONST"]
            return const

        source, dest = segment(original), segment(image)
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


def image4_match(rows, *, v2=False):
    from image4_registration import LEGACY
    owner, driver = (IMAGE4, "Image4") if v2 else (LEGACY, "AppleImage4")
    entries = [r for r in rows if r["CFBundleIdentifier"] == owner]
    require(len(entries) == 1, "missing or duplicate " + driver + " registration")
    personalities = entries[0].get("IOKitPersonalities", {})
    expected = dict(CFBundleIdentifier=owner, IOClass=driver, IOMatchCategory=driver,
                    IONameMatch="defaults", IOPersonalityPublisher=owner,
                    IOProviderClass="IOPlatformDevice", IOUserClientClass=driver + "UserClient")
    require(personalities == {driver: expected}, "wrong " + driver + " matching rule")
    return hashlib.sha256(plistlib.dumps(personalities, fmt=plistlib.FMT_BINARY, sort_keys=True)).hexdigest()


def storage_matches(original, emitted):
    """Check actual metadata, including individually filtered personalities."""
    from storage_partition import APFS_TYPE

    def entry(rows, owner):
        matches = [r for r in rows if r["CFBundleIdentifier"] == owner]
        require(len(matches) == 1, "missing or duplicate " + owner)
        return matches[0]

    def encoded(value):
        return plistlib.dumps(value, fmt=plistlib.FMT_BINARY, sort_keys=True)

    result = {}
    for owner, count in ((FAMILY, 5), (APFS, 7)):
        old, new = (entry(rows, owner) for rows in (original, emitted))
        source = old["IOKitPersonalities"]
        actual = new.get("IOKitPersonalities", {})
        require(old["OSBundleRequired"] == new["OSBundleRequired"] == "Local-Root"
                and len(actual) == count and encoded(source) == encoded(actual)
                and all(p["CFBundleIdentifier"] == p["IOPersonalityPublisher"] == owner for p in actual.values()),
                "changed storage personalities for " + owner)
        result[owner] = dict(count=count, sha256=hashlib.sha256(encoded(actual)).hexdigest())
    for owner in (WATCHDOG, EFFACEABLE):
        require(not entry(emitted, owner).get("IOKitPersonalities"), "unexpected device-specific driver match")

    apfs = entry(emitted, APFS)["IOKitPersonalities"]
    scheme = "AppleAPFSContainerScheme"
    hints = {}
    for name in (scheme, scheme + "WholeDisk", "AppleAPFSContainer", "AppleAPFSRecovery"):
        item = apfs[name]
        require(item["IOProviderClass"] == "IOMedia" and item["IOMatchCategory"] == "IOStorage"
                and item["IOClass"] == ("AppleAPFSContainer" if name == "AppleAPFSContainer" else scheme),
                "incorrect APFS media provider")
        rule, = item["IOPropertyMatch"]
        if name == scheme + "WholeDisk":
            require(set(rule) == {"Whole"} and rule["Whole"] is True, "wrong whole-media constraint")
        else:
            require(set(rule) == {"Content Hint"}, "unexpected partition constraint")
            hints[name] = rule["Content Hint"]
    require(hints[scheme] == APFS_TYPE and len(set(hints.values())) == 3, "ambiguous APFS content hints")
    for name, provider in (("AppleAPFSMediaBSDClient", "AppleAPFSMedia"),
                           ("AppleAPFSVolumeBSDClient", "AppleAPFSVolume"), (APFS, "IOResources")):
        require(apfs[name]["IOProviderClass"] == provider and apfs[name]["IOResourceMatch"] == "IOBSD",
                "missing APFS BSD dependency")
    return dict(personalities=result, content_hints=hints, whole_disk=True)


def audit(args, kit):
    from fileset_emit import Image, emit_images, prelink_info, write_candidate
    from fileset_match import match_images
    from kernel_layout import PlatformLayout, extended_layout
    spec = tomllib.loads((DEVICE / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))["kernel"]["prelink"]
    meta = json.loads(args.kernel.with_suffix(".json").read_bytes())
    diagnostic_policy(meta, {IMAGE4: TRAPS[IMAGE4]})
    fixture = json.loads((kit / "fixtures/fileset-24A446-symbols.json").read_bytes())
    require(sha(args.kernel) == meta["candidate_sha256"] and sha(args.native) == meta["inputs"]["native_sha256"]
            and sha(args.phone) == spec["kernelcache_sha256"] == meta["inputs"]["kernelcache_sha256"]
            and sha(args.tablet) == fixture["inputs"]["kernelcache_sha256"]
            and sha(args.reference) == meta["reference_sha256"] and meta["page_size"] in (4096, 16384)
            and meta["platform_probe"]["profile"] == PROFILE and meta["stubbed"] == {IMAGE4: TRAPS[IMAGE4]},
            "incorrect input files")
    phone, tablet, native = (Image(p.read_bytes()) for p in (args.phone, args.tablet, args.native))
    pairs = json.loads(args.kernel.with_suffix(".map.json").read_bytes())
    review_record, targets, existing = review(phone, tablet, native, pairs, fixture)
    init = {key: int(value, 16) for key, value in meta["early_security_init"].items()}
    require(set(init) == {AMFI}, "unexpected early registrations")
    roots = [*spec["roots"], AMFI, APFS]
    if args.restore_diagnostic:
        roots.append(ZLIB)
    if args.image4:
        from image4_registration import LEGACY
        from qemu_storage.software_aes import verify_family
        roots.append(LEGACY)
        if args.image4_v2:
            roots.append(IMAGE4)

    def replay(mapping):
        with extended_layout(PlatformLayout):
            return emit_images(phone.data, native.data, mapping, roots, early_security_init=init,
                               page_size=meta["page_size"])

    expected = {IMAGE4: TRAPS[IMAGE4]}
    for owner in (APFS, WATCHDOG):
        expected[owner] = dict(Counter(hex(t) for site, t in targets.items() if site[0] == owner and t not in existing))
    original, before = replay(pairs)
    del original
    check_strict(before, expected)
    require(before["reference_sha256"] == meta["reference_sha256"]
            and before["matcher_signature"] == meta["matcher_signature"], "mismatched source pairing")
    extra = {APFS, WATCHDOG, EFFACEABLE}
    if args.restore_diagnostic:
        extra.add(ZLIB)
    require(set(before["closure"]) == set(meta["closure"]) | extra and set(meta["closure"]).isdisjoint(extra),
            "unexpected storage dependency change")
    # The temporary fixture participates in the upstream matcher signature.
    # Rebuild the entire pairing from the original inputs and matching RELEASE.
    path = kit / "fixtures/fileset-madrid-storage-symbols.json"
    with path.open("x", encoding="utf8", newline="\n") as stream:
        json.dump(review_record, stream, indent=2)
    changed = match_images(phone.data, native.data, reference_data=args.reference.read_bytes())
    candidate, after = replay(changed)
    check_strict(after, {IMAGE4: TRAPS[IMAGE4]})
    for key in ("inputs", "closure", "page_size", "reference_sha256", "early_security_init", "personalities_dropped"):
        require(before[key] == after[key], "different strict replay " + key)
    image = Image(candidate)
    require(APFS not in after["personalities_dropped"] and "com.apple.iokit.IOStorageFamily" not in after["personalities_dropped"],
            "missing storage personalities")
    matches = storage_matches(*(prelink_info(i)[1]["_PrelinkInfoDictionary"] for i in (phone, image)))
    linked_rpc(native, image)
    sites = verify_sites(image, phone, targets)
    if args.image4:
        verify_family(image)
        rules = {}
        original_rows = prelink_info(phone)[1]["_PrelinkInfoDictionary"]
        strict_rows = prelink_info(image)[1]["_PrelinkInfoDictionary"]
        for key in (["apple_image4", "image4_v2"] if args.image4_v2 else ["apple_image4"]):
            rules[key] = image4_match(original_rows, v2=key == "image4_v2")
            require(rules[key] == image4_match(strict_rows, v2=key == "image4_v2"),
                    "strict matching rule changed for " + key)
    if args.restore_diagnostic:
        with extended_layout(PlatformLayout):
            payload, diag = emit_images(phone.data, native.data, changed, roots, stub_symbol=TRAP,
                                        early_security_init=init, page_size=meta["page_size"])
        diagnostic_policy(diag, {IMAGE4: TRAPS[IMAGE4]})
        require(diag["stubbed"] == after["missing"] and diag["closure"] == after["closure"], "trap mismatch")
        final = Image(payload)
        verify(final, init, int(diag["collection_slide"], 16))
        require(linked_rpc(native, final) == int(meta["platform_probe"]["rpc"], 16), "rpc mismatch")
        require(verify_sites(final, phone, targets) == sites and
                storage_matches(*(prelink_info(i)[1]["_PrelinkInfoDictionary"] for i in (phone, final))) == matches,
                "diagnostic storage bindings changed")
        diag["platform_probe"] = meta["platform_probe"]
        diag["restore_probe"] = {"source": meta["candidate_sha256"], "strict_missing": after["missing"]}
        if args.image4:
            verify_family(final)
            final_rows = prelink_info(final)[1]["_PrelinkInfoDictionary"]
            for key, rule in rules.items():
                require(rule == image4_match(final_rows, v2=key == "image4_v2"),
                        "diagnostic matching rule changed for " + key)
            diag.update(rules)
        args.restore_diagnostic.mkdir(parents=True)
        write_candidate(payload, diag, args.restore_diagnostic / "kernel.macho", args.restore_diagnostic / "kernel.json")
    return dict(upstream=revision(args.upstream), kernel=meta["candidate_sha256"], page=meta["page_size"],
                native=meta["inputs"]["native_sha256"], release=meta["reference_sha256"],
                added=sorted(extra), sites=sites, matches=matches, before={k: sum(v.values()) for k, v in expected.items()},
                remaining=after["missing"], mapping_complete=after["mapping_complete"],
                fixture=sha(path), matcher=after["matcher_signature"], runtime_verified=False,
                **({"reference_bindings": sorted(existing.values())} if existing else {}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("upstream", "native", "reference", "phone", "tablet", "kernel", "out"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--restore-diagnostic", type=Path, metavar="NEW_DIR",
                        help="Also emit the APFS + zlib QEMU probe. Strict audit still exits 1 for missing imports.")
    parser.add_argument("--image4", action="store_true",
                        help="Retain the original AppleImage4 defaults personality in a restore probe")
    parser.add_argument("--image4-v2", action="store_true",
                        help="QEMU comparison only. Also retain the original Image4 defaults personality.")
    args = parser.parse_args()
    require(not args.image4_v2 or args.image4, "--image4-v2 requires --image4")
    require(not args.image4 or args.restore_diagnostic, "--image4 requires --restore-diagnostic")
    require(not args.out.exists() and (not args.restore_diagnostic or
            (not args.restore_diagnostic.exists() and args.out.resolve() != args.restore_diagnostic.resolve())),
            "use a new report and a separate new diagnostic directory")
    with tempfile.TemporaryDirectory(dir=args.out.resolve().parent) as work:
        kit = Path(work) / "XnuPrelink"
        shutil.copytree(args.upstream / "kits/XnuPrelink", kit, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        fixture = "fixtures/fileset-d93ap-symbols.json"
        shutil.copyfile(args.kernel.resolve().parent / "XnuPrelink" / fixture, kit / fixture)
        sys.path.insert(0, str(kit))
        report = audit(args, kit)
    with args.out.open("x", encoding="utf8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    if not report["mapping_complete"]:
        raise SystemExit("Storage sites verified. Strict prelink still lacks four Image4 services. See " + str(args.out))

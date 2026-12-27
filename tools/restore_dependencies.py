"""Read original prelink metadata and fileset entries. No output kernel or boot."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import tomllib

from check_board import ROOT, run
from extract import check

HID = "com.apple.iokit.IOHIDEventDriver"
FAMILY = "com.apple.iokit.IOHIDFamily"
COMPONENTS = ("com.apple.filesystems.apfs", "com.apple.iokit.IOStorageFamily",
          "com.apple.security.AppleImage4", "com.apple.security.Image4",
          "com.apple.driver.AppleARMPlatform", "com.apple.driver.AppleMobileFileIntegrity")
PROFILES = ("ipados-26.5.2-23F84", "ipados-27.0.1-24A446")


def sources(upstream):
    """An iPad's root names are the comparison set. Each cache keeps its own identity."""
    pins = {}

    def add(name, digest, profile):
        check(len(digest) == 64 and len(bytes.fromhex(digest)) == 32 and digest not in pins,
              "missing or ambiguous cache identity")
        pins[digest] = (name, profile)

    for profile, phone in zip(PROFILES, ("ios-26.5-23F77", "ios-27.0.1-24A446"), strict=True):
        for parent, os_name, board in ((ROOT / "os-profiles", phone, "D93AP"),
                                       (upstream / "profiles/os", profile, "J820AP")):
            cfg = tomllib.loads((parent / os_name / "profile.toml").read_text("utf8"))
            add(board + "-" + cfg["ipsw"]["build"], cfg["kernel"]["prelink"]["kernelcache_sha256"], profile)
    fixture = upstream / "kits/XnuPrelink/fixtures/fileset-24A446-v57ap-symbols.json"
    record = json.loads(fixture.read_bytes())
    check(pins.get(record["reference_kernelcache_sha256"]) == ("J820AP-24A446", PROFILES[1])
          and record["inputs"]["entry"] == "com.apple.kernel", "unexpected V57AP reference")
    add("V57AP-24A446", record["inputs"]["kernelcache_sha256"], PROFILES[1])
    return pins


def compare(roots, metadata, entries, closure, without):
    """Separate bundle membership, executable entries and IOKit declarations."""
    lookup = {record["CFBundleIdentifier"]: record for record in metadata}
    explicit = set(roots)
    check(len(lookup) == len(metadata) and len(explicit) == len(roots)
          and {HID, FAMILY} <= explicit <= closure <= lookup.keys(), "missing or duplicated bundle")
    check(without < closure and closure - without == {HID} and HID not in entries
          and FAMILY in entries and explicit - entries == {HID}, "review the executable root set")
    bundle = lookup[HID]
    check(bundle.get("_CodelessKextBundlePath") and not bundle.get("CFBundleExecutable"),
          "expected a codeless HID event bundle")
    personalities = bundle.get("IOKitPersonalities")
    check(isinstance(personalities, dict) and personalities, "missing HID matching rules")
    targets = Counter()
    for item in personalities.values():
        check(isinstance(item, dict), "malformed HID rule")
        target = item.get("CFBundleIdentifierKernel") or item.get("CFBundleIdentifier")
        check(target == FAMILY, "review the HID matching target")
        targets[target] += 1
    return dict(roots=len(roots), closure=len(closure), fileset_entries=len(closure & entries),
                codeless_root=HID, matching_targets=dict(targets), without_hid=len(without),
                new_fileset_entries=len((closure - without) & entries))


def inspect_cache(upstream, data):
    digest = hashlib.sha256(data).hexdigest()
    pins = sources(upstream)
    check(digest in pins, "unknown kernel collection")
    name, profile = pins[digest]
    cfg = tomllib.loads((upstream / "profiles/os" / profile / "profile.toml").read_text("utf8"))
    roots = cfg["kernel"]["prelink"]["roots"]
    check(len(roots) == 31 and all(item.startswith("com.apple.") for item in roots),
          "review the comparison roots")

    from fileset_emit import dependency_closure, prelink_info
    from kc_image import Image
    cache = Image(data)
    check(cache.kind == 12, "expected MH_FILESET")
    metadata = prelink_info(cache)[1]["_PrelinkInfoDictionary"]
    all_bundles = dependency_closure(cache, roots)
    # Drop the single identifier only for a metadata set difference. Neither list is linked here.
    without = dependency_closure(cache, [item for item in roots if item != HID])
    result = compare(roots, metadata, set(cache.entries), all_bundles, without)

    def build_id(identifier):
        entry = Image(data, cache.entries[identifier][1])
        commands = [(pos, size) for kind, pos, size in entry.commands if kind == 0x1B]  # LC_UUID
        check(len(commands) == 1 and commands[0][1] == 24, "expected one build UUID")
        pos = commands[0][0]
        uuid = data[pos + 8:pos + 24]
        check(len(uuid) == 16 and any(uuid), "invalid build UUID")
        return uuid

    selected = [key for key in COMPONENTS if key in cache.entries]
    result.update(cache=digest, comparison=profile,
                  no_entry=sorted(set(COMPONENTS) - set(selected)),
                  kernel_uuid_sha256=hashlib.sha256(build_id("com.apple.kernel")).hexdigest(),
                  component_uuids_sha256=hashlib.sha256(b"".join(map(build_id, selected))).hexdigest())
    return name, result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", required=True, type=Path)
    parser.add_argument("caches", nargs="+", type=Path)
    args = parser.parse_args()
    upstream = args.upstream.resolve(strict=True)
    kit = upstream / "kits/XnuPrelink"

    def git(path, *args):
        return run("git", "-C", path, *args).strip()

    rev = git(upstream, "rev-parse", "HEAD:kits/XnuPrelink")
    check(rev == git(kit, "rev-parse", "HEAD") and not git(kit, "status", "--porcelain", "--untracked-files=all")
          and not git(upstream, "status", "--porcelain", "--", "profiles/os"), "check upstream inputs")
    sys.path.insert(0, str(kit))
    rows = {}
    for path in args.caches:
        check(path.is_file() and 0 < path.stat().st_size <= 256 << 20, "expected a local kernel collection")
        name, result = inspect_cache(upstream, path.read_bytes())
        check(name not in rows, "repeated collection")
        rows[name] = result
    payload = dict(scope="metadata", upstream=git(upstream, "rev-parse", "HEAD"), prelink=rev,
                   components=COMPONENTS, results=rows)
    print(json.dumps(payload, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

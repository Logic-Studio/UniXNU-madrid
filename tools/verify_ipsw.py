"""Offline integrity and fileset inventory for the standard V57AP restore image."""
import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import sys
import tomllib
import zipfile

import boot_extensions
from wiring import DEVICE, require

PROFILE = DEVICE / "os-profiles/ios-27.0.1-24A446-v57ap/profile.toml"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inspect_manifest(archive, spec):
    manifest = plistlib.loads(archive.read("BuildManifest.plist"))
    require(manifest["SupportedProductTypes"] == [spec["product"]]
            and manifest["ProductBuildVersion"] == spec["build"]
            and manifest["ProductVersion"] == spec["version"], "restore product")
    identities = []
    for operation in ("Erase", "Upgrade"):
        variant = f"Customer {operation} Install (IPSW)"
        rows = [item for item in manifest["BuildIdentities"]
                if item["Info"]["DeviceClass"] == spec["device_class"] and item["Info"]["Variant"] == variant]
        require(len(rows) == 1, variant)
        row = rows[0]
        require(int(row["ApChipID"], 0) == spec["chip_id"] and int(row["ApBoardID"], 0) == spec["board_id"],
                "restore platform")
        identities.append(row["Manifest"])
    paths = {}
    for key in [*spec["fetch"], "OS", "Cryptex1,SystemOS"]:
        a, b = [identity[key] for identity in identities]
        name = a["Info"]["Path"]
        require(name == b["Info"]["Path"] and archive.namelist().count(name) == 1 and name not in paths, key)
        paths[name] = key
        digest = hashlib.sha256()
        apple = hashlib.sha384()
        with archive.open(name) as member:
            for chunk in iter(lambda: member.read(4 << 20), b""):
                digest.update(chunk)
                if key in spec["fetch"]:
                    apple.update(chunk)
        require(digest.hexdigest() == spec["sha256"][Path(name).name], name)
        # AEA volume hashes in the manifest refer to a different representation.
        if key in spec["fetch"]:
            require(apple.digest() == a["Digest"] == b["Digest"], key + " SHA-384")
    return paths


def fileset(path, prelink, upstream):
    sys.path.insert(0, str(upstream / "kits/XnuPrelink"))
    from kc_image import Image
    require(sha256(path) == prelink["kernelcache_sha256"], "decompressed kernelcache")
    image = Image(path.read_bytes())
    require(image.kind == 12 and "com.apple.kernel" in image.entries, "Mach-O fileset")
    boot_extensions.check_roots(prelink["roots"])
    missing = set(prelink["roots"]).difference(image.entries)
    require(not missing, "missing fileset roots " + str(sorted(missing)))
    audio = Image(image.data, image.entries["com.apple.iokit.IOAudio2Family"][1])
    # The V57AP binding uses the native link base. The Apple donor has its own VA base.
    table = image.base + (0xfffffff0082d4408 - 0xfffffff007004000)
    require(any(s["name"] == "__DATA_CONST" and s["va"] <= table
                and table + 197 * 8 <= s["va"] + s["filesize"] for s in audio.segments),
            "IOAudio2Device table outside the donor family")
    return {"fileset_entries": len(image.entries), "selected_roots": len(prelink["roots"]),
            "donor_audio_vtable": hex(table)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ipsw", type=Path)
    parser.add_argument("--kernelcache", type=Path, help="decompressed Apple cache")
    parser.add_argument("--upstream", type=Path, default=DEVICE.parent / "UniXNU")
    args = parser.parse_args()
    if not (args.ipsw or args.kernelcache):
        parser.error("supply a restore archive, a decompressed cache or both")
    model = tomllib.loads(PROFILE.read_text("utf8"))
    spec = model["ipsw"]
    report = {"device_class": spec["device_class"], "build": spec["build"]}
    if args.ipsw:
        digest = sha256(args.ipsw)
        require(digest == spec["archive_sha256"], "restore archive SHA-256")
        with zipfile.ZipFile(args.ipsw) as archive:
            report.update(archive_sha256=digest, members=inspect_manifest(archive, spec))
    if args.kernelcache:
        report.update(fileset(args.kernelcache, model["kernel"]["prelink"], args.upstream))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

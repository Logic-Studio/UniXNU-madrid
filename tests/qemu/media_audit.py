"""Check the V57AP APFS object maps and restore manifest. This is not Image4 authentication."""
import argparse
from hashlib import file_digest, sha256, sha384
import json
from pathlib import Path
import plistlib
import struct
import uuid
import zipfile

import volumes
from verify_outputs import OS
from wiring import require


def value(data, offset):
    return struct.unpack_from("<Q", data, offset)[0]


def physical(handle, size, index, kind):
    require(0 <= index < size // volumes.BLOCK, "invalid APFS physical address")
    handle.seek(index * volumes.BLOCK)
    block = handle.read(volumes.BLOCK)
    require(volumes.checksum(block) and struct.unpack_from("<I", block, 24)[0] == kind,
            "invalid APFS object type or checksum")
    return block


def lookup(handle, size, omap, key, xid, kind):
    """Resolve only the fixed-size, physical object maps in these two pinned containers."""
    desc = physical(handle, size, omap, 0x4000000b)
    require(value(desc, 8) == omap and value(desc, 16) == xid, "unexpected object map identity")
    node = value(desc, 48)
    previous = None
    for depth in range(2):
        root = not depth
        data = physical(handle, size, node, 0x40000002 if root else 0x40000003)
        flags, level, count, off, space = struct.unpack_from("<HHIHH", data, 32)
        table, end = 56 + off, volumes.BLOCK - (40 if root else 0)
        require(value(data, 8) == node and value(data, 16) <= xid and
                struct.unpack_from("<I", data, 28)[0] == 11 and level <= 1 and
                (previous is None or level == previous - 1) and
                flags == (int(root) | (0 if level else 2) | 4) and
                0 < count*4 <= space and table + space < end, "unsupported APFS object map")
        if root:
            require(struct.unpack_from("<III", data, end+4) == (volumes.BLOCK, 16, 16), "object map node layout")
        entries = []
        for i in range(count):
            k, v = struct.unpack_from("<HH", data, table+4*i)
            start = table + space + k
            stop = end - v
            require(start+16 <= stop and stop + (8 if level else 16) <= end, "object map item bounds")
            index = struct.unpack_from("<QQ", data, start)
            require(not entries or entries[-1][0] < index, "unsorted object map")
            entries.append((index, stop))
        matches = [row for row in entries if row[0] <= (key, xid)]
        require(matches, "missing APFS mapping")
        (oid, tx), position = matches[-1]
        if level:
            node, previous = value(data, position), level
            continue
        status, length, index = struct.unpack_from("<IIQ", data, position)
        require(oid == key and not status and length == volumes.BLOCK, "unexpected APFS virtual mapping")
        result = physical(handle, size, index, kind)
        require(value(result, 8) == key and value(result, 16) == tx, "wrong APFS object version")
        return result, index
    raise ValueError("APFS tree deeper than the selected V57AP profile")


def active(path, record, seal):
    size = record["bytes"]
    with path.open("rb") as f:
        container = physical(f, size, 0, 0x80000001)
        xid = value(container, 16)
        count, = struct.unpack_from("<I", container, 180)
        require(container[32:36] == b"NXSB" and 0 < count <= 100 and
                not any(container[192:184+8*count]) and value(container, 184) != 0, "single volume required")
        vol, index = lookup(f, size, value(container, 160), value(container, 184), xid, 13)
        require(vol[32:36] == b"APSB" and index*volumes.BLOCK in record["superblocks"] and
                str(uuid.UUID(bytes=vol[240:256])).upper() == record["uuid"], "active volume mismatch")
        sealed, meta = bool(value(vol, 56) & 0x20), value(vol, 0x400)
        require(sealed == bool(meta), "inconsistent APFS integrity metadata")
        # apfs_superblock_t fields in the active object, not the first APSB on disk.
        result = dict(container_xid=xid, volume_xid=value(vol, 16), active_volume_block=index,
                      role=struct.unpack_from("<H", vol, 964)[0], snapshots=value(vol, 216),
                      sealed_volume_flag=sealed, seal_compared=False)
        if sealed:
            data, location = lookup(f, size, value(vol, 128), meta, value(vol, 16), 30)
            version, flags, algorithm, start, broken = struct.unpack_from("<4IQ", data, 32)
            require((version, flags, algorithm, broken) == (2, 0, 1, 0) and 128 <= start <= volumes.BLOCK-32 and
                    data[start:start+32] == seal, "APFS seal differs from the paired IM4P root hash")
            result.update(integrity_block=location, seal_compared=True)
        return result


def manifest(archive, files):
    inputs = OS["ipsw"]
    with archive.open("rb") as fp:
        require(file_digest(fp, "sha256").hexdigest() == inputs["archive_sha256"], "unexpected restore archive")
    with zipfile.ZipFile(archive) as z:
        data = plistlib.loads(z.read("BuildManifest.plist"))
        require(data["ProductBuildVersion"] == inputs["build"] and data["ProductVersion"] == inputs["version"]
                and data["SupportedProductTypes"] == [inputs["product"]], "restore identity")
        pairs = []
        for action in ("Erase", "Upgrade"):
            row, = [r for r in data["BuildIdentities"] if r["Info"]["DeviceClass"] == inputs["device_class"]
                    and r["Info"]["Variant"] == f"Customer {action} Install (IPSW)"]
            require(int(row["ApChipID"], 0) == inputs["chip_id"] and int(row["ApBoardID"], 0) == inputs["board_id"],
                    "wrong restore target")
            pairs.append(row["Manifest"])

        def paired(key):
            part, other = (m[key] for m in pairs)
            name = part["Info"]["Path"]
            require(other["Info"]["Path"] == name and z.namelist().count(name) == 1 and
                    part["Info"].get("Personalize") is other["Info"].get("Personalize") and
                    part["Digest"] == other["Digest"] and len(part["Digest"]) == 48, "mixed restore inputs")
            return name, part["Digest"], part["Info"].get("Personalize")

        def payload(key, name, tag, length):
            path, expected, personalized = paired(key)
            require(path == name and personalized is True and z.getinfo(path).file_size == length,
                    "unexpected restore component")
            raw = z.read(path)
            require(sha384(raw).digest() == expected and raw.count(b"\x16\x04IM4P\x16\x04"+tag) == 1,
                    "restore component type or checksum")
            return raw

        targets = (("v57os", "OS", "SystemVolume", b"isys"),
                   ("v57systemos", "Cryptex1,SystemOS", "Cryptex1,SystemVolume", b"cssy"))
        originals = {role: paired(key) for role, key, _, _ in targets}
        # Compare both release digests while scanning each 24A446 volume once.
        records = volumes.verify_pair(*files, apple_digests={k: row[1] for k, row in originals.items()})
        report = {}
        for index, (role, key, component, tag) in enumerate(targets):
            path = files[index]
            name, expected, personalized = originals[role]
            require(name in inputs["sha256"] and name.endswith(".dmg.aea") and personalized is False,
                    "unexpected APFS image input")
            encoded = payload(component, f"Firmware/{name}.root_hash", tag, 229)
            require(encoded[:21] == b"\x30\x81\xe2\x16\x04IM4P\x16\x04"+tag+b"\x16\x010\x04\x81\xd0" and
                    struct.unpack_from("<4I", encoded, 21) == (2, 0, 1, 32), "root hash IM4P envelope")
            report[role] = dict(apple_sha384=expected.hex(), type=tag.decode(), root_hash_sha256=sha256(encoded).hexdigest(),
                                personalization_required=True, **active(path, records[role], encoded[37:69]))
            if key == "OS":
                canonical = payload("Ap,SystemVolumeCanonicalMetadata", f"Firmware/{name}.mtree", b"msys", 40104289)
                report[role]["canonical_metadata_sha256"] = sha256(canonical).hexdigest()
        return records, report


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("ipsw", "os-image", "systemos-image", "output"):
        cli.add_argument("--"+key, type=Path, required=True)
    args = cli.parse_args()
    files = (args.os_image, args.systemos_image)
    records, checks = manifest(args.ipsw, files)
    evidence = dict(volumes=records, manifest=checks, build=OS["ipsw"]["build"], root_authenticated=False,
                    personalized_manifest_supplied=False, hardware_tested=False, boot_passed=False)
    with args.output.open("x", encoding="utf8") as out:
        json.dump(evidence, out, indent=2, sort_keys=True)
        out.write("\n")
    print("Matched both customer restore identities, object maps and APFS volume IDs. No boot authentication asserted.")

"""Offline D93AP 24A446 inputs. No mounting, extraction of protected data or device access."""
import hashlib
import struct
import tomllib
from types import SimpleNamespace
import uuid

from check_board import ROOT, PROFILE
from check_inputs import check_profile, verify
from extract import check as require
from stage5 import sha

from qemu_storage.policy import PIN

WINDOWS = PIN["policy"]["windows"]
COMPONENTS = {
    "SystemVolume": ("OS", ".root_hash", b"isys", 229),
    "Cryptex1,SystemVolume": ("SystemOS", ".root_hash", b"cssy", 229),
    "Ap,SystemVolumeCanonicalMetadata": ("OS", ".mtree", b"msys", 39801610),
}


def normal_identities(archive):
    identity = archive.identity
    variants = {"Customer Erase Install (IPSW)": "Erase", "Customer Upgrade Install (IPSW)": "Update"}
    rows = [row for row in archive.manifest["BuildIdentities"]
            if row["Info"]["Variant"] in variants and row["Info"]["DeviceClass"] == "d93ap"]
    require(len(rows) == 2 and {r["Info"]["Variant"] for r in rows} == variants.keys()
            and identity in rows and identity["Info"]["RestoreBehavior"] == "Erase"
            and int(identity["ApBoardID"], 16) == 12 and int(identity["ApChipID"], 16) == 0x8140,
            "expected the two normal D93AP identities, not Recovery")
    for row in rows:
        require(row["Info"]["RestoreBehavior"] == variants[row["Info"]["Variant"]]
                and all(row[k] == identity[k] for k in ("ApBoardID", "ApChipID")),
                "unexpected D93AP restore identity")
    return rows


def component(archive, name):
    """Bind each restore component to its own disk and both normal identities."""
    volume, suffix, tag, size = COMPONENTS[name]
    disk = WINDOWS[volume]
    member = disk["member"]
    path = "Firmware/" + member + suffix
    rows = normal_identities(archive)
    require(archive.zip.getinfo(path).file_size == size, "unexpected restore component length")
    data = archive.zip.read(path)
    digest = hashlib.sha384(data).digest()
    for row in rows:
        manifest = row["Manifest"]
        entry = manifest[name]
        require(manifest[disk["component"]]["Info"]["Path"] == member
                and entry["Info"]["Path"] == path and entry["Info"]["Personalize"] is True
                and entry["Info"]["IsLoadedByiBoot"] is False
                and entry["Info"]["IsLoadedByiBootStage1"] is False
                and entry["Digest"] == digest, "volume identity or component mismatch: " + name)
    # A bare, unmodified IM4P. Never treat a matching manifest digest as a ticket.
    prefix = b"\x30\x81\xe2" if suffix == ".root_hash" else b"\x30\x84\x02\x5f\x53\x04"
    require(data.startswith(prefix + b"\x16\x04IM4P\x16\x04" + tag), "wrong 24A446 IM4P type")
    return data, dict(path=path, form="IM4P", type=tag.decode(), bytes=len(data),
                      manifest_sha384=digest.hex(), personalize=True, loaded_by_iboot=False)


def inspect_apfs(stream, window):
    """Follow the single-record container object map of these two SHA-pinned raw images.

    Offsets follow Apple's APFS reference (nx_superblock_t, omap_phys_t,
    btree_node_phys_t and apfs_superblock_t). Do not scan for stale APSB copies.
    """
    def block(index):
        require(0 <= index < window["blocks"], "APFS block outside disk")
        stream.seek(4096 * index)
        data = stream.read(4096)
        require(len(data) == 4096, "short APFS metadata")
        return data

    def u64(data, offset):
        return struct.unpack_from("<Q", data, offset)[0]

    nx = block(0)
    require(nx[32:36] == b"NXSB" and struct.unpack_from("<IQ", nx, 36) == (4096, window["blocks"])
            and u64(nx, 184) and not any(nx[192:184 + 8 * 100]), "expected one D93AP APFS volume")
    xid = u64(nx, 16)
    omap = block(u64(nx, 160))
    require(u64(omap, 8) == u64(nx, 160) and u64(omap, 16) == xid and u64(omap, 24) == 0x4000000b,
            "wrong container object map")
    root = block(u64(omap, 48))
    # Physical root, fixed-size leaf, one live record. Its value is measured
    # backwards from the end of the node data, before the 40-byte btree_info.
    require(u64(root, 8) == u64(omap, 48) and u64(root, 16) == xid
            and struct.unpack_from("<IIHHIH", root, 24) == (0x40000002, 11, 7, 0, 1, 0),
            "unexpected D93AP object map tree")
    key_offset, value_offset = struct.unpack_from("<HH", root, 56)
    key = 56 + struct.unpack_from("<H", root, 42)[0] + key_offset
    value = 4096 - 40 - value_offset
    require(60 <= key and key + 16 <= value <= 4096 - 40 - 16
            and struct.unpack_from("<QQ", root, key) == (u64(nx, 184), xid)
            and struct.unpack_from("<II", root, value) == (0, 4096), "invalid volume mapping")
    volume = block(u64(root, value + 8))
    identity = str(uuid.UUID(bytes=volume[240:256])).upper()
    require(volume[32:36] == b"APSB" and u64(volume, 8) == u64(nx, 184)
            and u64(volume, 16) == xid and identity == window["uuid"], "wrong APFS volume")
    flags = u64(volume, 56)
    require(not u64(volume, 1024) or flags & 0x20, "integrity metadata on an unsealed volume")
    return dict(uuid=identity, xid=xid, role=hex(struct.unpack_from("<H", volume, 964)[0]),
                group=str(uuid.UUID(bytes=volume[1008:1024])).upper(),
                incompatible_features=hex(flags), sealed_flag=bool(flags & 0x20),
                snapshots=u64(volume, 216), integrity_meta_oid=u64(volume, 1024))


def monitors(archive):
    """Confirm normal-install identities only. Never stage or run these monitor binaries."""
    result = {}
    for name, path, size, tag in (
            ("Ap,SecurePageTableMonitor", "Firmware/sptm.t8140.release.im4p", 210090, b"sptm"),
            ("Ap,TrustedExecutionMonitor", "Firmware/txm.iphoneos.release.im4p", 223884, b"trxm")):
        require(archive.zip.getinfo(path).file_size == size, "unexpected D93AP monitor length")
        raw = archive.zip.read(path)
        digest = hashlib.sha384(raw).digest()
        require(raw[5:17] == b"\x16\x04IM4P\x16\x04" + tag, "unexpected monitor type")
        for row in normal_identities(archive):
            entry = row["Manifest"][name]
            require(entry["Info"]["Path"] == path and entry["Info"]["Personalize"] is True and
                    entry["Digest"] == digest, "monitor manifest mismatch")
        result[name] = dict(path=path, bytes=size, type=tag.decode(), manifest_sha384=digest.hex())
    return result


def forwarded(wrapper, decode):
    """Decode only the checked D93AP SystemVolume. Retain the original payload verbatim."""
    data = decode(wrapper)
    require(len(data) == 208 and struct.unpack_from("<4I", data) == (2, 0, 1, 32)
            and wrapper == b"\x30\x81\xe2\x16\x04IM4P\x16\x04isys\x16\x010\x04\x81\xd0" + data,
            "unexpected D93AP forwarded root hash")
    return data


def root_uuid(profile):
    """Check the UniXNU OS window model against the independent read policy."""
    windows = profile["userdata"]["windows"]
    require([(item["name"], item["component"]) for item in windows] ==
            [(role, WINDOWS[role]["component"]) for role in ("OS", "SystemOS")], "unexpected IPSW windows")
    require(not windows[0].get("optional", False), "OS window cannot be optional")
    for role, spec in WINDOWS.items():
        label = role.lower()
        require(profile["root"][label + "_volume_uuid"] == spec["uuid"]
                and profile["root"][label + "_image_sha256"] == spec["sha256"], "wrong root profile: " + role)
    selected = profile["payload"]["adt"]["root_match_volume_uuid"]
    require(selected == profile["root"]["os_volume_uuid"], "OS UUID is not the selected root")
    return selected


def verify_raw(stream, spec, identities):
    """For these two D93AP components, Digest covers the logical disk bytes."""
    pin, digest = hashlib.sha256(), hashlib.sha384()
    size = 0
    for chunk in iter(lambda: stream.read(8 << 20), b""):
        size += len(chunk)
        pin.update(chunk)
        digest.update(chunk)
    require(size == spec["size"] and pin.hexdigest() == spec["sha256"], "raw disk size or SHA-256 mismatch")
    checked = []
    for identity in identities:
        entry = identity["Manifest"][spec["component"]]
        info = entry["Info"]
        require(info["Path"] == spec["member"] and info["HashMethod"] == "sha2-384" and
                info["Personalize"] is False and entry["Digest"] == digest.digest(),
                "raw disk differs from BuildManifest: " + spec["component"])
        checked.append(identity["Info"]["RestoreBehavior"])
    require(sorted(checked) == ["Erase", "Update"], "missing normal identity")
    return dict(raw_sha384=digest.hexdigest(), identities=sorted(checked))


def originals(ipsw, disks, out):
    """Recheck all input bytes independently of previous boot and policy reports."""
    from unixnu.ipsw import Ipsw, im4p_payload
    profile = tomllib.loads((ROOT / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))
    spec = profile["ipsw"]
    check_profile(spec)
    require(ipsw.is_file() and sha(ipsw) == spec["archive_sha256"] == PIN["policy"]["ipsw"], "different restore archive")
    require((spec["product"], spec["device_class"], spec["build"]) ==
            ("iPhone17,1", "d93ap", "24A446"), "unexpected release")
    require(disks.keys() == WINDOWS.keys(), "OS and SystemOS required")
    report = {"ipsw": spec["archive_sha256"], "root_match_volume_uuid": root_uuid(profile),
              "volumes": {}, "apple_root_confirmed": False}
    require(out.is_dir() and not (out / 'ipsw').exists(), 'use a new IPSW work directory')
    archive = Ipsw(SimpleNamespace(out_root=out, board=profile), str(ipsw.resolve()))
    with archive.stream, archive.zip:
        verify(archive, spec)
        identities = normal_identities(archive)
        report["monitors"] = monitors(archive)
        report["restore"] = {}
        root, report["restore"]["SystemVolume"] = component(archive, "SystemVolume")
        for key in ("Cryptex1,SystemVolume", "Ap,SystemVolumeCanonicalMetadata"):
            _, report["restore"][key] = component(archive, key)
    for name, path in disks.items():
        spec = WINDOWS[name]
        require(path.is_file() and path.stat().st_size == spec["size"] == spec["blocks"] * 4096,
                f"raw image mismatch for {name}")
        with path.open("rb") as file:
            validated = verify_raw(file, spec, identities)
            file.seek(0)
            report["volumes"][name] = dict(spec, **validated, first_sector=hashlib.sha256(file.read(512)).hexdigest(),
                                           apfs=inspect_apfs(file, spec))
    payload = forwarded(root, im4p_payload)
    report["forwarded"] = dict(component="SystemVolume", size=len(payload),
                               sha256=hashlib.sha256(payload).hexdigest())
    return payload, report

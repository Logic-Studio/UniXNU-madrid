"""Read the original D93AP system-volume inputs for the QEMU ESP."""
from contextlib import closing
import hashlib
import struct
from types import SimpleNamespace
import uuid

from qemu_root.media import require, source


def component(archive, windows, volume, name, tag):
    """Bind a root hash to its own disk and both normal restore identities."""
    disk = windows[volume]
    member = disk["member"]
    path = "Firmware/" + member + ".root_hash"
    identity = archive.identity
    variants = {"Customer Erase Install (IPSW)": "Erase", "Customer Upgrade Install (IPSW)": "Update"}
    rows = [row for row in archive.manifest["BuildIdentities"]
            if row["Info"]["Variant"] in variants and row["Info"]["DeviceClass"] == "d93ap"]
    require(len(rows) == 2 and {r["Info"]["Variant"] for r in rows} == variants.keys()
            and identity in rows and identity["Info"]["RestoreBehavior"] == "Erase",
            "expected the two normal D93AP identities, not Recovery")
    require(archive.zip.getinfo(path).file_size == 229, "unexpected 24A446 root hash length")
    data = archive.zip.read(path)
    digest = hashlib.sha384(data).digest()
    for row in rows:
        manifest = row["Manifest"]
        entry = manifest[name]
        require(row["Info"]["RestoreBehavior"] == variants[row["Info"]["Variant"]]
                and all(row[k] == identity[k] for k in ("ApBoardID", "ApChipID"))
                and manifest[disk["component"]]["Info"]["Path"] == member
                and entry["Info"]["Path"] == path and entry["Info"]["Personalize"] is True
                and entry["Digest"] == digest, "volume identity or root hash mismatch: " + name)
    # A bare, unmodified IM4P. Never treat a matching manifest digest as a ticket.
    require(data.startswith(b"\x30\x81\xe2\x16\x04IM4P\x16\x04" + tag), "wrong 24A446 IM4P type")
    return data, dict(path=path, form="IM4P", type=tag.decode(), bytes=len(data),
                      manifest_sha384=digest.hex(), personalize=True)


def restore_inputs(ipsw, out, policy):
    archive, digest = source(SimpleNamespace(out_root=out), ipsw)
    with closing(archive.stream), archive.zip:
        require(digest == policy["ipsw"], "policy and restore image differ")
        root, os_info = component(archive, policy["windows"], "OS", "SystemVolume", b"isys")
        _, system_info = component(archive, policy["windows"], "SystemOS", "Cryptex1,SystemVolume", b"cssy")
    return root, {"SystemVolume": os_info, "Cryptex1,SystemVolume": system_info}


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
    return dict(uuid=identity, xid=xid, incompatible_features=hex(flags), sealed_flag=bool(flags & 0x20),
                snapshots=u64(volume, 216), integrity_meta_oid=u64(volume, 1024))

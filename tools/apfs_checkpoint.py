"""Resolve the active checkpoint of the two pinned, single-volume D93AP restore disks.

Only contiguous checkpoint rings and single-record OMAPs are supported.
The input disks are immutable and verified before inspection. A malformed
checkpoint fails inspection instead of triggering filesystem recovery.
"""
import re
import struct

from extract import check

BLOCK = 4096
NX = 0x80000001
CP_MAP = 0x4000000c


def u64(data, offset):
    return struct.unpack_from("<Q", data, offset)[0]


def validate_checksum(data):
    """Validate the ordinary APFS object Fletcher-64 checksum."""
    check(len(data) == BLOCK, "truncated APFS block")
    a = b = 0
    for word, in struct.iter_unpack("<I", memoryview(data)[8:]):
        a += word
        b += a
    mod = 0xffffffff
    low = mod - (a + b) % mod
    high = mod - (a + low) % mod
    check(struct.unpack_from("<II", data) == (low, high), "invalid APFS object checksum")


def checkpoints(read, blocks):
    """Select the highest XID and require its complete mapping on these exact inputs."""
    locator = read(0)
    validate_checksum(locator)
    geometry = struct.unpack_from("<IIQQ", locator, 104)
    ds, size, base, data = geometry
    check(locator[32:36] == b"NXSB" and struct.unpack_from("<IQ", locator, 36) == (BLOCK, blocks)
          and u64(locator, 8) == 1 and u64(locator, 24) == NX, "unexpected APFS locator")
    check(2 <= ds <= 256 and 0 < size < (1 << 31) and 0 < base <= blocks - ds
          and 0 < data <= blocks - size and (base + ds <= data or data + size <= base),
          "invalid or unsupported checkpoint ring geometry")
    candidates = {}
    for index in range(ds):
        entry = read(base + index)
        if entry[32:36] != b"NXSB":
            continue
        validate_checksum(entry)
        xid = u64(entry, 16)
        check(xid and xid not in candidates and u64(entry, 8) == 1 and u64(entry, 24) == NX
              and entry[32:48] == locator[32:48] and entry[72:88] == locator[72:88]
              and struct.unpack_from("<IIQQ", entry, 104) == geometry, "ambiguous or foreign checkpoint")
        candidates[xid] = (index, entry)
    check(candidates, "no checkpoint superblock")
    xid = max(candidates)
    check(0 < u64(locator, 16) <= xid, "locator ahead of checkpoint ring")
    index, nx = candidates[xid]
    desc_next, data_next, start, length, first, count = struct.unpack_from("<6I", nx, 128)
    check(start < ds and length == 2 and index == (start + 1) % ds and desc_next == (index + 1) % ds
          and first < size and 0 < count <= min(size, (BLOCK - 40) // 40)
          and data_next == (first + count) % size, "wrong active checkpoint indices")
    mapping = read(base + start)
    validate_checksum(mapping)
    check(struct.unpack_from("<QQIIII", mapping, 8) == (base + start, xid, CP_MAP, 0, 1, count),
          "wrong checkpoint mapping")
    ephemeral = []
    ids = set()
    for i in range(count):
        kind, subtype, length, pad, fs, oid, address = struct.unpack_from("<IIIIQQQ", mapping, 40 + 40 * i)
        check(kind & 0xc0000000 == 0x80000000 and length == BLOCK and pad == fs == 0
              and oid and oid not in ids and address == data + (first + i) % size, "invalid ephemeral mapping")
        ids.add(oid)
        obj = read(address)
        validate_checksum(obj)
        check(struct.unpack_from("<QQII", obj, 8) == (oid, xid, kind, subtype), "mismatched ephemeral object")
        ephemeral.append(address)
    return nx, dict(locator_xid=u64(locator, 16), locator_matches_bytes=locator == nx,
                    descriptor_base=base, descriptor_blocks=ds, slot=index, xid=xid,
                    mapping_slot=start, data_index=first, candidates=sorted(candidates),
                    nx_block=base + index, map_block=base + start, ephemeral=ephemeral)


def resolve(stream, spec):
    def read(block):
        check(0 <= block < spec["blocks"], "APFS block outside disk")
        stream.seek(block * BLOCK)
        data = stream.read(BLOCK)
        check(len(data) == BLOCK, "short APFS block")
        return data

    nx, active = checkpoints(read, spec["blocks"])
    check(u64(nx, 184) and not any(nx[192:184 + 8 * 100]), "expected one APFS volume")
    xid = active["xid"]
    desc_len, data_len, desc, data = struct.unpack_from("<IIQQ", nx, 104)

    def physical(block):
        check(block > 0 and not desc <= block < desc + desc_len and not data <= block < data + data_len,
              "physical metadata inside checkpoint area")
        obj = read(block)
        validate_checksum(obj)
        return obj

    omap_block = u64(nx, 160)
    omap = physical(omap_block)
    check(struct.unpack_from("<QQQ", omap, 8) == (omap_block, xid, 0x4000000b), "wrong container object map")
    tree_block = u64(omap, 48)
    root = physical(tree_block)
    # A fixed-size, single-record leaf. The value offset counts back from
    # the end of node data, immediately before btree_info.
    check(u64(root, 8) == tree_block and u64(root, 16) == xid
          and struct.unpack_from("<IIHHIH", root, 24) == (0x40000002, 11, 7, 0, 1, 0),
          "unexpected D93AP object map tree")
    key_offset, value_offset = struct.unpack_from("<HH", root, 56)
    table_end = 56 + struct.unpack_from("<H", root, 42)[0]
    key = table_end + key_offset
    value = BLOCK - 40 - value_offset
    check(60 <= table_end <= key and key + 16 <= value <= BLOCK - 40 - 16
          and struct.unpack_from("<QQ", root, key) == (u64(nx, 184), xid)
          and struct.unpack_from("<II", root, value) == (0, BLOCK), "invalid volume mapping")
    volume_block = u64(root, value + 8)
    volume = physical(volume_block)
    check(volume[32:36] == b"APSB" and struct.unpack_from("<QQQ", volume, 8) == (u64(nx, 184), xid, 13),
          "invalid D93AP volume superblock")
    active.update(omap=omap_block, tree=tree_block, apsb=volume_block, volume_oid=u64(volume, 8))
    return volume, active


def observed(console, volumes, bsd, blocks):
    """Pair each APFS checkpoint search with that same disk's stable indices."""
    check(volumes.keys() == blocks.keys() == {"OS", "SystemOS"}, "need both volume traces")
    root = re.fullmatch(r"(disk[0-9]+)s1", bsd or "")
    check(root, "unexpected mounted root name")
    pending, stable = {}, {}
    for line in console.splitlines():
        if "nx_mount:" not in line or "checkpoint" not in line:
            continue
        search = re.search(r"nx_mount:[0-9]+: (disk[0-9]+) checkpoint search: largest xid ([0-9]+), "
                           r"best xid ([0-9]+) @ ([0-9]+)$", line)
        if search:
            disk = search[1]
            check(disk not in pending and disk not in stable, "duplicate checkpoint search")
            pending[disk] = tuple(map(int, search.groups()[1:]))
            continue
        index = re.search(r"nx_mount:[0-9]+: (disk[0-9]+) stable checkpoint indices: desc ([0-9]+) data ([0-9]+)$", line)
        check(index and index[1] in pending, "missing or unrecognized checkpoint search")
        disk = index[1]
        stable[disk] = (*pending.pop(disk), int(index[2]), int(index[3]))
    check(not pending and root[1] in stable, "incomplete checkpoint observation")

    result, used = {}, set()
    for role, row in volumes.items():
        cp = row["apfs"]["checkpoint"]
        value = (cp["xid"], cp["xid"], cp["slot"], cp["mapping_slot"], cp["data_index"])
        names = sorted(disk for disk, selection in stable.items() if selection == value)
        check(names and not used.intersection(names) and (root[1] in names) == (role == "OS"),
              "ambiguous checkpoint or wrong mounted root")
        used.update(names)
        required = {0, cp["map_block"], cp["nx_block"], *cp["ephemeral"], cp["omap"], cp["tree"], cp["apsb"]}
        result[role] = dict(search_disks=names, metadata_blocks=len(required), missing=sorted(required - blocks[role]))
    check(used == stable.keys(), "foreign checkpoint")
    return result

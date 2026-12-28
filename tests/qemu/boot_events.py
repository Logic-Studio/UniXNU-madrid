"""Recognize fixed boot markers in a stopped XNU guest without exporting log text."""
import re
import struct

# See XNU bsd/sys/msgbuf.h, iokit/bsddev/IOKitBSDInit.cpp and bsd/kern/bsd_init.c.
MAGIC = 0x063061
LIMIT = 32 << 10
EVENTS = {
    "waiting_match": b"Waiting on ",
    "waiting_root": b"Still waiting for root device",
    "root_wait_failed": b"Wait for root failed",
    "root_lookup_error": b"setconf: IOFindBSDRoot returned an error",
    "boot_device": b"Got boot device = ",
    "bsd_root": b"BSD root: ",
    "root_timeout": b"Failed to mount root device",
    "mount_error": b"cannot mount root, errno = ",
    "block_vnode_error": b"vfs_mountroot: can't setup bdevvp",
    "apfs_nx_mount": b"nx_mount",
    "apfs_mountroot_error": b"apfs_mountroot failed: ",
    "root_vnode_error": b"bsd_init: cannot find root vnode:",
    "root_auth_error": b"rootvp not authenticated after mounting",
    "init_load": b"load_init_program: attempting to load ",
    "init_load_error": b"load_init_program: failed loading ",
    "init_exec_error": b"Process 1 exec of ",
    "storage_family": b"IOStorageFamily",
    "io_media": b"IOMedia",
    "apfs": b"apfs",
    "apple_image4": b"AppleImage4",
    "amfi": b"AMFI:",
}

# Classify APFS diagnostics separately from the bsd_init panic. Only count
# literal labels, without exporting the log line, disk name or manifest.
APFS_LABELS = {
    "apfs_unsealed": (b"not sealed", b"unsealed"),
    "apfs_snapshot": (b"snapshot",),
    "apfs_root_hash": (b"root hash", b"root_hash"),
    "apfs_manifest": (b"manifest",),
    "apfs_integrity": (b"integrity",),
    "apfs_authentication": (b"authentication", b"rootauth", b"eauth"),
}

# Some mount messages use a helper name rather than an APFS prefix. Require
# the complete diagnostic word set on one line and never emit arbitrary text.
MOUNT_WORDS = {
    "root_hash_manifest_not_found": b"apfs root hash manifest failed error no file directory",
    "snapshot_name_dt_failed": b"lookup root snapshot name failed get dt",
    "default_snapshot_not_found": b"apfs failed default root snapshot xid no file directory",
    "named_snapshot_failed": b"apfs mount failed find named root snapshot",
    "root_hash_auth_required": b"volume root hash authentication is required",
}
MOUNT_WORDS = {name: frozenset(terms.split()) for name, terms in MOUNT_WORDS.items()}


def labels(data):
    events = {name: data.count(label) for name, label in EVENTS.items() if label in data}
    for line in data.lower().splitlines():
        if b"root" in line:
            words = set(re.findall(rb"[a-z]+", line))
            for name, required in MOUNT_WORDS.items():
                if required <= words and not (name == "root_hash_auth_required" and words & {b"not", b"no"}):
                    events[name] = events.get(name, 0) + 1
        if not any(tag in line for tag in (b"apfs", b"nx_mount", b"nx_auth")):
            continue
        for name, words in APFS_LABELS.items():
            if any(word in line for word in words):
                events[name] = events.get(name, 0) + 1
    return events


def handoff(nodes, expected_root):
    """Presence only. No property contents or addresses in the report."""
    chosen = "/device-tree/chosen"
    values = nodes[chosen]
    manifest = values.get("boot-manifest-hash")
    objects = nodes.get(chosen+"/boot-object-manifests", {})
    return dict(os_root_match=bool(expected_root) and values.get("root-matching") == expected_root,
                boot_manifest_hash="absent" if manifest is None else "populated" if any(manifest) else "empty",
                boot_manifest_hash_bytes=len(manifest or b""),
                boot_object_properties=sum(k not in ("name", "AAPL,phandle") for k in objects),
                snapshot_key=any("snapshot" in k.lower() for k in values),
                trust_cache_mapped=any(nodes.get(chosen+"/memory-map", {}).get("TrustCache", b"")))


def live_handoff(monitor, image, expected_root):
    """Inspect SecureDTInit's exact range after the firmware has finished."""
    from adt import adt_nodes
    names = ("_DTRootNode", "_DTSize", "_DTEnd")
    slots = {key: pc for pc, group in image.symbols().items() for key in group if key in names}
    fields = []
    for key in names:
        pc = slots.get(key)
        if not pc or (image.section(pc) or {}).get("segment") != "__DATA_CONST":
            return None
        raw = window(monitor, pc, 8)
        if not raw:
            return None
        fields.append(struct.unpack("<Q", raw)[0])
    start, size, end = fields
    if not 8 <= size <= 128 << 10 or end != start+size or size & 3:
        return None
    tree = bytearray()
    whole = size & -8
    for offset in range(0, whole, LIMIT):
        chunk = window(monitor, start+offset, min(LIMIT, whole-offset))
        if not chunk:
            return None
        tree.extend(chunk)
    if size != whole:
        response = monitor.command("human-monitor-command", **{"command-line": f"x /1wx {start+whole:#x}"})
        tail = re.fullmatch(r"\s*(?:0x)?([\da-fA-F]+):\s+0x([\da-fA-F]{8})\s*", response)
        if not tail or int(tail[1], 16) != start+whole:
            return None
        tree.extend(struct.pack("<I", int(tail[2], 16)))
    try:
        return handoff(adt_nodes(bytes(tree)), expected_root)
    except (KeyError, ValueError, struct.error, RecursionError):
        return None


def window(monitor, first, length):
    """Read at most one aligned KiB per QMP request. Accept only exact contiguous words."""
    if first & 7 or not 0xffff000000000000 <= first < 1 << 64 or first+length > 1 << 64:
        return None
    if length & 7 or not 0 < length <= LIMIT:
        return None
    result = bytearray()
    for offset in range(0, length, 1024):
        count = min(128, (length-offset)//8)
        response = monitor.command("human-monitor-command",
                                   **{"command-line": f"x /{count}gx {first+offset:#x}"})
        for line in response.splitlines():
            if not line.strip():
                continue
            row = re.fullmatch(r"\s*(?:0x)?([0-9a-fA-F]+):((?:\s+0x[0-9a-fA-F]{16})+)\s*", line)
            if not row or int(row[1], 16) != first+len(result):
                return None
            for item in row[2].split():
                result += struct.pack("<Q", int(item, 16))
        if len(result) != offset+count*8:
            return None
    return bytes(result)


def collect(monitor, pointer):
    slot = window(monitor, pointer, 8)
    if not slot:
        return None
    address, = struct.unpack("<Q", slot)
    header = window(monitor, address, 24)
    if not header:
        return None
    magic, size, end, start, base = struct.unpack("<IIIIQ", header)
    if (magic != MAGIC or not 2048 <= size <= 1 << 20 or max(start, end) >= size or
            (size | base) & 7 or base+size > 1 << 64):
        return None
    # The read pointer can advance independently of kernel writes. Read the tail
    # in chronological order, including text split over the end of the ring.
    count = min(LIMIT, size)
    begin = (end-count) % size
    parts = [(begin, end)] if begin < end else [(begin, size), (0, end)]
    data = bytearray()
    for low, high in parts:
        if low == high:
            continue
        left = low & -8
        right = (high+7) & -8
        for chunk in range(left, right, LIMIT):
            length = min(LIMIT, right-chunk)
            piece = window(monitor, base+chunk, length)
            if piece is None:
                return None
            data += piece[max(0, low-chunk):min(length, high-chunk)]
    if len(data) != count:
        return None
    return labels(data)

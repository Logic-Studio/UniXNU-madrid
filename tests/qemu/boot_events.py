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


def labels(data):
    events = {name: data.count(label) for name, label in EVENTS.items() if label in data}
    for line in data.lower().splitlines():
        if not any(tag in line for tag in (b"apfs", b"nx_mount", b"nx_auth")):
            continue
        for name, words in APFS_LABELS.items():
            if any(word in line for word in words):
                events[name] = events.get(name, 0) + 1
    return events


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

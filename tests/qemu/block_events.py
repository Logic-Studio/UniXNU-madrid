"""Correlate QEMU VirtIO I/O with QMP totals and the first XNU instruction."""
from itertools import permutations
import re

# QEMU hw/block/trace-events. The pointer fields are local opaque identifiers only.
EVENT = "virtio_blk_handle_"
OPTIONS = ["-trace", "enable="+EVENT+"read", "-trace", "enable="+EVENT+"write"]
PTR = r"(?:0[xX])?[0-9a-fA-F]{1,16}"
IO = re.compile(EVENT + rf"(read|write) vdev ({PTR}) req {PTR} sector (\d{{1,20}}) nsectors (\d{{1,20}})")


def groups(trace, entry):
    """Partition the trace at _arm_init. A bare EL1 probe has no firmware."""
    first = 0
    if entry is not None:
        marker = re.search(r"^Trace \d+: [^\[\n]+\[[\da-fA-F]+/0*"+f"{entry:x}"+"/", trace, re.M | re.I)
        if not marker:
            return None
        first = marker.start()
    result = {}
    for row in re.finditer(r"^.*"+EVENT+r".*$", trace, re.M):
        match = IO.fullmatch(row[0].strip())
        if not match:
            return None
        unit, start, count = int(match[2], 16), int(match[3])*512, int(match[4])*512
        if not unit or not count or start+count > 1 << 64:
            return None
        result.setdefault(unit, []).append((start, start+count, row.start() >= first, match[1]))
        if len(result) > 3:  # at most two media plus AAVMF's ESP
            return None
    return tuple(result.values())


def assign(rows, stats, capacity):
    """Match only complete queues. Never assume the order of the two devices."""
    if any(end > capacity for _, end, _, _ in rows):
        return False
    for mode, name in (("read", "rd"), ("write", "wr")):
        sizes = [b-a for a, b, _, op in rows if op == mode]
        if len(sizes) != stats[name+"_operations"] or sum(sizes) != stats[name+"_bytes"]:
            return False
    return True


def summarize(mapping, records, luns):
    queues = {}
    for label, rows in mapping.items():
        queue = {}
        for side, guest in (("firmware", False), ("guest", True)):
            spans = [(a, b) for a, b, running, op in rows if running == guest and op == "read"]
            queue[side] = dict(requests=len(spans), bytes=sum(b-a for a, b in spans))
            writes = [b-a for a, b, running, op in rows if running == guest and op == "write"]
            if writes:
                queue[side].update(write_requests=len(writes), write_bytes=sum(writes))
        queues[label] = queue
    offset = 0
    if luns:
        import ufs_media
        offset = ufs_media.FIRST * ufs_media.SECTOR + ufs_media.MIB
    volumes = {}
    for label in ("v57os", "v57systemos"):
        volume = records[label]
        size = volume["bytes"]
        requests = mapping["d0" if luns else label]
        spans = [(a-offset, b-offset) for a, b, running, op in requests
                 if running and op == "read" and a < offset+size and offset < b]
        # Count an object only when a single request includes all 4096 bytes.
        def covers(start):
            return any(a <= start and start+4096 <= b for a, b in spans)

        volumes[label] = dict(requests=len(spans), container_superblock=covers(0),
                              volume_superblocks=sum(covers(at) for at in set(volume["superblocks"])))
        writes = [b-a for a, b, running, op in requests
                  if running and op == "write" and offset <= a < b <= offset+size]
        if writes:
            volumes[label].update(write_requests=len(writes), write_bytes=sum(writes))
        if luns:
            offset += size
    return dict(queues=queues, guest_apfs=volumes)


def collect(trace, records, stats, *, entry, capacities=None, esp=False):
    """Return only aggregate evidence. Missing events or ambiguous assignments are inconclusive."""
    rows = groups(trace, entry)
    limits = capacities if capacities is not None else {k: v["bytes"] for k, v in records.items()}
    if not rows or len(rows) != 2+int(esp) or len(limits) != 2 or limits.keys() != stats.keys():
        return None
    result = None
    for pair in permutations(rows, 2):
        mapping = dict(zip(limits, pair, strict=True))
        if not all(assign(seq, stats[k], limits[k]) for k, seq in mapping.items()):
            continue
        candidate = summarize(mapping, records, capacities is not None)
        if result is not None and result != candidate:
            return None
        result = candidate
    return result

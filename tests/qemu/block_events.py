"""Correlate QEMU VirtIO I/O with QMP totals and the first XNU instruction."""
from itertools import permutations
import re

# QEMU hw/block/trace-events. The pointer fields are local opaque identifiers only.
EVENT = "virtio_blk_handle_"
OPTIONS = ["-trace", "enable="+EVENT+"read", "-trace", "enable="+EVENT+"write"]
ROOTS = ("v57os", "v57systemos")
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
        if len(result) > 3:  # OS and SystemOS plus either Data or AAVMF's ESP
            return None
    return tuple(result.values())


def assign(rows, stats, capacity):
    """Match only complete queues. Never assume device order."""
    if any(end > capacity for _, end, _, _ in rows):
        return False
    for mode, name in (("read", "rd"), ("write", "wr")):
        sizes = [b-a for a, b, _, op in rows if op == mode]
        if len(sizes) != stats[name+"_operations"] or sum(sizes) != stats[name+"_bytes"]:
            return False
    return True


def root_io(trace, watch, complete):
    """Count device requests during the mount and the specific BSD root ioctl.

    The single-CPU trace orders submission events, including any concurrent
    work on either queue. It cannot count cached reads or attribute a caller.
    """
    if not complete:
        return None
    names = ("_vfs_mountroot", "bsd_init.mountroot_return", "_VNOP_IOCTL", "bsd_init.rootauth_return")
    ret = next((pc for pc, label in watch.items() if label == names[-1]), None)
    positions = []
    for hit in re.finditer(r"^Trace \d+: [^\[\n]+\[[\da-fA-F]+/([\da-fA-F]+)/", trace, re.M):
        pc = int(hit[1], 16)
        name = watch.get(pc)
        if name not in names:
            continue
        if name == "_VNOP_IOCTL":
            block = trace[hit.start():hit.start()+1500].split("\nTrace ", 1)[0]
            regs = {k: int(v, 16) for k, v in re.findall(r"\b(PC|X0?1|X30)\s*=\s*([0-9a-fA-F]+)", block)}
            if not ret or regs.get("PC") != pc or regs.get("X30") != ret:
                continue
            if regs.get("X01", regs.get("X1")) != 0x80046833:  # FSIOC_KERNEL_ROOTAUTH
                return None
        if len(positions) == len(names) or name != names[len(positions)]:
            return None
        positions.append(hit.start())
    if len(positions) != len(names):
        return None
    report = {}
    for label, start, stop in zip(("mountroot", "after_mount", "rootauth"), positions[:-1], positions[1:], strict=True):
        counts = dict(read=0, write=0)
        for event in IO.finditer(trace, start, stop):
            counts[event[1]] += 1
        report[label] = counts
    return report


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
    for label in ROOTS if luns else records:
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
        if "metadata_offsets" in volume:
            # Full blocks read after _arm_init. A write invalidates attribution
            # to the original object, including a firmware or partial write.
            objects = {}
            for name, at in volume["metadata_offsets"].items():
                changed = any(op == "write" and a < offset+at+4096 and b > offset+at
                              for a, b, _, op in requests)
                objects[name] = None if changed else covers(at)
            volumes[label]["original_metadata_reads"] = objects
        writes = [b-a for a, b, running, op in requests
                  if running and op == "write" and offset <= a < b <= offset+size]
        if writes:
            volumes[label].update(write_requests=len(writes), write_bytes=sum(writes))
        if luns:
            offset += size
    return dict(queues=queues, guest_apfs=volumes)


def collect(trace, records, stats, *, entry, capacities=None, esp=False):
    """Return aggregates only when every matching queue assignment gives the same evidence."""
    if records.keys() != set(ROOTS):
        if capacities is not None or esp or records.keys() != {*ROOTS, "v57data"}:
            return None
    if capacities is not None and capacities.keys() != {"d0", "d4"}:
        return None
    rows = groups(trace, entry)
    limits = capacities if capacities is not None else {k: v["bytes"] for k, v in records.items()}
    if not rows or len(rows) != len(limits)+int(esp) or limits.keys() != stats.keys():
        return None
    result = None
    for queues in permutations(rows, len(limits)):
        mapping = dict(zip(limits, queues, strict=True))
        if not all(assign(seq, stats[k], limits[k]) for k, seq in mapping.items()):
            continue
        candidate = summarize(mapping, records, capacities is not None)
        if result is not None and result != candidate:
            return None
        result = candidate
    return result

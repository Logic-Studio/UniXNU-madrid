"""Read back the V57AP fileset mappings and count whole native 16 KiB pages of clearance."""
from wiring import require

PAGE = 16384
KERNEL = "com.apple.kernel"
# Ordered native groups. Advancing the first member also moves its successor.
GROUPS = {"__TEXT": ("__TEXT",), "__DATA_CONST": ("__DATA_CONST", "__LASTDATA_CONST"),
          "__TEXT_EXEC": ("__TEXT_EXEC", "__KLD"), "__DATA": ("__DATA",)}
PARENT = {"__TEXT": "__PRELINK_TEXT", "__KLD": "__TEXT_EXEC", "__LASTDATA_CONST": "__DATA_CONST",
          "__LINKINFO": "__LINKEDIT"}


def extents(rows, base, length, *, aligned):
    live = {}
    for s in rows:
        tag, lo, size = s["name"], s["va"], s["size"]
        if not size:
            require(not s["filesize"], "file data outside an empty segment")
            continue
        require(tag not in live and base <= lo < lo + size < 1 << 64 and s["fileoff"] == lo - base
                and 0 <= s["filesize"] <= size and s["fileoff"] + s["filesize"] <= length,
                "invalid V57AP segment " + tag)
        if aligned:
            require(not (lo % PAGE or size % PAGE), "unaligned V57AP segment " + tag)
        live[tag] = (lo, lo + size)
    return live


def measure(roots, kernel, retained):
    """Use half-open VM ranges. Do not convert a file's zero-fill area into free space."""
    ordered = sorted(roots.values())
    require(all(a[1] <= b[0] for a, b in zip(ordered, ordered[1:])), "overlapping root mappings")
    intervals = []
    for image in [kernel, *retained]:
        for name, (lo, hi) in image.items():
            if name == "__LINKEDIT":
                continue  # shared link tables
            parent = PARENT.get(name, name)
            require(parent in roots and roots[parent][0] <= lo < hi <= roots[parent][1],
                    "native or retained segment outside " + parent)
            intervals.append((lo, hi))
    intervals.sort()
    require(all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:])), "embedded segment overlap")
    out = {}
    for category, names in GROUPS.items():
        require(all(tag in kernel for tag in names), "missing " + category + " mapping")
        group = [kernel[tag] for tag in names]
        require(all(a[1] == b[0] for a, b in zip(group, group[1:])), "native group discontinuity")
        start, end = group[0][0], group[-1][1]
        outer = roots[PARENT.get(category, category)]
        if category == "__TEXT_EXEC":
            # XnuPrelink replaces the original boot code and moves the XML.
            # The mapped code root ends at __KLD. Growth stops at the next
            # root mapping, which must be __DATA for this pinned layout.
            next_index = ordered.index(outer) + 1
            require(end == outer[1] and next_index < len(ordered)
                    and ordered[next_index] == roots.get("__DATA"), "V57AP executable window")
            limit = roots["__DATA"][0]
        else:
            limit = outer[1]
        stop = min([limit] + [lo for lo, hi in intervals if lo >= end])
        require(stop >= end, "negative native segment clearance")
        out[category] = {"native_bytes": end-start, "available_bytes": stop-start,
                         "remaining_bytes": stop-end, "whole_pages": (stop-end)//PAGE}
    return {"page_bytes": PAGE, "root_mappings": len(roots), "embedded_extents": len(intervals),
            "groups": out}


def object_usage(raw):
    """Count unlinked Madrid input sections. File size omits S_ZEROFILL data."""
    from struct import unpack_from
    require(len(raw) >= 32 and unpack_from("<I", raw)[0] == 0xfeedfacf
            and unpack_from("<I", raw, 12)[0] == 1, "expected Mach-O object")
    count, extent = unpack_from("<II", raw, 16)
    pos, end = 32, 32 + extent
    used = dict(text_bytes=0, data_bytes=0, zerofill_bytes=0)
    found = False
    require(end <= len(raw), "object command extent")
    for _ in range(count):
        require(pos + 8 <= end, "object command")
        cmd, size = unpack_from("<II", raw, pos)
        require(8 <= size <= end-pos, "object command bounds")
        if cmd == 0x19:
            require(not found and size >= 72, "object segment header")
            found = True
            n, = unpack_from("<I", raw, pos+64)
            require(72 + 80*n == size, "object section table")
            for i in range(n):
                at = pos + 72 + i*80
                section, segment, _, length, offset = unpack_from("<16s16sQQI", raw, at)
                flags, = unpack_from("<I", raw, at+64)
                zero = (flags & 0xff) in (1, 0x0c, 0x12)
                require(zero or offset + length <= len(raw), "object section file range")
                if segment.rstrip(b"\0") in (b"__DATA", b"__DATA_DIRTY"):
                    used["data_bytes"] += length
                    if zero:
                        used["zerofill_bytes"] += length
                if segment.rstrip(b"\0") == b"__TEXT" and section.rstrip(b"\0") == b"__text":
                    used["text_bytes"] += length
        pos += size
    require(found and pos == end, "object segment inventory")
    return used


def object_totals(objects):
    require(objects, "missing Madrid objects")
    return {"objects": len(objects),
            **{key: sum(row[key] for row in objects.values()) for key in ("text_bytes", "data_bytes", "zerofill_bytes")},
            "data_by_object": {name: row["data_bytes"] for name, row in objects.items() if row["data_bytes"]}}


def collection(candidate):
    from kc_image import Image
    def ranges(image, aligned):
        return extents(image.segments, candidate.base, len(candidate.data), aligned=aligned)
    roots = ranges(candidate, True)
    children = {name: ranges(Image(candidate.data, offset), name == KERNEL)
                for name, (_, offset) in candidate.entries.items()}
    native = children.pop(KERNEL)
    return measure(roots, native, children.values())


def validate(record, development):
    """Check reported group sizes against the input Mach-O even without a private fileset."""
    sizes = {s["name"]: s["size"] for s in development.segments if s["size"]}
    require(record["page_bytes"] == PAGE and record["root_mappings"] == 10
            and record["embedded_extents"] == 120 and set(record["groups"]) == set(GROUPS),
            "V57AP segment inventory")
    for group, tags in GROUPS.items():
        row = record["groups"][group]
        require(all(type(v) is int and v >= 0 for v in row.values()) and
                row["native_bytes"] == sum(sizes[t] for t in tags) and
                row["available_bytes"] == row["native_bytes"] + row["remaining_bytes"] and
                row["whole_pages"] == row["remaining_bytes"] // PAGE, "native budget " + group)
    return record

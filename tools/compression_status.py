"""Read the required decmpfs registrations at the original root checkpoint."""
import struct

from extract import check

COMPONENT = "com.apple.AppleFSCompression.AppleFSCompressionTypeZlib"
TYPES = (4, 14)


def observe(read, base, sections, provider, fixups):
    """Only follow records in the original kext. Never follow runtime callbacks."""
    check(any(p["segment"] == "__DATA" and p["name"] == "__bss" and
              p["va"] <= base and base + (max(TYPES) + 1) * 8 <= p["va"] + p["size"]
              for p in sections) and base % 8 == 0, "unexpected decmpfs table")
    segments = {s["name"]: s for s in provider.segments}

    def offset(name, address, size):
        seg = segments[name]
        delta = address - seg["va"]
        return delta if 0 <= delta <= seg["filesize"] - size else None

    results = {}
    for kind in TYPES:
        pointer, = struct.unpack("<Q", read(base + kind * 8, 8))
        item = results[str(kind)] = dict(present=bool(pointer))
        if not pointer:
            continue
        where = offset("__DATA_CONST", pointer, 48)
        if where is None or pointer % 8:
            continue
        item["registration_offset"] = where
        # decmpfs_registration v3, XNU 12377 bsd/sys/decmpfs.h.
        record = read(pointer, 48)
        version, = struct.unpack_from("<I", record)
        item["version"] = version
        if version != 3:
            continue
        fetch, = struct.unpack_from("<Q", record, 24)
        item["fetch_nonzero"] = bool(fetch)
        # Use the KC's own relocation for the code comparison. A live arm64e
        # function pointer is opaque and need not equal the linked address.
        if pointer + 24 not in fixups:
            continue
        target = fixups[pointer + 24][0]
        entry = offset("__TEXT_EXEC", target, 32)
        if entry is None or target % 4:
            continue
        item["linked_fetch_offset"] = entry
        item["entry_32_matches"] = read(target, 32) == provider.read(target, 32)
    return results


def inspect(read, image, names):
    from kc_image import Image

    root = Image(image.read_bytes())
    kernel = Image(root.data, root.entries["com.apple.kernel"][1])
    provider = Image(root.data, root.entries[COMPONENT][1])
    return observe(read, names["decompressors"], kernel.sections, provider, root.fixups())

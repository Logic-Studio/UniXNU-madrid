"""Read only the board inputs of a Madrid full OTA. Never open a phone or write a partition."""
import argparse
import base64
import bz2
import ctypes
import ctypes.util
from collections import defaultdict
from hashlib import sha256
import json
import lzma
from pathlib import Path
import struct
import zipfile

PARTITIONS = {"boot": 96, "init_boot": 8, "vendor_boot": 128, "dtbo": 64}
MAGIC = 0xD00DFEED


def require(ok, message):
    if not ok:
        raise ValueError(message)


def fields(data):
    """Length-delimited and varint fields in AOSP update_metadata.proto."""
    def number():
        nonlocal index
        result = 0
        for shift in range(0, 64, 7):
            require(index < len(data), "truncated varint")
            b = data[index]
            index += 1
            require(shift != 63 or b <= 1, "overflowing varint")
            result |= (b & 127) << shift
            if b < 128:
                return result
        raise ValueError("overflowing varint")

    index = 0
    result = defaultdict(list)
    while index < len(data):
        key, wire = divmod(number(), 8)
        require(0 < key < (1 << 29) and wire in (0, 1, 2, 5), "invalid protobuf field")
        if wire == 0:
            value = number()
        else:
            count = number() if wire == 2 else {1: 8, 5: 4}[wire]
            require(count <= len(data) - index, "truncated protobuf")
            value = data[index:index + count]
            index += count
        result[key].append(value)
    return result


def one(message, key, *default):
    value, = message.get(key, default)
    return value


def metadata(src):
    with zipfile.ZipFile(src) as archive:
        require(archive.namelist().count("payload.bin") == 1, "ambiguous payload")
        entry = archive.getinfo("payload.bin")
        require(entry.compress_type == zipfile.ZIP_STORED, "stored payload required")
        metadata = archive.read("META-INF/com/android/metadata").decode()
        require("\npost-build=Xiaomi/madrid/madrid:" in metadata, "not a Madrid OTA")
        props = dict(row.split("=", 1) for row in archive.read("payload_properties.txt").decode().splitlines())
        src.seek(entry.header_offset)
        hdr = src.read(30)
        require(hdr[:4] == b"PK\x03\x04", "bad ZIP entry")
        start = entry.header_offset + 30 + sum(struct.unpack_from("<HH", hdr, 26))
        require(entry.file_size == int(props["FILE_SIZE"]), "wrong payload size")
        src.seek(start)
        header = src.read(24)
        magic, version, length, sig = struct.unpack(">4sQQI", header)
        require(magic == b"CrAU" and version == 2 and length < 16 << 20
                and length + 24 == int(props["METADATA_SIZE"]), "invalid payload header")
        raw = src.read(length)
        meta_hash = sha256(header + raw).digest()
        require(meta_hash == base64.b64decode(props["METADATA_HASH"], validate=True), "metadata mismatch")
        manifest = fields(raw)
        block = one(manifest, 3, 4096)
        require(block == 4096, "unexpected OTA block size")
        begin = start + 24 + length + sig
        end = start + entry.file_size
        require(begin <= end, "invalid operation area")
        records = {}
        for part in map(fields, manifest[13]):
            name = one(part, 1).decode()
            require(name not in records, "duplicate partition")
            records[name] = part
        return records, begin, end, meta_hash.hex()


def operation(src, offset, start, length, kind, total, op):
    src.seek(offset + start)
    raw = src.read(length)
    require(len(raw) == length and (not length or sha256(raw).digest() == one(op, 8)),
            "operation digest mismatch")
    if kind == 6:
        require(not length, "unexpected ZERO data")
        data = bytes(total)
    elif kind == 0:
        data = raw
    else:
        decoder = bz2.BZ2Decompressor() if kind == 1 else lzma.LZMADecompressor(memlimit=256 << 20)
        data = decoder.decompress(raw, max_length=total + 1)
        require(decoder.eof and not decoder.unused_data, "incomplete stream")
    require(len(data) == total, "wrong operation size")
    return data


def reconstruct(src, offset, end, part, name, block):
    info = fields(one(part, 7))
    size, digest = one(info, 1), one(info, 2)
    require(0 < size <= PARTITIONS[name] << 20 and size % block == 0, "unexpected " + name + " size")
    image = bytearray(size)
    seen = bytearray(size // block)
    for op in map(fields, part[8]):
        kind, start, length = one(op, 1), one(op, 2, 0), one(op, 3, 0)
        require(kind in (0, 1, 6, 8) and start + length <= end - offset and length <= size,
                "expected a bounded full-OTA operation")
        extents = [(one(e, 1), one(e, 2)) for e in map(fields, op[6])]
        total = sum(count for _, count in extents) * block
        require(0 < total <= size, "bad destination length")
        data = operation(src, offset, start, length, kind, total, op)
        cursor = 0
        for first, count in extents:
            last = first + count
            require(count and last <= len(seen) and not any(seen[first:last]), "invalid extent")
            seen[first:last] = b"\1" * count
            image[first * block:last * block] = data[cursor:cursor + count * block]
            cursor += count * block
    require(all(seen) and sha256(image).digest() == digest, "partition incomplete or digest mismatch")
    return image


def read_ota(path):
    with path.open("rb") as src:
        records, begin, end, digest = metadata(src)
        require(PARTITIONS.keys() <= records.keys(), "incomplete OTA")
        parts = {name: reconstruct(src, begin, end, records[name], name, 4096) for name in PARTITIONS}
    return parts, digest


def fdt(blob):
    require(len(blob) >= 40, "short FDT")
    magic, length = struct.unpack_from(">II", blob)
    require(magic == MAGIC and 40 <= length <= len(blob), "invalid FDT")
    return blob[:length]


def get_trees(parts):
    vendor = parts["vendor_boot"]
    magic, version, page = struct.unpack_from("<8sII", vendor)
    require((magic, version, page) == (b"VNDRBOOT", 4, 4096), "expected v4 vendor boot")
    ramdisk, = struct.unpack_from("<I", vendor, 24)
    header, size = struct.unpack_from("<II", vendor, 2096)
    offset = sum((value + page - 1) // page for value in (header, ramdisk)) * page
    require(header == 2128 and 0 < size <= len(vendor) - offset, "invalid vendor DTB section")
    region = memoryview(vendor)[offset:offset + size]
    trees = []
    while region:
        tree = fdt(region)
        trees.append(tree)
        region = region[len(tree):]
    table = parts["dtbo"]
    magic, total, hdr, width, count, off = struct.unpack_from(">6I", table)
    require(magic == 0xD7B7AB1E and count == 1 and 32 <= hdr <= off and width >= 32
            and off + width <= total <= len(table), "unexpected overlay table")
    size, pos = struct.unpack_from(">II", table, off)
    require(pos >= off + width and pos + size <= total, "invalid overlay range")
    overlay = fdt(table[pos:pos + size])
    require(len(overlay) == size, "unexpected overlay padding")
    return trees, overlay


def merge(base, overlay):
    # libfdt clobbers both input buffers. Each Art revision gets a fresh copy.
    library = ctypes.util.find_library("fdt") or ctypes.util.find_library("libfdt-1")
    if not library:
        raise RuntimeError("libfdt is required")
    lib = ctypes.CDLL(library)
    dest = ctypes.create_string_buffer(len(base) + 2 * len(overlay) + 65536)
    patch = ctypes.create_string_buffer(bytes(overlay))
    require(lib.fdt_open_into(bytes(base), dest, len(dest)) == 0, "cannot open base FDT")
    require(lib.fdt_overlay_apply(dest, patch) == 0, "cannot apply Madrid overlay")
    require(lib.fdt_pack(dest) == 0, "cannot pack FDT")
    return fdt(dest.raw)


def checked_merge(folder):
    pins = json.loads((Path(__file__).resolve().parents[1] / "evidence/stock.json").read_bytes())
    base = (folder / "base-0.dtb").read_bytes()
    overlay = (folder / "madrid.dtbo").read_bytes()
    require(sha256(overlay).hexdigest() == pins["overlay_sha256"], "stock overlay")
    require(sha256(base).hexdigest() == pins["bases"][0], "stock FDT")
    merged = merge(base, overlay)
    require(merged == (folder / "merged-0.dtb").read_bytes(), "stale or modified merged FDT")
    return merged, overlay


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("ota", type=Path)
    cli.add_argument("work", type=Path, help="new directory outside the source repository")
    args = cli.parse_args()
    work = args.work.resolve()
    require(not work.is_relative_to(Path(__file__).resolve().parents[1]), "keep vendor files outside the repo")
    parts, digest = read_ota(args.ota)
    bases, overlay = get_trees(parts)
    work.mkdir(parents=True, exist_ok=False)
    (work / "madrid.dtbo").write_bytes(overlay)
    report = dict(metadata_sha256=digest, partitions={}, bases=[], overlay_sha256=sha256(overlay).hexdigest())
    for name, data in parts.items():
        if name in ("boot", "init_boot"):
            require(data[:8] == b"ANDROID!" and struct.unpack_from("<I", data, 40)[0] == 4, "boot header")
        report["partitions"][name] = dict(size=len(data), sha256=sha256(data).hexdigest())
    for i, tree in enumerate(bases):
        path = work / f"base-{i}.dtb"
        path.write_bytes(tree)
        (work / f"merged-{i}.dtb").write_bytes(merge(tree, overlay))
        report["bases"].append(sha256(tree).hexdigest())
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

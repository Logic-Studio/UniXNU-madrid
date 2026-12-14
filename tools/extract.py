"""Offline extraction of selected partitions from two known Madrid full OTAs."""
import argparse
import bz2
import hashlib
import lzma
from pathlib import Path
import struct

PREFIXES = {
    450033: "f0ee6eafd9d09e018489aee54de537a24ccf88c5f975821b51fe7af4922ff2e8",
    450367: "bf7b41172af4f99271354ca2ad6e5cca518e2734bb706152b255d4e67be38a58",
}
PARTS = {"android_esp", "boot", "cpucp_dtb", "dtbo", "init_boot", "uefi",
         "uefi_dtb", "vendor_boot", "vendor_dlkm", "xbl", "xbl_config"}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def message(data):
    """Only wire types used in the two pinned payload manifests."""
    pos = 0

    def varint():
        nonlocal pos
        value = 0
        for shift in range(0, 70, 7):
            check(pos < len(data), "short varint")
            byte = data[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("invalid varint")

    fields = {}
    while pos < len(data):
        key, wire = divmod(varint(), 8)
        check(key and wire in (0, 2), "unexpected payload field")
        value = varint()
        if wire == 2:
            end = pos + value
            check(end <= len(data), "short field")
            value = data[pos:end]
            pos = end
        fields.setdefault(key, []).append(value)
    return fields


def read_manifest(stream):
    data = stream.read(max(PREFIXES))
    size = next((n for n, digest in PREFIXES.items() if sha(data[:n]) == digest), None)
    check(size, "unknown or damaged OTA prefix")
    magic, version, length, sig = struct.unpack_from(">4sQQI", data, 5155)
    check((magic, version) == (b"CrAU", 2) and 5179 + length + sig == size,
          "unexpected payload header")
    manifest = message(data[5179:5179 + length])
    check(manifest[3] == [4096], "unexpected block size")
    parts = {p[1][0].decode(): p for p in map(message, manifest[13])}
    check(PARTS <= parts.keys(), "missing partition")
    return size, parts


def assemble(part, operations, read):
    info = message(part[7][0])
    result = bytearray(info[1][0])
    for op in operations:
        packed = read(op[2][0], op[3][0])
        check(hashlib.sha256(packed).digest() == op[8][0], "operation digest mismatch")
        chunk = {1: bz2.decompress, 8: lzma.decompress}[op[1][0]](packed)
        for extent in map(message, op[6]):
            start, length = extent[1][0] * 4096, extent[2][0] * 4096
            check(start + length <= len(result) and length <= len(chunk), "invalid extent")
            result[start:start + length] = chunk[:length]
            chunk = chunk[length:]
        check(not chunk, "operation left extra data")
    check(hashlib.sha256(result).digest() == info[2][0], "partition digest mismatch")
    return result


def extract(source, dest, ranges=None):
    with source.open("rb") as stream:
        base, parts = read_manifest(stream)
        if dest:
            dest.mkdir(parents=True, exist_ok=False)
        for name in sorted(PARTS):
            ops = list(map(message, parts[name][8]))
            first = min(op[2][0] for op in ops)
            length = max(op[2][0] + op[3][0] for op in ops) - first
            filename = f"range-{base + first}-{length}"
            if not dest:
                print(name, filename)
                continue
            if ranges:
                packed = (ranges / filename).read_bytes()
                check(len(packed) == length, "wrong range size")

            def read(offset, size):
                if ranges:
                    return packed[offset - first:offset - first + size]
                stream.seek(base + offset)
                return stream.read(size)

            image = assemble(parts[name], ops, read)
            print(name, len(image), sha(image), flush=True)
            with (dest / (name + ".img")).open("xb") as out:
                out.write(image)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ota", type=Path, help="full ZIP or pinned prefix for --ranges")
    parser.add_argument("--ranges", type=Path, help="directory of local range-START-LENGTH files")
    parser.add_argument("--out", type=Path, help="new directory; omit to list required ranges")
    args = parser.parse_args()
    extract(args.ota, args.out, args.ranges)

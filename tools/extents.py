# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2027, JohnsonGee

"""Convert a saved FIEMAP listing of one pinned Android file to the extent table read by MadridStorage.c.

With --adt it writes a copy of a generated ADT that hands the table to the kernel.
Works on saved files only. Never opens a phone or a block device."""
import argparse
from itertools import pairwise
import json
from pathlib import Path
import struct
import sys
import zlib

from adt import add_chosen, adt_nodes
from wiring import DEVICE, require

sys.path.insert(0, str(DEVICE))
from package import check

BLOCK = 4096
HEADER, ROW = struct.Struct("<8s6I"), struct.Struct("<3I")
MAGIC, VERSION, LIMIT = b"MDRDFILE", 1, 8192
PROPERTY = "madrid-root-extents"  # In /chosen. Without it the kernel uses all of userdata.
FIRST = 2  # The F2FS superblocks occupy userdata blocks 0 and 1.
# include/uapi/linux/fiemap.h. Encrypted extents are reported as encoded too.
LAST, ENCODED, ENCRYPTED, MERGED = 0x1, 0x8, 0x80, 0x1000


def span():
    reference = check.LAYOUT["reference"]
    return reference["last_lba"] - reference["first_lba"] + 1


def verify(blocks, rows):
    """Require rows of (file block, userdata block, blocks) that cover the file once and never overlap."""
    require(0 < len(rows) <= LIMIT, f"extent count must be 1..{LIMIT}")
    cursor = 0
    for logical, physical, count in rows:
        require(logical == cursor and count > 0, "file extents must be contiguous")
        require(FIRST <= physical and physical + count <= span(), "extent outside userdata")
        cursor += count
    require(cursor == blocks, "extents do not cover the file exactly")
    for (_, a, count), (_, b, _) in pairwise(sorted(rows, key=lambda r: r[1])):
        require(a + count <= b, "overlapping extents")
    return rows


def listing(data):
    """Read {"size": bytes, "extents": [[logical, physical, length, flags], ...]}, all relative to userdata."""
    require(isinstance(data, dict) and isinstance(data.get("extents"), list), "expected a file extent listing")
    size, rows = data.get("size"), []
    require(type(size) is int and size > 0 and size % BLOCK == 0, "file size must be whole 4 KiB blocks")
    for i, item in enumerate(data["extents"]):
        require(isinstance(item, list) and len(item) == 4 and all(type(x) is int and x >= 0 for x in item),
                f"extent {i} must hold four integers")
        logical, physical, length, flags = item
        allowed = LAST | MERGED | ENCRYPTED | (ENCODED if flags & ENCRYPTED else 0)
        # Unwritten, inline, delayed, shared and compressed blocks have no fixed address.
        require(not flags & ~allowed, f"extent {i} has unsupported flags {flags:#x}")
        require(not (logical | physical | length) % BLOCK, f"extent {i} is not aligned to 4 KiB")
        row = [logical // BLOCK, physical // BLOCK, length // BLOCK]
        if rows and rows[-1][0] + rows[-1][2] == row[0] and rows[-1][1] + rows[-1][2] == row[1]:
            rows[-1][2] += row[2]
        else:
            rows.append(row)
    return size // BLOCK, verify(size // BLOCK, [tuple(r) for r in rows])


def pack(blocks, rows):
    """Serialize without judging the rows, so that tests can also build bad tables."""
    body = b"".join(ROW.pack(*r) for r in rows)
    raw = HEADER.pack(MAGIC, VERSION, len(rows), 0, blocks, span(), 0) + body
    return raw[:16] + struct.pack("<I", zlib.crc32(raw)) + raw[20:]


def unpack(raw):
    require(len(raw) >= HEADER.size + ROW.size, "short extent table")
    magic, version, count, crc, blocks, limit, flags = HEADER.unpack_from(raw)
    require((magic, version, flags) == (MAGIC, VERSION, 0), "extent table header")
    require(len(raw) == HEADER.size + count * ROW.size, "extent table length")
    require(limit == span(), "extent table belongs to another userdata layout")
    require(crc == zlib.crc32(raw[:16] + bytes(4) + raw[20:]), "extent table checksum")
    return blocks, verify(blocks, list(ROW.iter_unpack(raw[HEADER.size:])))


def publish(tree, table):
    """Return a copy of an ADT whose kernel reads the root image through this table."""
    unpack(table)
    result = add_chosen(tree, {PROPERTY: table})
    require(adt_nodes(result)["/device-tree/chosen"][PROPERTY] == table, "extent table in the ADT")
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("listing", type=Path, help="JSON saved from FIEMAP, with byte offsets inside userdata")
    cli.add_argument("--adt", type=Path, help="generated kernel.macho.adt to copy, never changed in place")
    cli.add_argument("--output", type=Path, help="new file for the binary table, or for the ADT with --adt")
    args = cli.parse_args()
    if args.adt and not args.output:
        cli.error("--adt needs --output")
    blocks, rows = listing(json.loads(args.listing.read_text("utf8")))
    table = pack(blocks, rows)
    require(unpack(table) == (blocks, rows), "extent table round trip")
    result = publish(args.adt.read_bytes(), table) if args.adt else table
    if args.output:
        with args.output.open("xb") as stream:
            stream.write(result)
    print(f"{blocks * BLOCK} bytes in {len(rows)} extents of {min(r[2] for r in rows)} to "
          f"{max(r[2] for r in rows)} blocks. Table: {len(table)} bytes.")


if __name__ == "__main__":
    main()

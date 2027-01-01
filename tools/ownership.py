# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2027, JohnsonGee

"""Seal of a pinned Android file, as checked by madrid_data_owned in MadridStorage.c.

F2FS never reuses a block of its last checkpoint before the next checkpoint is complete, and each
checkpoint rewrites the first block of one of its two packs. A raw copy of both blocks therefore shows
whether Android could have given the file's blocks away since the file was sealed.

Reference for tests and for a later Android tool. Works on bytes only and never opens a device.
The seal is valid only in this order on Android: check that the file is pinned and still has the
extents of the table, sync and stop further checkpoints (F2FS_IOC_SHUTDOWN with FULLSYNC), check
again, read both packs below dm-default-key, write the seal there, and restart. After the shutdown
F2FS_IOC_GET_PIN_FILE returns EIO, so the second check uses FIEMAP and FS_IOC_GETFLAGS."""
import struct
import zlib

import extents
from wiring import require

BLOCK, PAGE = extents.BLOCK, 4 * extents.BLOCK
HEADER = struct.Struct("<8s6I")
MAGIC, VERSION = b"MDRDSEAL", 1
PACK = 512  # Blocks per F2FS segment, which is also the distance between the packs.
SUPER = 1024  # Byte offset of struct f2fs_super_block in blocks 0 and 1.


def checkpoint(raw):
    """Return the first userdata block of checkpoint pack 1 from a decrypted superblock."""
    require(len(raw) == BLOCK, "an F2FS superblock is one 4 KiB block")
    magic, _, _, _, _, size, segment = struct.unpack_from("<I2H4I", raw, SUPER)
    blocks, = struct.unpack_from("<Q", raw, SUPER + 36)
    first, pack, sit = struct.unpack_from("<3I", raw, SUPER + 72)
    main, = struct.unpack_from("<I", raw, SUPER + 92)
    require(magic == 0xF2F52010, "not an F2FS superblock")
    require((size, segment) == (12, 9), "expected 4 KiB blocks and 2 MiB segments")
    require(extents.FIRST <= first == pack and pack + 2*PACK <= sit < main < blocks <= extents.span(),
            "F2FS areas are outside userdata")
    return pack


def crc(page):
    return zlib.crc32(page[:16] + bytes(4) + page[20:])


def seal(table, pack, copies):
    """Build page 0 of the file. The copies are ciphertext, read from the partition itself."""
    blocks, _ = extents.unpack(table)
    require(len(copies) == 2 and all(len(x) == BLOCK for x in copies), "expected two raw checkpoint blocks")
    page = HEADER.pack(MAGIC, VERSION, zlib.crc32(table[:16] + bytes(4) + table[20:]), 0,
                       blocks, extents.span(), pack).ljust(BLOCK, b"\0") + b"".join(copies) + bytes(BLOCK)
    page = page[:16] + struct.pack("<I", crc(page)) + page[20:]
    require(matches(page, table, copies), "seal round trip")
    return page


def matches(page, table, live, root=()):
    """Mirror the kernel's decision. live holds the two blocks now at the packs named by the seal."""
    try:
        blocks, rows = extents.unpack(table)
    except ValueError:
        return False
    magic, version, bound, check, size, span, pack = HEADER.unpack_from(page)
    taken = sorted((at, at + n) for _, at, n in (*rows, *root))
    return ((magic, version, size, span) == (MAGIC, VERSION, blocks, extents.span()) and blocks > PAGE // BLOCK and
            bound == zlib.crc32(table[:16] + bytes(4) + table[20:]) and check == crc(page) and
            extents.FIRST <= pack and pack + 2*PACK <= taken[0][0] and
            all(a[1] <= b[0] for a, b in zip(taken, taken[1:])) and
            not any(page[HEADER.size:BLOCK]) and not any(page[3*BLOCK:]) and
            page[BLOCK:2*BLOCK] != page[2*BLOCK:3*BLOCK] and page[BLOCK:3*BLOCK] == b"".join(live))

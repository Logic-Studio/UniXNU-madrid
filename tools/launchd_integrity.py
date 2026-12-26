"""Check original D93 executable bytes against their embedded code slots and the live ESP cache.

This is a file-integrity check. It does not perform AMFI or Apple volume authentication.
"""
from collections import Counter
import hashlib
import json
import struct

from extract import check
from root_media import ROOT


def static_module(bundle):
    pin = json.loads((ROOT / "evidence/root-handoff.json").read_bytes())["sidecars"]["TrustCache"]
    check(len(bundle) == pin["size"] and hashlib.sha256(bundle).hexdigest() == pin["sha256"],
          "wrong D93AP ESP trust cache")
    count, start, stop = struct.unpack_from("<3I", bundle)
    check((count, start) == (2, 12) and start + 24 < stop < len(bundle), "wrong DarwinBoot bundle")
    cache = bundle[start:stop]
    entries, = struct.unpack_from("<I", cache, 20)
    check(struct.unpack_from("<I", cache)[0] == 2 and len(cache) == 24 + 24 * entries,
          "expected original static v2 module")
    return Counter((key, kind) for key, kind, *_ in struct.iter_unpack("<20s4B", cache[24:]))


def directory(signature):
    magic, size, count = struct.unpack_from(">3I", signature)
    check(magic == 0xfade0cc0 and 12 + 8 * count <= size <= len(signature), "invalid signature header")
    result = []
    for slot, at in struct.iter_unpack(">II", signature[12:12 + 8 * count]):
        check(12 + 8 * count <= at <= size - 8, "invalid signature member")
        tag, length = struct.unpack_from(">II", signature, at)
        check(8 <= length <= size - at, "short signature member")
        if tag == 0xfade0c02:
            check(slot == 0 and length >= 44, "unexpected CodeDirectory")
            result.append(signature[at:at + length])
    check(len(result) == 1, "expected one original CodeDirectory")
    return result[0]


def code_slots(code, cd, cache):
    offset, _, special, count, limit, width, kind, _, shift = struct.unpack_from(">5I4B", cd, 16)
    check((width, kind, shift) == (32, 2, 12) and limit == len(code) and count == (limit + 4095) // 4096
          and count > 0 and 44 + special * width <= offset <= len(cd) - count * width,
          "wrong original SHA-256 slot layout")
    check(cache[hashlib.sha256(cd).digest()[:20], kind] == 1, "missing or ambiguous static entry")
    for index in range(count):
        actual = hashlib.sha256(code[index * 4096:(index + 1) * 4096]).digest()
        check(actual == cd[offset + width * index:offset + width * (index + 1)], "code slot mismatch")
    return count


def inspect(data, cache):
    """D93AP 24A446 uses 16 KiB segment alignment and separate 4 KiB signing blocks."""
    from kc_image import Image
    image = Image(data)
    build, = [p for c, p, _ in image.commands if c == 0x32]
    command, = [p for c, p, _ in image.commands if c == 0x1d]
    check(struct.unpack_from("<3I", data, build + 8) == (2, 27 << 16, 27 << 16), "different target or SDK")
    for row in image.segments:
        check(all(row[k] % 16384 == 0 for k in ("va", "size", "fileoff"))
              and row["filesize"] <= row["size"] and row["fileoff"] + row["filesize"] <= len(data),
              "expected 16 KiB executable layout")
    start, size = struct.unpack_from("<II", data, command + 8)
    check(32 <= start and start + size == len(data), "unmatched code signature range")
    return code_slots(memoryview(data)[:start], directory(data[start:]), cache)

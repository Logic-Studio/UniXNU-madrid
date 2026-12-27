"""Offline Madrid image and GPT checks. No device or disk writes."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import tomllib
import zlib

HERE = Path(__file__).resolve().parent
BOARD = tomllib.loads((HERE.parent / "board.toml").read_text("utf8"))
LAYOUT = tomllib.loads((HERE / "layout.toml").read_text("utf8"))
SECTOR = LAYOUT["variant"]["lba_bytes"]
# UniXNU package rejects >= 1000, DarwinBoot accepts up to 1023 ASCII bytes plus NUL.
COMMAND_LIMIT = min(1000 - 1, 1024 - 1)


def check(ok, message):
    if not ok:
        raise ValueError(message)


def command_size(line):
    data = line.encode("ascii")
    check(all(32 <= b < 127 for b in data), "invalid boot argument byte")
    check(len(data) <= COMMAND_LIMIT, "kernel arguments exceed the package or loader buffer")
    return len(data)


def budget(image_bytes, trailer=0):
    slot = LAYOUT["slots"]["boot"]
    limit = BOARD["bootimg"]["max_image_bytes"]
    check(0 < image_bytes <= limit <= slot == BOARD["package"]["boot_partition_bytes"], "boot image cap")
    check(0 <= trailer <= slot - image_bytes, "in-slot packaging exceeds boot")
    return slot - image_bytes - trailer


def chunk_table(blob, fat_bytes):
    """Validate UniXNU's complete, 8-byte aligned UEFI FAT transport before decoding."""
    check(len(blob) >= 24, "short packed FAT header")
    magic, size, step, count = struct.unpack_from("<8sQII", blob)
    check(magic == b"UNXNFAT1" and 0 < size == fat_bytes <= 1 << 30 and size % 512 == 0,
          "packed FAT size or magic")
    check(step == 1 << 20 and count == (size + step - 1) // step, "packed FAT geometry")
    pos = 24 + count * 8
    check(pos <= len(blob), "packed FAT index")
    for i in range(count):
        offset, length = struct.unpack_from("<II", blob, 24 + i*8)
        check(offset == pos and 8 < length <= len(blob) - pos, "packed FAT chunk bounds")
        compressed, original = struct.unpack_from("<II", blob, pos)
        check(compressed + 8 == length and original == min(size - i*step, step), "UEFI chunk size")
        end = pos + length
        pos = (end + 7) & ~7
        check(pos <= len(blob) and not any(blob[end:pos]), "packed FAT padding")
    check(pos == len(blob), "packed FAT trailing data")
    return count


def android_v4(header, size):
    check(len(header) == 4096 and header[:8] == b"ANDROID!", "Android header page")
    kernel, ramdisk, _, used = struct.unpack_from("<IIII", header, 8)
    version, = struct.unpack_from("<I", header, 40)
    signature, = struct.unpack_from("<I", header, 1580)
    check(kernel > 0 and version == 4 and used == 1584, "Android v4 geometry")
    check(not any(header[24:40]) and not any(header[used:]), "Android reserved fields or padding")
    cmdline, _, tail = header[44:1580].partition(b"\0")
    check(not any(tail) and all(32 <= c < 127 for c in cmdline), "Android command line")
    check(ramdisk == 0, "Madrid embeds the payload in the kernel section")
    padded = 4096 + sum((n + 4095) // 4096 * 4096 for n in (kernel, ramdisk, signature))
    check(size >= padded, "file shorter than declared sections including padding")
    return padded


def sections(raw):
    """Read the Android wrapper independently of the executable inside it."""
    padded = android_v4(raw[:4096], len(raw))
    kernel, = struct.unpack_from("<I", raw, 8)
    signature, = struct.unpack_from("<I", raw, 1580)
    boundary = 4096 + ((kernel + 4095) & ~4095)
    check(not any(raw[4096+kernel:boundary]) and not any(raw[boundary+signature:padded]),
          "nonzero Android section padding")
    return raw[4096:4096+kernel], {"padded_sections": padded, "signature_bytes": signature,
                                  "included_trailer_bytes": len(raw)-padded}


def unpack(kernel):
    # Refuse unbounded expansion. This board uses a 192 MiB FAT encoded in
    # chunks. The compressed kernel must have exactly one trailing FDT.
    try:
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        span = decoder.decompress(kernel, (256 << 20) + 1)
        check(decoder.eof and not decoder.unconsumed_tail and 0 < len(span) <= 256 << 20,
              "kernel gzip bounds or termination")
    except zlib.error as exc:
        raise ValueError("invalid gzip stream") from exc
    dtb = decoder.unused_data
    check(40 <= len(dtb) <= 16 << 20 and dtb[:8] == struct.pack(">II", 0xd00dfeed, len(dtb)),
          "single appended DTB required")
    return span, dtb


def embedded(span, fat_bytes):
    """Find the single end-aligned UNXNFAT1 table, ignoring literal strings inside a firmware driver."""
    check(0 < fat_bytes <= 1 << 30 and fat_bytes % 512 == 0, "FAT length")
    count = (fat_bytes + (1 << 20) - 1) >> 20
    header = struct.pack("<8sQII", b"UNXNFAT1", fat_bytes, 1 << 20, count)
    found, pos = [], len(span) % 4096
    # The packed file is padded to a multiple of 4096 *relative to its own start*.
    for at in range(pos, len(span) - len(header) - count*8, 4096):
        if not span.startswith(header, at):
            continue
        index, size = struct.unpack_from("<II", span, at+24+(count-1)*8)
        end = (index + size + 7) & ~7
        if at + ((end + 4095) & ~4095) != len(span) or any(span[at+end:]):
            continue
        found.append((at, at+end))
    check(len(found) == 1, "missing or ambiguous embedded FAT")
    start, stop = found[0]
    packed = span[start:stop]
    chunk_table(packed, fat_bytes)
    return start, packed


def inspect_boot(raw, payload, build=None):
    budget(len(raw))
    kernel, out = sections(raw)
    span, dtb = unpack(kernel)
    start, packed = embedded(span, payload["payload_bytes"])
    # A positive match is a hard conflict. Absence of literals in a
    # compressed FD is not evidence of correct firmware handoff.
    check(all(value not in span[:start] for value in (b"UNXNRDK1", struct.pack("<Q", 0xa70ff000))),
          "fixed payload mailbox overlaps Madrid ADSP/SLPI")
    check(start >= 64 and span[56:60] == b"ARM\x64"
          and struct.unpack_from("<Q", span, 16)[0] == len(span), "ARM64 image span")
    if build is not None:
        shim = build["shim_bytes"]
        check(64 <= shim < start and build["header_version"] == 4 and build["ramdisk_bytes"] == 0
              and build["ramdisk_encoding"] == "uefi-chunks"
              and build["ramdisk_decoded_bytes"] == payload["payload_bytes"]
              and build["image_bytes"] == len(raw) and build["image_sha256"] == sha256(raw).hexdigest()
              and build["selected_fd_sha256"] == sha256(span[shim:start]).hexdigest()
              and build["kernel_sha256"] == sha256(kernel).hexdigest()
              and build["dtb_sha256"] == sha256(dtb).hexdigest(), "boot.json fields disagree")
    out.update(kernel_bytes=len(kernel), decoded_bytes=len(span), appended_dtb_bytes=len(dtb),
               shim_plus_firmware_bytes=start, encoded_bytes=len(packed), encoded_sha256=sha256(packed).hexdigest(),
               boot_report_checked=build is not None, fat_digest_checked=False)
    return out, packed


def decode_fat(packed, tree, digest):
    # Use the same pinned EDK II BaseTools implementation as the builder.
    import sys
    import tempfile
    sys.path.insert(0, str(HERE.parents[1] / "UniXNU/scripts"))
    from unixnu import ramdisk
    from unixnu.util import sha256_file
    with tempfile.TemporaryDirectory(prefix="madrid-readback-") as temp:
        source, restored = Path(temp) / "packed", Path(temp) / "decoded"
        source.write_bytes(packed)
        ramdisk.decode(source, restored, tree)
        check(sha256_file(restored) == digest, "decoded FAT digest mismatch")


def gpt(data, backup):
    """Read a compact LBA1+array or array+last-LBA capture, without a protective MBR."""
    check(2 * SECTOR <= len(data) <= 4 * 1024**2 and len(data) % SECTOR == 0, "GPT capture size")
    header = bytearray(data[-SECTOR:] if backup else data[:SECTOR])
    array = data[:-SECTOR] if backup else data[SECTOR:]
    magic, rev, length, crc, reserved, here, other, first, last, guid, entries, count, stride, checksum = \
        struct.unpack_from("<8s4I4Q16sQ3I", header)
    check(magic == b"EFI PART" and rev == 0x10000 and length == 92 and reserved == 0, "GPT header")
    struct.pack_into("<I", header, 16, 0)
    check(zlib.crc32(header[:length]) == crc, "GPT header CRC")
    check(guid != bytes(16) and count and stride >= 128 and stride & (stride - 1) == 0, "GPT entry format")
    length = count * stride
    check(length >= 16384 and (length + SECTOR - 1) // SECTOR == len(array) // SECTOR, "GPT array size")
    check(zlib.crc32(array[:length]) == checksum, "GPT array CRC")
    disk_last = here if backup else other
    sectors = len(array) // SECTOR
    check(disk_last < ((1 << 64) - 1) // SECTOR and
          (other if backup else here) == 1 and entries == (disk_last - sectors if backup else 2)
          and 2 + sectors <= first <= last < disk_last - sectors, "GPT metadata overlaps usable LBAs")
    names, ids, used = {}, set(), []
    for i in range(count):
        entry = array[i * stride:(i + 1) * stride]
        if entry[:16] == bytes(16):
            check(not any(entry), "nonempty unused GPT record")
            continue
        uid, lo, hi = struct.unpack_from("<16sQQ", entry, 16)
        label, _, padding = entry[56:128].decode("utf-16-le").partition("\0")
        check(not padding.strip("\0"), "trailing partition name")
        check(uid != bytes(16) and uid not in ids and label and label not in names, "ambiguous partition")
        check(first <= lo <= hi <= last and not any(lo <= b and hi >= a for a, b in used), "GPT extents")
        used.append((lo, hi))
        ids.add(uid)
        names[label] = (i + 1, lo, hi)
    return (guid, disk_last, first, last, count, stride, array[:length]), names


def compare_gpt(primary, backup, lun):
    left, parts = gpt(primary, False)
    right, _ = gpt(backup, True)
    check(left == right, "primary and secondary GPT differ")
    ref, slots = LAYOUT["reference"], LAYOUT["slots"]
    if lun == ref["lun"]:
        check(parts.get(ref["name"]) == (ref["index"], ref["first_lba"], ref["last_lba"]),
              "unqualified userdata layout")
        return {k: ref[k] for k in ("first_lba", "last_lba")} | {"lba_bytes": SECTOR}
    check(lun == slots["lun"], "unexpected LUN")
    result = {}
    for partition in ("boot", "init_boot", "vendor_boot"):
        for slot in ("a", "b"):
            name = partition + "_" + slot
            check(name in parts, "missing " + name)
            _, start, end = parts[name]
            result[name] = (end - start + 1) * SECTOR
            check(result[name] == slots[partition], name + " capacity")
    return result


def capture(path):
    check(path.is_file() and path.stat().st_size <= 4 * 1024**2, "regular GPT metadata file required")
    return path.read_bytes()


def storage(directory, media=None):
    """Check the tables alone or compare to separately collected media geometry."""
    result = {"gpt_checked": False, "media_checked": False, "hardware_tested": False}
    identities = set()
    if media is not None:
        check(type(media) is dict and set(media) == {"lun0", "lun4"}, "expected media for LUN 0 and LUN 4")
    for lun in (0, 4):
        key = f"lun{lun}"
        a, b = [capture(directory / f"{key}-{where}.bin") for where in ("primary", "backup")]
        result[key] = compare_gpt(a, b, lun)
        disk = a[56:72]
        check(disk not in identities, "duplicate disk GUID")
        identities.add(disk)
        if media is not None:
            item = media[key]
            check(type(item) is dict and set(item) == {"block_bytes", "last_block"}
                  and all(type(x) is int for x in item.values()) and item["block_bytes"] == SECTOR
                  and item["last_block"] == struct.unpack_from("<Q", a, 32)[0],
                  "inconsistent media geometry for " + key)
    result.update(gpt_checked=True, media_checked=media is not None)
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--boot", type=Path)
    cli.add_argument("--boot-report", type=Path, help="Cross-check the corresponding UniXNU boot.json")
    cli.add_argument("--edk", type=Path, help="BaseTools checkout for decoded FAT digest validation")
    cli.add_argument("--trailer", type=Path, help="extra bytes stored in the same slot")
    cli.add_argument("--payload", type=Path, help="UniXNU payload.json containing final kernel_args")
    cli.add_argument("--gpt", type=Path, help="directory of compact GPT captures for the reference variant")
    cli.add_argument("--media", type=Path, help="separately observed LUN block_bytes and last_block, JSON")
    cli.add_argument("--variant", choices=["madrid-16gb-1tb"])
    args = cli.parse_args()
    line = " ".join(BOARD["payload"]["kernel_args"])
    if args.payload:
        payload = json.loads(args.payload.read_bytes())
        line = payload["kernel_args"]
    report = {"command_bytes": command_size(line), "command_limit": COMMAND_LIMIT,
              "boot_limit": BOARD["bootimg"]["max_image_bytes"], "gpt_checked": False}
    if args.boot:
        check(args.payload is not None and args.boot.is_file(), "boot requires the final payload report")
        check(not args.trailer or args.trailer.is_file(), "expected a trailer file")
        length = args.boot.stat().st_size
        extra = args.trailer.stat().st_size if args.trailer else 0
        report["slot_bytes_remaining"] = budget(length, extra)
        build = json.loads(args.boot_report.read_bytes()) if args.boot_report else None
        details, packed = inspect_boot(args.boot.read_bytes(), payload, build)
        if args.edk:
            decode_fat(packed, args.edk, payload["payload_sha256"])
            details["fat_digest_checked"] = True
        report.update(details)
        report.update(image_bytes=length, trailer_bytes=extra)
    else:
        check(not (args.trailer or args.boot_report or args.edk), "trailer, boot report or EDK require boot image")
    check(not args.media or args.gpt, "media requires both GPT pairs")
    if args.gpt:
        check(args.variant == "madrid-16gb-1tb", "select the reference device explicitly")
        report.update(storage(args.gpt, json.loads(capture(args.media)) if args.media else None))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

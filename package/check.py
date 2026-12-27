"""Offline Madrid image and GPT checks. No device or disk writes."""
import argparse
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
    check(ramdisk == 0, "Madrid embeds the payload in the kernel section")
    padded = 4096 + sum((n + 4095) // 4096 * 4096 for n in (kernel, ramdisk, signature))
    check(size >= padded, "file shorter than declared sections including padding")
    return padded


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
    check((other if backup else here) == 1 and entries == (disk_last - sectors if backup else 2)
          and 2 + sectors <= first <= last < disk_last - sectors, "GPT metadata overlaps usable LBAs")
    names, ids, used = {}, set(), []
    for i in range(count):
        entry = array[i * stride:(i + 1) * stride]
        if entry[:16] == bytes(16):
            continue
        uid, lo, hi = struct.unpack_from("<16sQQ", entry, 16)
        label = entry[56:128].decode("utf-16-le").partition("\0")[0]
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


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--boot", type=Path)
    cli.add_argument("--trailer", type=Path, help="extra bytes stored in the same slot")
    cli.add_argument("--payload", type=Path, help="UniXNU payload.json containing final kernel_args")
    cli.add_argument("--gpt", type=Path, help="directory of compact GPT captures for the reference variant")
    cli.add_argument("--variant", choices=["madrid-16gb-1tb"])
    args = cli.parse_args()
    line = " ".join(BOARD["payload"]["kernel_args"])
    if args.payload:
        line = json.loads(args.payload.read_bytes())["kernel_args"]
    report = {"command_bytes": command_size(line), "command_limit": COMMAND_LIMIT,
              "boot_limit": BOARD["bootimg"]["max_image_bytes"], "gpt_checked": False}
    if args.boot:
        check(args.payload is not None and args.boot.is_file(), "boot requires the final payload report")
        check(not args.trailer or args.trailer.is_file(), "expected a trailer file")
        length = args.boot.stat().st_size
        extra = args.trailer.stat().st_size if args.trailer else 0
        report["slot_bytes_remaining"] = budget(length, extra)
        with args.boot.open("rb") as stream:
            report["padded_sections"] = android_v4(stream.read(4096), length)
        report.update(image_bytes=length, trailer_bytes=extra)
    else:
        check(not args.trailer, "trailer requires boot image")
    if args.gpt:
        check(args.variant == "madrid-16gb-1tb", "select the reference device explicitly")
        for lun in (0, 4):
            a, b = [capture(args.gpt / f"lun{lun}-{where}.bin") for where in ("primary", "backup")]
            report[f"lun{lun}"] = compare_gpt(a, b, lun)
        report["gpt_checked"] = True
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

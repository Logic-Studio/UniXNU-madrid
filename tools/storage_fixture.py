"""Synthetic GPT and sparse UFS fixtures for the disposable ARM virtual machine."""
from pathlib import Path
import struct
import sys
import zlib

from check_board import DEVICE
from wiring import require

sys.path.insert(0, str(DEVICE))
from package import check

SECTOR = 4096


def synthetic_gpt(parts, disk=257824766, guid=b"D" * 16):
    entries = bytearray(16384)
    for number, label, lo, hi in parts:
        struct.pack_into("<16s16sQQQ72s", entries, 128 * (number - 1), b"T" * 16,
                         number.to_bytes(16, "little"), lo, hi, 0, label.encode("utf-16-le"))
    def capture(backup):
        page = bytearray(4096)
        struct.pack_into("<8s4I4Q16sQ3I", page, 0, b"EFI PART", 0x10000, 92, 0, 0, disk if backup else 1,
                         1 if backup else disk, 6, disk - 5, guid, disk - 4 if backup else 2,
                         128, 128, zlib.crc32(entries))
        struct.pack_into("<I", page, 16, zlib.crc32(page[:92]))
        return entries + page if backup else page + entries
    return capture(False), capture(True)


def synthetic_luns():
    rows = [(36, "userdata", 4870151, 257824761), (7, "before", 4870150, 4870150), (65, "earlier", 6, 4870149)]
    slots = [(125, "boot_a", 1000, 25575), (4, "boot_b", 25576, 50151),
             (5, "init_boot_a", 50152, 52199), (3, "init_boot_b", 52200, 54247),
             (18, "vendor_boot_a", 54248, 87015), (6, "vendor_boot_b", 87016, 119783)]
    result = {}
    for lun, parts, last in ((0, rows, 257824766), (4, slots, 200000)):
        a, b = synthetic_gpt(parts, last, f"MadridVirtDisk{lun:02d}".encode("ascii"))
        check.compare_gpt(a, b, lun)
        result[lun] = last, a, b
    return result


def regions(lun, last, a, b):
    """List only the written extents. No physical device or existing file is accepted."""
    mbr = bytearray(SECTOR)
    mbr[446:462] = struct.pack("<B3sB3sII", 0, b"\0\2\0", 0xee, b"\xff"*3, 1, last)
    mbr[510:512] = b"\x55\xaa"
    items = [(0, mbr), (1, a)]
    if lun == 0:
        # Distinct adjacent sentinels detect an outward-rounded first or last LBA.
        items += [(4870150, b"".join(bytes([x])*SECTOR for x in b"!ABCD")),
                  (257824759, b"".join(bytes([x])*SECTOR for x in b"abc"))]
    items.append((last + 1 - len(b)//SECTOR, b))
    limit = 0
    for lba, data in items:
        require(lba >= limit and len(data) % SECTOR == 0, "invalid virtual extent")
        limit = lba + len(data)//SECTOR
    require(limit == last+1, "sparse test disk length")
    return items


def create_virtual_luns(work: Path):
    # Never attempt to create these logical lengths on non-sparse hosts.
    require(sys.platform == "linux", "the UFS fixture requires a Linux sparse filesystem")
    directory = work / "synthetic-ufs"
    directory.mkdir()
    args = ["-device", "ufs,id=ufs0,serial=MadridSynthetic"]
    for lun, (last, a, b) in synthetic_luns().items():
        path = directory / f"lun{lun}.raw"
        with path.open("xb") as stream:
            for lba, data in regions(lun, last, a, b):
                stream.seek(lba*SECTOR)
                stream.write(data)
        st = path.stat()
        require(st.st_size == (last+1)*SECTOR and st.st_blocks*512 < 2 << 20, "sparse UFS file")
        args += ["-drive", f"file={path},format=raw,if=none,id=lu{lun},readonly=on",
                 "-device", f"ufs-lu,drive=lu{lun},bus=ufs0,lun={lun}"]
    return args

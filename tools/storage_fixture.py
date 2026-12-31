"""Synthetic GPT and sparse UFS fixtures for the disposable ARM virtual machine."""
from hashlib import sha256
from pathlib import Path
import struct
import sys
import tomllib
import zlib

from check_board import DEVICE, PROFILE
from wiring import require

sys.path.insert(0, str(DEVICE))
from package import check

SECTOR = 4096
MIB = 1 << 20


def root_fixture(objects=()):
    """Two tiny, deliberately non-APFS disks with a different byte per logical sector."""
    disks = (b"".join(bytes([0x20+i])*512 for i in range(33)),
             b"".join(bytes([0x80+i])*512 for i in range(35)))
    entries = [(b"OS", disks[0]), (b"SystemOS", disks[1]), *objects]
    require(len(entries) <= 6 and all(0 < len(raw) <= MIB and 0 < len(name) <= 31 for name, raw in entries),
            "root test inputs")
    result = bytearray(SECTOR)
    struct.pack_into("<8sIIQ", result, 0, b"SHNGROOT", 2 if objects else 1, len(entries), MIB*(len(entries)+1))
    for i, (name, raw) in enumerate(entries):
        struct.pack_into("<32sQQII32s40x", result, 24+i*128, name, (i+1)*MIB, len(raw),
                         512 if i < 2 else SECTOR, 1 if i < 2 else 3, sha256(raw).digest())
    result[4064:] = sha256(result[:4064]).digest()
    return bytes(result), disks


def root_oracle():
    """Compile expected bytes only into tests, independently of the QEMU block device."""
    header, disks = root_fixture()
    # The kernel accepts only the identities of the selected OS profile.
    root = tomllib.loads((DEVICE/"os-profiles"/PROFILE/"profile.toml").read_text("utf8"))["root"]
    kernel = bytearray(header)
    for i, name in enumerate(("os", "systemos")):
        kernel[24+i*128+56:24+i*128+88] = bytes.fromhex(root[name+"_image_sha256"])
    kernel[4064:] = sha256(kernel[:4064]).digest()
    def numbers(data):
        return "{" + ",".join(str(x) for x in data) + "}"
    def page(name, data):
        return (f"static const uint8_t {name}[4096] = {{\n" +
                ",\n".join(",".join(str(x) for x in data[i:i+32]) for i in range(0, SECTOR, 32)) + "};\n")
    return (page("TestHeader", header) + page("TestKernelHeader", kernel) +
            "static const uint8_t TestPins[2][32] = {" +
            ",".join(numbers(sha256(d).digest()) for d in disks) + "};\n")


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
        header, disks = root_fixture()
        items.append((4870150, b"!"*SECTOR+header))
        for i, disk in enumerate(disks):
            items.append((4870151+(i+1)*MIB//SECTOR, disk.ljust(8*SECTOR, b"\xfe")))
        items.append((257824759, b"".join(bytes([x])*SECTOR for x in b"abc")))
    items.append((last + 1 - len(b)//SECTOR, b))
    limit = 0
    for lba, data in items:
        require(lba >= limit and len(data) % SECTOR == 0, "invalid virtual extent")
        limit = lba + len(data)//SECTOR
    require(limit == last+1, "sparse test disk length")
    return items


def virtual_qcow(lun, *, bad_backup=False):
    """Small self-contained QCOW2 v2 fixture. Never create a terabyte host file."""
    last, primary, backup = synthetic_luns()[lun]
    if bad_backup:
        require(lun == 4, "only corrupt the synthetic boot LUN control")
        backup = bytearray(backup)
        backup[0] ^= 1  # invalidate just the backup entry array, preserving both headers
    size = (last+1)*SECTOR
    bits = 16
    cluster = 1 << bits
    entries = cluster//8
    active = 1 << 63
    l1 = (size + cluster*entries-1)//(cluster*entries)
    require(0 < l1 <= entries, "fixture L1 extent")
    # Header, L1, refcount table, single 16-bit refcount block.
    image = bytearray(4*cluster)
    struct.pack_into(">IIQIIQIIQQIIQ", image, 0, 0x514649fb, 2, 0, 0, bits, size,
                     0, l1, cluster, 2*cluster, 1, 0, 0)
    struct.pack_into(">Q", image, 2*cluster, 3*cluster)

    def allocate(pos):
        current, = struct.unpack_from(">Q", image, pos)
        if current:
            return current & ~active
        result = len(image)
        require(result < 2*MIB, "oversized UFS fixture")
        image.extend(bytes(cluster))
        struct.pack_into(">Q", image, pos, active | result)
        return result

    for lba, raw in regions(lun, last, primary, backup):
        for i in range(0, len(raw), SECTOR):
            number, offset = divmod(lba*SECTOR+i, cluster)
            first, second = divmod(number, entries)
            require(first < l1 and offset+SECTOR <= cluster, "fixture sector")
            table = allocate(cluster+8*first)
            dest = allocate(table+8*second)+offset
            image[dest:dest+SECTOR] = raw[i:i+SECTOR]
    for i in range(len(image)//cluster):
        struct.pack_into(">H", image, 3*cluster+2*i, 1)
    return bytes(image)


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

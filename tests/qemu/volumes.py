"""Validate and present the two original V57AP APFS containers as read-only QEMU files."""
from hashlib import sha256, sha384
from pathlib import Path
import struct
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/"tools"))
from adt import check_root
from wiring import require

# Physical container bytes, not the compressed lengths of the .aea ZIP entries.
IMAGES = (("os", 10345250816), ("systemos", 6157238272))
BLOCK = 4096
PREFIX = "/device-tree/arm-io/virtio-mmio-"


def checksum(block):
    """APFS Fletcher-64 of the little-endian words following the stored checksum."""
    if len(block) != BLOCK:
        return False
    words = struct.unpack("<1024I", block)
    a = b = 0
    for value in words[2:]:
        a += value
        b += a
    mask = 0xffffffff
    c = mask - (a+b) % mask
    d = mask - (a+c) % mask
    return (c, d) == words[:2]


def verify(path, size, expected, volume, *, apple_digest=None):
    """Hash and check all aligned APFS volume superblocks in the same streaming pass."""
    require(path.is_file() and not path.is_symlink() and path.stat().st_size == size and
            all(c not in str(path.resolve()) for c in ",\r\n") and
            not str(path.resolve()).startswith(("//", "\\\\")), "expected local APFS disk file")
    before = path.stat()
    digest, seen, count, blocks = sha256(), set(), 0, []
    apple = sha384() if apple_digest is not None else None
    with path.open("rb") as f:
        while data := f.read(8 << 20):
            if not count:
                head = data[:BLOCK]
                require(head[32:36] == b"NXSB" and checksum(head) and
                        struct.unpack_from("<IQ", head, 36) == (BLOCK, size//BLOCK), "APFS container geometry")
            digest.update(data)
            if apple is not None:
                apple.update(data)
            count += len(data)
            pos = data.find(b"APSB")
            while pos >= 0:
                if pos % BLOCK == 32:
                    block = data[pos-32:pos-32+BLOCK]
                    if checksum(block):
                        seen.add(str(uuid.UUID(bytes=block[240:256])).upper())
                        blocks.append(count-len(data)+pos-32)
                pos = data.find(b"APSB", pos+1)
    after = path.stat()
    if apple is not None:
        require(apple.digest() == apple_digest, "original unwrapped volume digest")
    require(count == size and after.st_size == size and after.st_mtime_ns == before.st_mtime_ns and
            after.st_ino == before.st_ino and digest.hexdigest() == expected and seen == {volume},
            "unexpected or changed APFS volume")
    return dict(sha256=expected, uuid=volume, bytes=size, block_bytes=BLOCK, superblocks=blocks)


def verify_pair(os_image, systemos_image, *, apple_digests=None):
    from verify_outputs import OS
    spec = OS["root"]
    require(os_image and systemos_image and not os_image.samefile(systemos_image), "two different original images required")
    return {"v57"+name: verify(path, size, spec[name+"_image_sha256"], spec[name+"_volume_uuid"],
                                apple_digest=None if apple_digests is None else apple_digests["v57"+name])
            for (name, size), path in zip(IMAGES, (os_image, systemos_image), strict=True)}


def drives(os_image, systemos_image):
    result = ["-global", "virtio-mmio.force-legacy=false"]
    for (name, _), path in zip(IMAGES, (os_image, systemos_image), strict=True):
        source = str(path.resolve(strict=True))
        require(not set(",\r\n") & set(source), "unsafe QEMU path")
        result += ["-drive", f"if=none,id=v57{name},format=raw,readonly=on,file={source}",
                   "-device", f"virtio-blk-device,drive=v57{name},logical_block_size=512"]
    return result


def inspect(monitor, records):
    actual = {}
    for row in monitor.command("query-block"):
        device = row["device"]
        if device in records:
            disk = row["inserted"]
            require(device not in actual and disk["ro"] is True and disk["drv"] == "raw" and
                    disk["image"]["virtual-size"] == records[device]["bytes"] and
                    not disk.get("backing_file"), "unexpected QEMU disk")
            actual[device] = True
    require(actual.keys() == records.keys(), "missing QEMU disk")
    return statistics(monitor, records)


def statistics(monitor, records, *, writable=False):
    counts = {}
    for row in monitor.command("query-blockstats"):
        device = row.get("device")
        if device in records:
            stats = row["stats"]
            require(device not in counts and (writable or (stats["wr_bytes"] == stats["wr_operations"] == 0 and
                    stats.get("unmap_operations", 0) == 0)), "write to source media or duplicate backend")
            counts[device] = {k: stats[k] for k in ("rd_bytes", "rd_operations", "wr_bytes", "wr_operations")}
    require(counts.keys() == records.keys(), "missing guest block statistics")
    return counts


def check_tree(blob, adt, spec=None):
    from unixnu.devicetree import read_fdt, registers
    if spec is None:
        from verify_outputs import OS
        spec = OS
    volume = check_root(adt, spec)
    ranges = []
    for node in read_fdt(blob).walk():
        if "virtio,mmio" in node.strings("compatible"):
            region, = registers(node)
            require(node.properties.get("dma-coherent") == b"", "non-coherent virtio window")
            ranges.append(tuple(region))
    expected = [(0xa000000+i*0x200, 0x200) for i in range(32)]
    require(sorted(ranges) == expected, "unexpected QEMU virtio topology")
    require({key for key in adt if key.startswith(PREFIX)} == {PREFIX+str(i) for i in range(len(expected))},
            "mismatched virtual device count")
    for i, (address, length) in enumerate(expected):
        row = adt[PREFIX+str(i)]
        require(row.get("dma-coherent") == b"" and row["compatible"] == b"virtio,mmio\0" and
                row["reg"] == struct.pack("<QQ", address - 0x8000000, length), "mismatched virtio registers")
    return dict(virtio_mmio_windows=len(expected), root_volume_uuid=volume)

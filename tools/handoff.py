"""Cross-check a saved Madrid PI HOB list, FDT, GetMemoryMap array and packed volume."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import tempfile
from uuid import UUID

import memory
from check_board import DEVICE, SOC, UPSTREAM
from wiring import compile_tree, index, read_tree, require

sys.path.insert(0, str(DEVICE))
from package.check import chunk_table, storage

OWNER = UUID("374e9c21-5cd4-4286-b306-e333b6d7e412").bytes_le
ENTRY = UUID("daee82e6-8090-4e72-bfb9-78c13cd4e359").bytes_le
PAGE = memory.EFI_PAGE


def hob_list(raw):
    """Parse an exact PI v9 list through its END record, never follow a saved pointer."""
    require(64 <= len(raw) <= 4 << 20 and not len(raw) % 8, "HOB list size")
    header = struct.unpack_from("<HHIIIQQQQQ", raw)
    require(header[:4] == (1, 56, 0, 9), "PI handoff table")
    top, bottom, free_top, free_bottom, end = header[5:]
    # EDK II copies the list in DXE. PHIT fields refer to the original PEI arena.
    require(not (top % PAGE or end % 8) and end + 8 == free_bottom
            and bottom <= free_bottom - len(raw) < end < free_bottom <= free_top <= top, "PI arena")
    pos, count = 56, 1
    allocations, private = [], {}
    while pos < len(raw):
        kind, size, reserved = struct.unpack_from("<HHI", raw, pos)
        require(kind > 1 and size >= 8 and not size % 8 and not reserved and pos + size <= len(raw),
                "PI header")
        count += 1
        if kind == 0xffff:
            require(size == 8 and pos + size == len(raw), "PI end or trailing records")
            break
        if kind == 2:
            require(size >= 48, "truncated memory allocation HOB")
            base, length, usage = struct.unpack_from("<QQI", raw, pos + 24)
            require(base <= memory.LIMIT - length, "overflowing memory allocation HOB")
            allocations.append((base, base + length, usage))
        elif kind == 4:
            require(size >= 24, "truncated GUID HOB")
            name = bytes(raw[pos+8:pos+24])
            if name in (OWNER, ENTRY):
                require(name not in private and size == (40 if name == OWNER else 32), "ambiguous GUID HOB")
                private[name] = raw[pos+24:pos+size]
        pos += size
    else:
        raise ValueError("missing PI end")
    require(set(private) == {OWNER, ENTRY}, "missing Madrid payload or entry HOB")
    start, stop = struct.unpack("<QQ", private[OWNER])
    tree, = struct.unpack("<Q", private[ENTRY])
    require(tree and not tree % 8 and start and not start % PAGE and 48 <= stop-start <= 256 << 20
            and stop <= memory.LIMIT - (PAGE-1), "HOB handoff bounds")
    limit = (stop + PAGE-1) & -PAGE
    overlaps = [(lo, hi, usage) for lo, hi, usage in allocations if lo < limit and start < hi]
    require(overlaps == [(start, limit, 0)], "dedicated reserved allocation HOB")
    return tree, start, stop, limit, count


def packed_table(payload):
    """The placement may include the final zero padding to a physical page."""
    require(48 <= len(payload) <= 256 << 20, "packed extent")
    _, logical, _, count = struct.unpack_from("<8sQII", payload)
    require(1 <= count <= 1024 and 24 + count*8 <= len(payload), "packed count")
    last, size = struct.unpack_from("<II", payload, 16 + count*8)
    end = (last + size + 7) & -8
    padded = (end + PAGE-1) & -PAGE
    require(end == len(payload) or (end < len(payload) == padded and not any(payload[end:])),
            "packed extent tail")
    return logical, chunk_table(payload[:end], logical)


def armvirt_memory(fdt, board):
    """The separate, fixed QEMU fixture. Never accepted by the Madrid capture CLI."""
    protected = memory.fdt_reservations(fdt)
    tree = read_tree(fdt, UPSTREAM)
    nodes, _ = index(tree)
    require("linux,dummy-virt" in tree.strings("compatible")
            and nodes["/memory@40000000"].cells("reg") == [0, 0x40000000, 0, 0x60000000]
            and nodes["/reserved-memory/test@62000000"].cells("reg") == [0, 0x62000000, 0, PAGE],
            "unexpected ArmVirt FDT")
    banks = [(0x40000000, 0xa0000000)]
    pending, resolved = memory.placements(tree, board, banks, protected)
    return banks, protected + memory.reserved(tree)[0] + memory.reserved(board)[0], pending, resolved


def audit(board, fdt, hobs, efi, stride, version, placement, payload, *, armvirt=False):
    tree, start, stop, limit, count = hob_list(hobs)
    require(placement == struct.pack("<QQ", start, stop) and stop-start == len(payload),
            "independent placement and payload length")
    require(40 <= len(fdt) <= 16 << 20, "handoff FDT size")
    tree_range = memory.bounds(tree, len(fdt))
    require(tree_range[1] <= start or limit <= tree, "FDT overlaps payload pages")
    banks, excluded, pending, leases = (armvirt_memory if armvirt else memory.hardware)(fdt, board)
    require(not pending and len(leases) == 12, "missing reservation resolution")
    rows = memory.descriptors(efi, stride, version)
    for lo, hi in ((start, limit), tree_range):
        require(any(b <= lo and hi <= e for b, e in banks)
                and not any(b < hi and lo < e for b, e in excluded), "excluded handoff range")
        require(any(r.start <= lo and hi <= r.end and (r.reserved if lo == start else r.tree_readable)
                    for r in rows), "inconsistent EFI handoff pages")
    require(all(any(r.reserved and r.start <= lo and hi <= r.end for r in rows)
                for lo, hi in leases.values()), "dynamic reservation coverage")
    nodes, _ = index(read_tree(fdt, UPSTREAM))
    require("/chosen" in nodes, "missing chosen node")
    props = nodes["/chosen"].properties
    lo, hi = (props.get("linux,initrd-" + key, b"") for key in ("start", "end"))
    require(len(lo) in (4, 8) and len(hi) == len(lo)
            and (int.from_bytes(lo, "big"), int.from_bytes(hi, "big")) == (start, stop),
            "FDT initrd bounds disagree with HOBs")
    logical, chunks = packed_table(payload)
    return {"scope": "ArmVirt" if armvirt else "Madrid input files", "hardware_tested": False,
            "loadable": False, "hobs": count, "descriptors": len(rows), "stride": stride, "version": version,
            "cells_bits": 8 * len(lo), "reserved_pages": (limit-start) // PAGE, "resolved_requests": len(leases),
            "packed_bytes": len(payload), "logical_bytes": logical, "chunks": chunks,
            "sha256": {k: sha256(v).hexdigest() for k, v in (("fdt", fdt), ("hobs", hobs), ("map", efi),
                                                             ("placement", placement), ("packed", payload))}}


def target(board, directory, stride, version, kernel):
    # Refuse incomplete sets. Only regular files are inputs, never device names or pointers.
    def read(name, mib):
        return memory.read_blob(directory / name, mib << 20)

    gpt = storage(directory, json.loads(read("media.json", 1)))
    fdt, efi = read("boot-fixed.dtb", 16), read("GetMemoryMap.bin", 4)
    result = audit(board, fdt, read("hobs.bin", 4), efi, stride, version,
                   read("placement.bin", 1), read("payload.packed", 256))
    window = memory.configured_window()
    live = memory.capture(board, fdt, efi, stride, version, window)
    require(live["eligible_descriptor_starts"], "no eligible DarwinBoot window")
    result.update(storage=gpt, memory=live, kernel=memory.measure_kernel(kernel, window),
                  allocation_verified=False, runtime_qualified=False)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="Single-boot evidence files from Madrid")
    parser.add_argument("--variant", choices=["madrid-16gb-1tb"], required=True)
    parser.add_argument("--stride", type=int, required=True)
    parser.add_argument("--version", type=int, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        data = compile_tree(DEVICE / "dts/madrid.dts", SOC, Path(tmp) / "board.dtb")
    print(json.dumps(target(read_tree(data, UPSTREAM), args.directory, args.stride, args.version, args.kernel),
                     indent=2))


if __name__ == "__main__":
    main()

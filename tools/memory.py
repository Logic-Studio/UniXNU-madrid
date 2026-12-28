"""Read-only audit of the contiguous Madrid DarwinBoot window. Never produces an address assignment."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import tempfile
import tomllib
from typing import NamedTuple

from check_board import DEVICE, SOC, UPSTREAM
from reservations import FAR, validate_far
from wiring import compile_tree, index, read_tree, require

sys.path.insert(0, str(UPSTREAM / "scripts"))
sys.path.insert(0, str(UPSTREAM / "kits/XnuPrelink"))
from unixnu.devicetree import registers

# DarwinBootPkg/Driver/DarwinBoot.c, contiguous AllocateWindow path only.
BASE = 0xfffffff007004000
BLOCK, DEFAULT = 32 << 20, 256 << 20
EFI_PAGE, CPU_PAGE = 4096, 16384
LIMIT = (1 << 64) - 1
RUNTIME = 1 << 63
# Do not count write-protected, read-protected or read-only regions as
# possible kernel staging space, even if the type is conventional memory.
PROTECTED = RUNTIME | 0x1000 | 0x2000 | 0x20000


def bounds(base, length):
    require(0 <= base < base + length <= LIMIT, "empty or overflowing physical range")
    return base, base + length


def candidate(start, kernel_va):
    require(0 <= kernel_va <= LIMIT and kernel_va % CPU_PAGE == 0, "Mach-O base alignment")
    return ((start + BLOCK - 1) & -BLOCK) + (kernel_va & (BLOCK - 1))


class Descriptor(NamedTuple):
    start: int
    end: int
    conventional: bool
    reserved: bool
    tree_readable: bool
    kind: int
    attributes: int


def descriptors(raw, stride, version):
    """AArch64 EFI_MEMORY_DESCRIPTOR v1. DescriptorSize can exceed sizeof the fixed prefix."""
    require(version == 1 and 40 <= stride <= 4096 and stride % 8 == 0
            and 0 < len(raw) <= 4 << 20 and len(raw) % stride == 0, "UEFI map dimensions")
    rows = []
    for offset in range(0, len(raw), stride):
        kind, base, _, pages, attributes = struct.unpack_from("<I4xQQQQ", raw, offset)
        require(base % EFI_PAGE == 0, "UEFI page alignment")
        lo, hi = bounds(base, pages * EFI_PAGE)
        readable = not attributes & (RUNTIME | 0x2000)
        rows.append(Descriptor(lo, hi, kind == 7 and not (attributes & PROTECTED),
                               readable and kind == 0, readable and kind in (0, 2, 4), kind, attributes))
    rows.sort()
    require(all(a[1] <= b[0] for a, b in zip(rows, rows[1:])), "overlapping UEFI descriptors")
    return rows


def fdt_reservations(data):
    """The FDT memory reservation block is independent of /reserved-memory."""
    require(len(data) >= 40, "FDT header")
    magic, total, structure, strings, offset, version = struct.unpack_from(">6I", data)
    require(magic == 0xd00dfeed and version == 17 and total == len(data)
            and 40 <= offset < min(structure, strings) <= total and not (offset & 7), "FDT reserve block")
    out = []
    while offset + 16 <= min(structure, strings):
        base, size = struct.unpack_from(">QQ", data, offset)
        if not base and not size:
            return out
        require(len(out) < 65536, "FDT reserve map limit")
        out.append(bounds(base, size))
        offset += 16
    raise ValueError("unterminated FDT memory reservations")


def region_name(node):
    return node.name.partition("@")[0].replace("_", "-")


def requests(board):
    """Derive constraints, never addresses, from the locked board DT."""
    parent, = [n for n in board.children if n.name == "reserved-memory"]
    result = {}
    for n in parent.children:
        if not n.enabled() or "size" not in n.properties or "reg" in n.properties:
            continue
        name = region_name(n)
        size = n.properties["size"]
        align = n.properties.get("alignment", EFI_PAGE.to_bytes(8, "big"))
        cells = n.properties["alloc-ranges"]
        require(len(size) == len(align) == 8 and len(cells) == 16 and name not in result,
                "invalid or ambiguous dynamic reservation")
        count = int.from_bytes(size, "big")
        alignment = int.from_bytes(align, "big")
        start, limit = bounds(*struct.unpack(">QQ", cells))
        require(count and not count % EFI_PAGE and EFI_PAGE <= alignment <= (1 << 32)
                and not alignment & (alignment - 1) and count <= limit - start, "dynamic reservation geometry")
        result[name] = (count, alignment, start, limit)
    return result


def placements(tree, board, banks, protected=()):
    pending = requests(board)
    parent, = [n for n in tree.children if n.name == "reserved-memory"]
    fixed, _ = reserved(board)
    resolved, others = {}, list(protected)
    seen = set()
    for n in parent.children:
        if n.properties.get("status") == b"disabled\0":
            continue
        name = region_name(n)
        if name in pending:
            require(n.properties.get("status") in (None, b"okay\0", b"ok\0"), "dynamic status " + name)
            require(name not in seen, "duplicate dynamic reservation " + name)
            seen.add(name)
            if "reg" not in n.properties:
                continue
            size, alignment, low, end = pending[name]
            regs = registers(n)
            require(len(regs) == 1, "dynamic reservation range count " + name)
            start, length = regs[0]
            require(start and not start % alignment and length == size and low <= start <= end-size and
                    any(lo <= start and start+size <= hi for lo, hi in banks), "dynamic placement " + name)
            resolved[name] = (start, start+size)
        elif "reg" in n.properties:
            others.extend(bounds(*r) for r in registers(n))
    for lo, hi in resolved.values():
        require(not any(lo < b and a < hi for a, b in fixed + others),
                "overlapping dynamic placement")
        others.append((lo, hi))
    _, dynamic = reserved(tree)
    # Missing and disabled requests remain unresolved even without a size property.
    return sorted((set(pending) - seen) | dynamic), resolved


def outstanding(tree, board, banks, protected=()):
    return placements(tree, board, banks, protected)[0]


def reserved(tree):
    parent, = [n for n in tree.children if n.name == "reserved-memory"]
    require(parent.cells("#address-cells") == [2] and parent.cells("#size-cells") == [2]
            and parent.properties.get("ranges") == b"", "unsupported reservation format")
    fixed, dynamic = [], set()
    for child in parent.children:
        if child.properties.get("status") == b"disabled\0":
            continue
        if child.name == FAR:
            validate_far(tree, child)
        elif "reg" in child.properties:
            values = registers(child)
            require(values, "empty physical reservation")
            fixed.extend(bounds(base, size) for base, size in values)
        elif "size" in child.properties:
            size = child.cells("size")
            require(len(size) == 2 and any(size), "dynamic reservation size")
            dynamic.add(region_name(child))
        else:
            raise ValueError("unknown reservation without bounds " + child.name)
    return fixed, dynamic


def mailbox_conflict(board):
    """Record the incompatible fixed upstream handoff. This is never a proposed load address."""
    path = "/reserved-memory/adspslpi-region@a1400000"
    nodes, _ = index(board)
    node = nodes.get(path)
    require(node and node.enabled() and node.properties.get("no-map") == b"", "missing ADSP/SLPI no-map")
    (base, size), = registers(node)
    lo, hi = bounds(base, size)
    page = 0xa70ff000
    require((lo, hi) == (0xa1400000, 0xa7300000) and lo <= page < page + EFI_PAGE <= hi,
            "reassess the upstream RAM disk location against this board")
    return {"address": hex(page), "bytes": EFI_PAGE, "node": path, "start": hex(lo),
            "end_exclusive": hex(hi), "no_map": True}


def hardware(data, board):
    protected = fdt_reservations(data)
    tree = read_tree(data, UPSTREAM)
    nodes, _ = index(tree)
    require(tree.cells("#address-cells") == tree.cells("#size-cells") == [2]
            and tree.cells("qcom,msm-id") == [0x2c3, 0x20000]
            and "qcom,art" in tree.strings("compatible"), "SM8975 Art v2")
    for prop in ("qcom,board-id", "xiaomi,miboard-id"):
        if prop in tree.properties and any(tree.cells(prop)):
            require(tree.cells(prop) == board.cells(prop), prop)
    for model, fw in (("goodix,gt9926", "goodix9926_firmware_madrid"),
                      ("goodix,gt9615", "goodix_firmware_madrid_csot")):
        matches = [n for n in nodes.values() if model in n.strings("compatible")]
        require(len(matches) == 1 and matches[0].strings("goodix,firmware-name") == [fw], "Madrid endpoint")
    banks = []
    for node in tree.children:
        if (node.properties.get("status") in (None, b"okay\0", b"ok\0")
                and node.properties.get("device_type") == b"memory\0"):
            ranges = registers(node)
            require(ranges and all(length > 0 for _, length in ranges), "placeholder DRAM bank")
            banks.extend(bounds(base, size) for base, size in ranges)
    banks.sort()
    require(banks and all(a[1] <= b[0] for a, b in zip(banks, banks[1:])), "missing or overlapping DRAM")
    fixed, _ = reserved(tree)
    baseline, _ = reserved(board)
    # A reservation in either source excludes the region, even if omitted in the other.
    pending, resolved = placements(tree, board, banks, protected)
    return banks, sorted(set(protected + fixed + baseline)), pending, resolved


def window_starts(rows, kernel_va, window, *, loader=False):
    """AllocateWindow considers every conventional descriptor, including retries after allocation failure."""
    require(DEFAULT <= window <= 16 << 30 and not (window % (2 << 20)), "unsupported DarwinBoot window")
    high, last_lo = 0, None
    candidates = set()
    for row in reversed(rows):
        lo, hi = row.start, row.end
        if not (row.kind == 7 if loader else row.conventional):
            last_lo = None
            continue
        if hi != last_lo:
            high = hi
        last_lo = lo
        start = candidate(lo, kernel_va)
        end = start + window
        if end <= high:
            candidates.add(start)
    return candidates


def safe_starts(rows, banks, fixed, kernel_va, window):
    return {start for start in window_starts(rows, kernel_va, window)
            if any(b <= start and start+window <= e for b, e in banks)
            and not any(start < e and start+window > b for b, e in fixed)}


def windows(rows, banks, fixed, kernel_va, window):
    return len(safe_starts(rows, banks, fixed, kernel_va, window))


def read_blob(path, limit):
    require(path.is_file() and 0 < path.stat().st_size <= limit, "input size")
    return path.read_bytes()


def measure_kernel(path, window):
    from kc_image import Image
    raw = read_blob(path, 512 << 20)
    magic, cpu, subtype, kind = struct.unpack_from("<4I", raw)
    require((magic, cpu, subtype & 0xffffff) == (0xfeedfacf, 0x100000c, 2) and kind in (2, 12),
            "expected arm64e Mach-O")
    image = Image(raw)
    live = [s for s in image.segments if s["size"]]
    require(live and image.base == min(s["va"] for s in live) == BASE
            and all(s["va"] % CPU_PAGE == 0 and s["fileoff"] + s["filesize"] <= len(raw)
                    for s in live), "kernel window segments")
    span = max(s["va"] + s["size"] for s in live) - image.base
    require(span <= window - BLOCK, "kernel alone exceeds DarwinBoot limit")
    return {"sha256": sha256(raw).hexdigest(), "file_bytes": len(raw), "mapped_span": span,
            "remaining_before_other_inputs": window - BLOCK - span, "kind": kind}


def reference(board, kernel_va, window):
    # This is a static UEFI template in the OTA. Do not pass any region to
    # windows() or treat it as an EfiConventionalMemory descriptor.
    record = json.loads((DEVICE / "evidence/firmware.json").read_bytes())["uefi"]
    require(record["usable_dram_verified"] is False, "expected UEFI reference")
    entries = {name: bounds(int(row["base"], 16), row["bytes"])
               for name, row in record["reference_only"].items()}
    fixed, dynamic = reserved(board)
    require(entries["SMEM"] in fixed and entries["Display_Reserved"] in fixed, "shared reservations")
    lo, hi = entries["Kernel"]
    start = candidate(lo, kernel_va)
    end = start + window
    others = [name for name, (a, b) in entries.items() if name != "Kernel" and a < end and b > start]
    return {"fixed_reservations": len(fixed), "dynamic_requests": len(dynamic),
            "fixed_mailbox_conflict": mailbox_conflict(board),
            "template_kernel_bytes": hi-lo, "alignment_cost_bytes": start-lo,
            "shortfall_if_isolated": max(0, end-hi), "would_overlap": sorted(others)}


def configured_window():
    # Stay on AllocateWindow. AllocateSpan has different exclusions and head requirements.
    from unixnu.devicetree import memory_size
    board = tomllib.loads((DEVICE / "board.toml").read_text("utf8"))
    profile = DEVICE / "os-profiles" / board["board"]["os_profile"] / "profile.toml"
    os = tomllib.loads(profile.read_text("utf8"))
    options = {**os["payload"].get("adt", {}), **board["payload"]["adt"]}
    require(not options.get("owned_memory_excluded_ranges") and "owned_memory_floor" not in options,
            "span allocation outside this audit")
    value = memory_size(options)
    return struct.unpack("<Q", value[0][1])[0] if value else DEFAULT


def trial_size(kernel, volume):
    """Use just the measured footprint of the isolated transport, never its bank or ADT as board data."""
    import darwin_loader
    from verify_outputs import verify_volume
    require(kernel["kind"] in (2, 12), "kernel type for replay")
    verify_volume(volume, kernel["file_bytes"], kernel["sha256"], kernel["kind"] == 12)
    loader = volume["loader"]
    require(loader["span"] == kernel["mapped_span"], "window replay kernel size")
    return darwin_loader.span_bytes(loader["used"], volume["adt_bytes"])


def capture(board, fdt, efi, stride, version, window, *, compare=None):
    banks, fixed, dynamic, resolved = hardware(fdt, board)
    rows = descriptors(efi, stride, version)
    valid = safe_starts(rows, banks, fixed, BASE, window)
    attempted = window_starts(rows, BASE, window, loader=True)
    unsafe = attempted - valid
    uncovered = sorted(name for name, (lo, hi) in resolved.items()
                       if not any(r.reserved and r.start <= lo and hi <= r.end for r in rows))
    # A safe alternative cannot prevent a different first choice or fallback
    # by the unmodified loader. No target is safe to recommend in that case.
    eligible = len(valid) if len(banks) == 1 and not dynamic and not uncovered and not unsafe else 0
    report = {"fdt_sha256": sha256(fdt).hexdigest(), "map_sha256": sha256(efi).hexdigest(),
              "descriptor_version": version, "descriptor_stride": stride, "descriptors": len(rows),
              "dram_banks": len(banks), "contiguous_adt_geometry": len(banks) == 1,
              "fixed_exclusions": len(fixed), "unresolved_dynamic_requests": dynamic,
              "resolved_dynamic_requests": len(resolved), "missing_reserved_descriptors": uncovered,
              "loader_descriptor_starts": len(attempted), "unsafe_descriptor_starts": len(unsafe),
              "possible_descriptor_starts": len(valid), "eligible_descriptor_starts": eligible}
    if compare is not None:
        import darwin_loader
        require(window == DEFAULT, "review span comparison for a different window")
        with darwin_loader.parser() as lib:
            cases = {name: darwin_loader.replay_span(lib, rows, banks, fixed, compare, auto=auto)
                     for name, auto in (("automatic", True), ("configured", False))}
        report["span_trial"] = dict(cases, enabled_on_board=False, slots=64, estimated_used_bytes=compare,
                                    memory_window_sha256=darwin_loader.MEMORY_WINDOW)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, help="Source XNU or private strict fileset for span measurement")
    parser.add_argument("--fdt", type=Path, help="Boot-fixed Madrid FDT with real memory nodes")
    parser.add_argument("--map", type=Path, help="Raw GetMemoryMap descriptor array, same boot as --fdt")
    parser.add_argument("--stride", type=int, help="Returned DescriptorSize, in bytes")
    parser.add_argument("--version", type=int, help="Returned DescriptorVersion")
    parser.add_argument("--compare-span", type=Path, metavar="VOLUME_JSON",
                        help="Compare first span choices on the same EFI map using the matching volume report")
    args = parser.parse_args()
    fields = [args.fdt, args.map, args.stride, args.version]
    live = any(x is not None for x in fields) or args.compare_span is not None
    if live and (None in fields or not args.kernel):
        parser.error("supply --kernel, --fdt, --map, --stride and --version together for a capture")
    window = configured_window()
    with tempfile.TemporaryDirectory() as tmp:
        data = compile_tree(DEVICE / "dts/madrid.dts", SOC, Path(tmp) / "madrid.dtb")
    board = read_tree(data, UPSTREAM)
    out = {"kernel_va": hex(BASE), "window_bytes": window, "alignment": BLOCK,
           "reference_only": reference(board, BASE, window), "kernel": None, "capture": None,
           "allocation_verified": False, "hardware_tested": False}
    if args.kernel:
        out["kernel"] = measure_kernel(args.kernel, window)
    if live:
        trial = None
        if args.compare_span:
            trial = trial_size(out["kernel"], json.loads(read_blob(args.compare_span, 1 << 20)))
        out["capture"] = capture(board, read_blob(args.fdt, 16 << 20), read_blob(args.map, 4 << 20),
                                 args.stride, args.version, window, compare=trial)
    print(json.dumps(out, indent=2))
    if live and not out["capture"]["eligible_descriptor_starts"]:
        sys.exit("No eligible contiguous window with complete EFI reservation coverage")


if __name__ == "__main__":
    main()

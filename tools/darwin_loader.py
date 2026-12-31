"""Run the pinned DarwinBoot parsers on in-memory inputs without loading the guest."""
from contextlib import contextmanager
import ctypes
from hashlib import sha256
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from check_board import DEVICE, UPSTREAM
from wiring import require

DRIVER = "drivers/DarwinBoot/DarwinBootPkg/Driver"
PIN = "c69b5d21d7e0d837b1a74bd9c22ac71d473d4edf66b2e2cdb28a7784dc5a8ceb"
WINDOW = "da8adaa7b22d06d8957f8fce0d9fd09d76b2705a5a3066a1165c557debf1c8c6"
MEMORY_WINDOW = "ec76d4de41f54b351142d399372cf916c1585301ae9d36e980f7de22c78cc01a"
PAGE = 16384


def routines(tree):
    """Use the same source boundaries as DarwinBoot's Test/test-kernel-parser.py."""
    directory = tree / DRIVER
    source = (directory / "DarwinBoot.c").read_text("utf8")
    header = (directory / "WindowSize.h").read_text("utf8")
    window = (directory / "MemoryWindow.h").read_text("utf8")
    inputs = (directory / "LoaderInputs.h").read_text("utf8")
    require(sha256(source.encode()).hexdigest() == PIN and sha256(header.encode()).hexdigest() == WINDOW
            and sha256(window.encode()).hexdigest() == MEMORY_WINDOW,
            "DarwinBoot parser revision")
    definitions = []
    for key, n in (("COUNT", 2), ("RECORD_SIZE", 32)):
        line, = re.findall(r"^#define DARWIN_INPUT_" + key + r"[ \t]+[0-9]+$", inputs, re.MULTILINE)
        require(int(line.split()[-1]) == n, "DarwinBoot input size")
        definitions.append(line)
    describe = source.index("STATIC\nBOOLEAN\nDescribeWindow (")
    return "\n".join([header, window, source[describe:source.index("\n}", describe)+2],
                      *definitions, source[source.index("#define WINDOW_SIZE "):source.index("STATIC EFI_HANDLE")],
                      source[source.index("STATIC\nEFI_STATUS\nParseKernelHeader"):source.index("STATIC\nEFI_STATUS\nGetMap")],
                      source[source.index("STATIC\nVOID\nPlaceImage"):source.index("STATIC\nBOOLEAN\nFindOutsideTable")]])


def compile_library(tree, out):
    (out / "MadridLoader.inc").write_text(routines(tree), encoding="utf8")
    source = DEVICE / "tests/loader.c"
    flags = ["-std=c11", "-O1", "-Wall", "-Wextra", "-Werror", "-I", out]
    if sys.platform == "win32":
        dll, obj = out / "loader.dll", out / "loader.obj"
        subprocess.run(["clang", "--target=x86_64-pc-windows-msvc", "-ffreestanding", "-fno-stack-protector",
                        "-fno-inline", *flags, "-c", source, "-o", obj], check=True)
        subprocess.run(["ld.lld.exe", "-flavor", "link", "/dll", "/noentry", "/nodefaultlib",
                        "/export:madrid_parse_kernel", "/export:madrid_parse_volume", "/export:madrid_span",
                        "/export:madrid_parse_tree",
                        f"/out:{dll}", obj], check=True)
    else:
        dll = out / "loader.so"
        subprocess.run(["clang", "-dynamiclib" if sys.platform == "darwin" else "-shared", "-fPIC",
                        *flags, source, "-o", dll], check=True)
    return dll


@contextmanager
def parser(tree=UPSTREAM):
    with tempfile.TemporaryDirectory(prefix="madrid-darwin-") as tmp:
        lib = ctypes.CDLL(str(compile_library(tree, Path(tmp))))
        try:
            for name, count in (("madrid_parse_kernel", 1), ("madrid_parse_volume", 3)):
                fn = getattr(lib, name)
                fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t] * count + [ctypes.POINTER(ctypes.c_uint64)]
                fn.restype = ctypes.c_int
            lib.madrid_span.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t,
                                        ctypes.POINTER(ctypes.c_uint64), ctypes.c_void_p]
            lib.madrid_span.restype = ctypes.c_int
            lib.madrid_parse_tree.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            lib.madrid_parse_tree.restype = ctypes.c_int
            yield lib
        finally:
            if sys.platform == "win32":
                import _ctypes
                _ctypes.FreeLibrary(lib._handle)


def kernel(lib, raw):
    fields = (ctypes.c_uint64 * 4)()
    status = lib.madrid_parse_kernel(raw, len(raw), fields)
    require(status == 0, "DarwinBoot ParseKernel")
    base, end, entry, count = fields
    return dict(base=base, span=end-base, entry_offset=entry-base, mappings=count)


def bank_geometry(base, size, window, kernel_va):
    """Model the first aligned start in a single synthetic free descriptor."""
    from memory import bounds, candidate
    _, end = bounds(base, size)
    start = candidate(base, kernel_va)
    require(base <= start and start+window <= end, "aligned window exceeds test DRAM")
    return dict(bank_bytes=size, alignment_bytes=start-base, bank_tail_bytes=end-start-window)


def span_bytes(used, tree_size):
    """Extra space for one 36-byte property header and 64 initially empty ranges."""
    require(type(used) is int and 0 < used <= 224 << 20 and used % PAGE == 0
            and type(tree_size) is int and 0 < tree_size < used, "span transport size")
    return used + ((tree_size+36+64*16+PAGE-1) & -PAGE) - ((tree_size+PAGE-1) & -PAGE)


def replay_span(lib, rows, banks, fixed, used, *, auto=True, floor=0):
    """Replay the first AllocateSpan choice on one immutable map. Never allocate a page."""
    from memory import BASE, BLOCK, DEFAULT, EFI_PAGE, LIMIT, PROTECTED
    require(sys.byteorder == "little" and 0 < len(rows) <= 2048
            and type(floor) is int and 0 <= floor <= LIMIT and not floor % (2 << 20)
            and type(used) is int and 0 < used <= DEFAULT-BLOCK and used % PAGE == 0
            and type(auto) is bool, "span replay dimensions")
    # Repack only the validated v1 prefix. PhysicalStart fields are integers,
    # never pointers. Sorting bounds the number of rescans for adjacent pages.
    raw = bytearray()
    end = 0
    for r in rows:
        require(end <= r.start < r.end <= LIMIT and (r.start | r.end) % EFI_PAGE == 0,
                "invalid replay descriptor")
        end = r.end
        raw += struct.pack("<I4xQQQQ", r.kind, r.start, 0, (end-r.start)//EFI_PAGE, r.attributes)
    fields = (ctypes.c_uint64 * 6)(BASE, used, DEFAULT, floor, int(auto), 0)
    table = ctypes.create_string_buffer(b"\x55" * 1024, 1024)
    status = lib.madrid_span(bytes(raw), len(raw), 40, fields, table)
    require(status == 0, f"DarwinBoot memory map status {status}")
    size, head, pa, before, actual, count = fields
    expected_head = (used + max(size//64, BLOCK) + PAGE-1) & -PAGE
    require(head == expected_head and DEFAULT <= size <= 16 << 30 and size % (2 << 20) == 0
            and (auto or size == DEFAULT), "unexpected replay geometry")
    result = dict(window_bytes=size, head_bytes=head, first_choice_found=bool(pa),
                  allocated=False, hardware_tested=False)
    if not pa:
        require(not any((before, actual, count)), "inconsistent empty replay")
        return result
    limit = pa+size
    require(floor <= pa < pa+head <= limit <= LIMIT and pa % BLOCK == BASE % BLOCK
            and 0 <= count <= 64 and not any(table.raw[count*16:]), "replay window or table")
    visible = [(max(r.start, pa), min(r.end, limit)) for r in rows
               if r.kind in (1, 2, 7) and pa < r.end and r.start < limit]
    require(sum(b-a for a, b in visible) == before, "unexpected usable bytes")
    # Reconstruct the complement twice. First check every EFI byte that
    # DarwinBoot would expose. Then account for XNU's larger page size.
    cursor = rounded = pa
    raw_free = free = 0
    runs = []
    for base, length in struct.iter_unpack("<QQ", table.raw[:count*16]):
        require(max(cursor, pa+head) <= base < base+length <= limit and
                (base | length) % EFI_PAGE == 0, "bad replay exclusion")
        runs.append((cursor, base))
        raw_free += base-cursor
        free += max(0, (base & -PAGE)-rounded)
        cursor = base+length
        rounded = (cursor+PAGE-1) & -PAGE
    runs.append((cursor, limit))
    raw_free += limit-cursor
    free += limit-rounded
    require(head <= free <= raw_free == actual <= before <= size and
            all(sum(max(0, min(b, hi)-max(a, lo)) for a, b in visible) == hi-lo for lo, hi in runs),
            "map hole or reserved bytes exposed")
    def intersects(low, high):
        return any(a < b and a < high and low < b for a, b in runs)
    # The upstream type-only scan does not know about Madrid reservations
    # or protected EFI attributes. Never promote its first choice to a grant.
    return dict(result, exclusions=count, excluded_bytes=size-actual, merged_bytes=before-actual,
                withheld_16k_bytes=size-free, usable_after_head=free-head,
                inside_dram=any(lo <= pa and limit <= hi for lo, hi in banks),
                reserved_overlap=any(intersects(lo, hi) for lo, hi in fixed),
                protected_overlap=any(r.attributes & PROTECTED and intersects(r.start, r.end) for r in rows))


def volume(lib, image, adt, bundle):
    from adt import adt_nodes
    meta = kernel(lib, image)
    from kc_image import Image
    parsed = Image(image)
    segments = [s for s in parsed.segments if s["size"]]
    entry, = [struct.unpack_from("<Q", image, offset+272)[0]
              for command, offset, length in parsed.commands if command == 5 and length == 288]
    require(meta == dict(base=parsed.base, entry_offset=entry-parsed.base, mappings=len(segments),
                         span=max(s["va"]+s["size"] for s in segments)-parsed.base),
            "DarwinBoot and XnuPrelink disagree")
    fields = (ctypes.c_uint64 * 6)()
    status = lib.madrid_parse_volume(image, len(image), adt, len(adt), bundle, len(bundle), fields)
    require(status == 0, f"DarwinBoot transport status {status}")
    window, args, tree, trust, used, slot = fields
    require(adt[slot:slot+16] == bytes(16), "DarwinBoot trust placeholder")
    chosen = adt_nodes(adt)["/device-tree/chosen"]
    base, size = (struct.unpack("<Q", chosen["dram-"+k])[0] for k in ("base", "size"))
    require(base == 1 << 36, "isolated fixture address")
    geometry = bank_geometry(base, size, window, meta["base"])
    result = dict(**meta, **geometry, parser_sha256=PIN, window=window, args_offset=args, adt_offset=tree, trust_offset=trust,
                  used=used, remaining=window-(32 << 20)-used, executed=False)
    validate(result, len(adt), len(bundle))
    return result


def validate(result, tree_size, trust_size):
    def page(size):
        return (size + PAGE-1) & -PAGE
    span, entry = result["span"], result["entry_offset"]
    require(result["parser_sha256"] == PIN and result["executed"] is False and result["mappings"] == 10
            and result["base"] == 0xfffffff007004000 and span % PAGE == 0 and 0 < entry < span and entry % 4 == 0,
            "DarwinBoot mapping evidence")
    args = page(span)
    tree = args + PAGE
    trust = tree + page(tree_size)
    used = trust + page(trust_size)
    require(result["window"] == 256 << 20 and result["args_offset"] == args and result["adt_offset"] == tree
            and result["trust_offset"] == trust and result["used"] == used
            and result["remaining"] == (224 << 20)-used >= 0, "DarwinBoot placement evidence")
    geometry = bank_geometry(1 << 36, 288 << 20, result["window"], result["base"])
    require(all(result[k] == v for k, v in geometry.items()), "aligned test bank evidence")

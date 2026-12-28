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
PAGE = 16384


def routines(tree):
    """Use the same source boundaries as DarwinBoot's Test/test-kernel-parser.py."""
    directory = tree / DRIVER
    source = (directory / "DarwinBoot.c").read_text("utf8")
    header = (directory / "WindowSize.h").read_text("utf8")
    inputs = (directory / "LoaderInputs.h").read_text("utf8")
    require(sha256(source.encode()).hexdigest() == PIN and sha256(header.encode()).hexdigest() == WINDOW,
            "DarwinBoot parser revision")
    definitions = []
    for key, n in (("COUNT", 2), ("RECORD_SIZE", 32)):
        line, = re.findall(r"^#define DARWIN_INPUT_" + key + r"[ \t]+[0-9]+$", inputs, re.MULTILINE)
        require(int(line.split()[-1]) == n, "DarwinBoot input size")
        definitions.append(line)
    return "\n".join([header, *definitions, source[source.index("#define WINDOW_SIZE "):source.index("STATIC EFI_HANDLE")],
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
                        "/export:madrid_parse_kernel", "/export:madrid_parse_volume", f"/out:{dll}", obj], check=True)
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

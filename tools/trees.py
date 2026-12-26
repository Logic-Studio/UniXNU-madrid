"""Decode and overlay the original Madrid DTs locally, without a target device."""
import argparse
import ctypes
from ctypes.util import find_library
from pathlib import Path
import struct
import subprocess

from extract import check, extract

FDT = b"\xd0\x0d\xfe\xed"


def split_vendor(blob):
    magic, version, page, _, _, size = struct.unpack_from("<8s5I", blob)
    header, length = struct.unpack_from("<II", blob, 2096)
    check((magic, version, page, header) == (b"VNDRBOOT", 4, 4096, 2128), "bad vendor header")
    pos = page + (size + page - 1) // page * page
    end = pos + length
    check(end <= len(blob), "short DTB region")
    while pos < end:
        magic, n = struct.unpack_from(">4sI", blob, pos)
        check(magic == FDT and 40 <= n <= end - pos, "bad base DTB")
        yield blob[pos:pos + n]
        pos += n


def overlay(blob):
    magic, total, header, stride, count, offset, page, version = struct.unpack_from(">8I", blob)
    check((magic, header, stride, count, offset, page, version) ==
          (0xd7b7ab1e, 32, 32, 1, 32, 4096, 0), "bad DT table")
    length, start, *ids = struct.unpack_from(">8I", blob, offset)
    check(start == 64 and start + length == total <= len(blob) and not any(ids),
          "unexpected DT table entry")
    check(struct.unpack_from(">4sI", blob, start) == (FDT, length), "bad overlay")
    return blob[start:total]


def embedded(blob):
    """Candidate FDTs in ELF images. Do not infer the firmware selection."""
    pos = 0
    while (pos := blob.find(FDT, pos)) >= 0:
        length, = struct.unpack_from(">I", blob, pos + 4)
        check(40 <= length <= len(blob) - pos, "invalid embedded FDT")
        yield blob[pos:pos + length]
        pos += length


def merge(lib, base, extra):
    # Always give libfdt writable scratch buffers. Applying destroys the overlay.
    dest = ctypes.create_string_buffer(4 << 20)
    addon = ctypes.create_string_buffer(extra)
    for func, args in [(lib.fdt_open_into, (base, dest, len(dest))),
                       (lib.fdt_overlay_apply, (dest, addon)), (lib.fdt_pack, (dest,))]:
        rc = func(*args)
        check(rc == 0, f"{func.__name__} returned {rc}")
    length, = struct.unpack_from(">I", dest, 4)
    return dest.raw[:length]


def load_libfdt(library):
    lib = ctypes.CDLL(library)
    lib.fdt_open_into.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int]
    lib.fdt_overlay_apply.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    lib.fdt_pack.argtypes = [ctypes.c_void_p]

    return lib


def decode(root, dtc, library):
    lib = load_libfdt(library)

    def save(name, data):
        path = root / (name + ".dtb")
        with path.open("xb") as stream:
            stream.write(data)
        subprocess.run([dtc, "-q", "-I", "dtb", "-O", "dts", "-o",
                        path.with_suffix(".dts"), path], check=True)

    bases = list(split_vendor((root / "vendor_boot.img").read_bytes()))
    check(len(bases) == 4, "expected four bases")
    extra = overlay((root / "dtbo.img").read_bytes())
    save("dtbo-0", extra)
    for i, base in enumerate(bases):
        save(f"vendor_boot-{i}", base)
        save(f"merged-{i}", merge(lib, base, extra))
    for name in ("uefi_dtb", "cpucp_dtb", "xbl_config"):
        for i, tree in enumerate(embedded((root / (name + ".img")).read_bytes())):
            save(f"{name}-{i}", tree)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ota", type=Path)
    parser.add_argument("--ranges", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--dtc", default="dtc")
    parser.add_argument("--libfdt", default=find_library("fdt"))
    args = parser.parse_args()
    if not args.libfdt:
        parser.error("specify the path to libfdt with --libfdt")
    extract(args.ota, args.out, args.ranges)
    decode(args.out, args.dtc, args.libfdt)

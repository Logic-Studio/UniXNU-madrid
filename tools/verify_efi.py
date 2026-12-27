"""Check the PE32+ AArch64 EFI driver envelope before publishing it."""
import argparse
import hashlib
from pathlib import Path
import struct

from wiring import require


def inspect(data, *, application=False):
    require(len(data) > 0x40 and data[:2] == b"MZ", "DOS header")
    start, = struct.unpack_from("<I", data, 60)
    require(start + 24 <= len(data) and data[start:start+4] == b"PE\0\0", "PE header")
    machine, count, _, _, _, size, flags = struct.unpack_from("<HHIIIHH", data, start + 4)
    require(machine == 0xaa64 and count and flags & 2, "AArch64 executable")
    header = start + 24
    sections = header + size
    require(size >= 112 and sections + 40 * count <= len(data), "PE bounds")
    magic, = struct.unpack_from("<H", data, header)
    entry, = struct.unpack_from("<I", data, header + 16)
    subsystem, = struct.unpack_from("<H", data, header + 68)
    require(magic == 0x20b and subsystem == (10 if application else 11) and entry, "EFI subsystem or entry")
    code = 0
    for i in range(count):
        at = sections + 40 * i
        virtual_size, address, raw, offset = struct.unpack_from("<4I", data, at + 8)
        attributes, = struct.unpack_from("<I", data, at + 36)
        require(not raw or offset + raw <= len(data), "truncated EFI section")
        if address <= entry < address + min(virtual_size, raw) and attributes & 0x20000000:
            code += 1
    require(code == 1, "entry point outside executable section")
    return hashlib.sha256(data).hexdigest()


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--application", action="store_true")
    cli.add_argument("driver", type=Path)
    args = cli.parse_args()
    print(inspect(args.driver.read_bytes(), application=args.application), args.driver.name)

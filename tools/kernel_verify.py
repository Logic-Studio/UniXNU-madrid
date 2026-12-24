"""Inspect the native-only Madrid output before publishing it."""
import hashlib
import json
from pathlib import Path
import struct
import sys


def verify(work, config):
    mode = {f"madrid_ios{os}{suffix}_defconfig": value
            for os in (26, 27) for suffix, value in (("", "1"), ("_4k", "0"))}[config]
    record = json.loads((work / "kernel/kernel.json").read_text())
    src = Path(record["native"])
    if (src.parent / ".page-size-mode").read_text().strip() != mode:
        raise ValueError("wrong XNU page mode")
    data = (work / "kernel/kernel.macho").read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    if (record["mode"] != "native-only" or record["boot_verified"] is not False
            or record["kernelcache_kexts_added"] is not False or not record["prelink_skipped"]
            or record["candidate_bytes"] != len(data) or record["candidate_sha256"] != sha
            or record["native_sha256"] != sha or src.read_bytes() != data):
        raise ValueError("native staging mismatch")
    magic, cpu, subtype, kind, count, size = struct.unpack_from("<6I", data)
    if (magic, cpu, subtype & 255, kind) != (0xfeedfacf, 0x100000c, 2, 2) or 32 + size > len(data):
        raise ValueError("expected ARM64 MH_EXECUTE")
    offset = 32
    executable = []
    commands = set()
    pc = None
    for _ in range(count):
        cmd, length = struct.unpack_from("<II", data, offset)
        if length < 8 or length % 8 or offset + length > 32 + size:
            raise ValueError("invalid load command")
        if cmd == 0x80000034:
            start, n = struct.unpack_from("<II", data, offset + 8)
            if n < 28 or start + n > len(data) or struct.unpack_from("<I", data, start + 16)[0]:
                raise ValueError("invalid or externally bound chained fixups")
        commands.add(cmd)
        if cmd == 0x19 and length >= 72:  # LC_SEGMENT_64
            va, vmsize, start, n, _, prot = struct.unpack_from("<4QII", data, offset + 24)
            if start + n > len(data):
                raise ValueError("truncated segment")
            if prot & 4:
                executable.append((va, va + min(n, vmsize)))
        if cmd == 5 and length >= 288:  # LC_UNIXTHREAD, ARM_THREAD_STATE64
            if struct.unpack_from("<II", data, offset + 8) == (6, 68):
                pc, = struct.unpack_from("<Q", data, offset + 16 + 32 * 8)
        offset += length
    if not {0x1e, 0x80000034} <= commands:
        raise ValueError("missing LC_SEGMENT_SPLIT_INFO or LC_DYLD_CHAINED_FIXUPS")
    if offset != 32 + size or pc is None or not any(a <= pc < b for a, b in executable):
        raise ValueError("missing or unmapped executable entry")
    print(config, "CPU subtype", hex(subtype), "PC", hex(pc), len(data), "bytes", sha)


if __name__ == "__main__":
    verify(Path(sys.argv[1]), sys.argv[2])

"""Bounded inventory of the Madrid Gen8 firmware candidates. Never upload or execute blobs."""
from pathlib import Path
import struct
from wiring import require

# Structural reference only: kgsl_gmu_core.h and adreno_gen8_gmu.c in
# OnePlusOSS/android_kernel_modules_and_devicetree_oneplus_sm8850 at
# 4c03af1d6d462b9573a7a9f85b983c6bae49497a. All values come from Madrid.
CANDIDATES = ("vendor/firmware/gen81100_aqe.fw", "vendor/firmware/gen81100_sqe.fw",
              "vendor/firmware/gen81100_gmu.bin", "odm/firmware/gen81100_zap.mbn",
              "vendor/firmware/gen81400_gmu.bin")
DATA = 0xefbeadde


def gmu(blob):
    """A one-byte then two-byte capability record make most headers unaligned."""
    cursor = 0
    versions, capabilities, allocations, blocks = [], [], [], []

    def region(rows, address, length):
        require(length > 0 and not (address | length) & 3 and address + length <= 1 << 32,
                "GMU word range")
        require(all(address + length <= prev["address"] or address >= prev["address"] + prev["bytes"]
                    for prev in rows), "GMU overlapping ranges")

    for i in range(23):
        require(len(blob) - cursor >= 16, "GMU short header")
        addr, size, kind, value = struct.unpack_from("<4I", blob, cursor)
        cursor += 16
        require(size <= len(blob) - cursor, "GMU payload beyond end")
        if i < 5:
            require((addr, size, kind) == (0, 0, 2 + i), "GMU version sequence")
            versions.append(value)
        elif i < 7:
            require((addr, size, kind, value) == (0, i - 4, i - 3, 0), "GMU capability framing")
            capabilities.append({"type": kind, "offset": cursor, "bytes": size})
        elif i < 19:
            require(size == 0 and kind == (1 if i < 16 else 7), "GMU allocation framing")
            region(allocations, addr, value)
            allocations.append({"address": addr, "bytes": value, "persistent": kind == 7})
        else:
            require(kind == value == DATA, "GMU data framing")
            region(blocks, addr, size)
            owner = next((j for j, span in enumerate(allocations) if span["address"] <= addr
                          and addr + size <= span["address"] + span["bytes"]), None)
            blocks.append({"address": addr, "offset": cursor, "bytes": size, "allocation": owner})
        cursor += size
    require(cursor == len(blob), "GMU trailing bytes")
    # No declared request covers the short record at 0x10007f98. A table of file
    # offsets does not establish a writable destination, even for the other three.
    require([b["allocation"] for b in blocks] == [0, 1, None, 8], "GMU allocation coverage")
    return {"records": 23, "versions": versions, "capabilities": capabilities, "requests": allocations,
            "data": blocks, "data_bytes": sum(b["bytes"] for b in blocks)}


def microcode(blob):
    require(16 <= len(blob) <= 1024 * 1024 and len(blob) % 4 == 0, "Gen8 microcode size")
    first, version, count = struct.unpack_from("<3I", blob)
    require(first == 0 and version >> 16 == 0x152 and count >> 24 == 1
            and (count & 0xffffff) == len(blob) // 4 - 1, "Gen8 microcode word count")
    return {"version_word": version, "words": len(blob) // 4}


def zap(blob):
    # Record ELF boundaries only. Program headers other than PT_LOAD are opaque.
    require(len(blob) >= 52 and blob[:7] == b"\x7fELF\x01\x01\x01", "Gen8 ZAP ELF32")
    kind, arch, version, entry, off = struct.unpack_from("<HHIII", blob, 16)
    require((kind, arch, version, entry, off) == (2, 0xa4, 1, 0x1000, 52) and
            struct.unpack_from("<HHH", blob, 40) == (52, 32, 3) and len(blob) >= off + 3 * 32,
            "Gen8 ZAP program directory")
    spans, loads = [], []
    for i in range(3):
        typ, start, va, pa, length, size, _, _ = struct.unpack_from("<8I", blob, off + 32 * i)
        require(0 < length <= len(blob) - start and (not spans or spans[-1][1] <= start), "ZAP file range")
        spans.append((start, start+length))
        if typ == 1:
            require(start == va == pa == entry and length == size and size <= 0x4000 - pa,
                    "ZAP load range")
            loads.append({"file_offset": start, "bytes": length})
        else:
            require(typ == 0, "ZAP unexpected segment type")
    require(len(loads) == 1 and spans[-1][1] == len(blob), "ZAP directory extent")
    return {"machine": arch, "program_headers": 3, "load": loads[0]}


def inventory(files, module):
    require(set(files) == set(CANDIDATES) and module and b"qcom,adreno-gpu-gen8-11-1\0" in module
            and all(Path(f).name.encode("ascii") + b"\0" in module for f in CANDIDATES),
            "Gen8 candidates or KGSL reference")
    aqe, sqe, primary, shader, alternate = (files[name] for name in CANDIDATES)
    require(primary == alternate, "Madrid GMU pair differs")
    return {"aqe": microcode(aqe), "sqe": microcode(sqe), "gmu": gmu(primary), "zap": zap(shader),
            "gmu_files_equal": True, "module_references": [Path(f).name for f in CANDIDATES],
            "selected": False, "runtime_verified": False}

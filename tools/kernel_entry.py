"""Run unmodified start_first_cpu through bootstrap page table setup, offline only."""
import struct
import sys
from pathlib import Path

import unicorn as uc
from unicorn import arm64_const as arm


def verify_tables(cpu, address, pa, size, base, entry, page):
    def check(machine, pc, length, context):
        if machine.reg_read(arm.UC_ARM64_REG_TTBR1_EL1):
            machine.emu_stop()

    cpu.hook_add(uc.UC_HOOK_CODE, check)
    cpu.emu_start(address, pa + size, count=500000, timeout=5000000)
    tcr = cpu.cpr_read(3, 0, 2, 0, 2)
    if ((tcr >> 14) & 3, (tcr >> 30) & 3) != {4096: (0, 2), 16384: (2, 1)}[page]:
        raise ValueError("TTBR granule mismatch")
    low = cpu.reg_read(arm.UC_ARM64_REG_TTBR0_EL1)
    high = cpu.reg_read(arm.UC_ARM64_REG_TTBR1_EL1)
    if low % page or high != low + page or not pa <= low < high < pa + size:
        raise ValueError("unexpected bootstrap tables")

    def translate(table, va, bits):
        offset = page.bit_length() - 1
        stride = offset - 3
        shift = offset + (bits - offset - 1) // stride * stride
        va &= (1 << bits) - 1
        while shift >= offset:
            index = (va >> shift) & ((1 << stride) - 1)
            desc, = struct.unpack("<Q", cpu.mem_read(table + 8 * index, 8))
            if not desc & 1:
                raise ValueError("invalid page descriptor")
            target = desc & ((1 << 48) - page)
            if shift == offset or desc & 2 == 0:
                return (target & -(1 << shift)) | (va & ((1 << shift) - 1))
            table = target
            shift -= stride
        raise ValueError("no mapping")

    expected = pa + entry - base
    if (translate(low, expected, 64 - (tcr & 63)) != expected or
            translate(high, entry, 64 - ((tcr >> 16) & 63)) != expected):
        raise ValueError("bootstrap translations disagree")
    print("TTBR0 identity and TTBR1 kernel mapping verified", page)


def probe(data, page):
    from kc_image import Image

    image = Image(data)
    if image.kind != 12:
        raise ValueError("expected MH_FILESET")
    (pc,) = [struct.unpack_from("<Q", data, off + 272)[0]
             for cmd, off, size in image.commands if cmd == 5 and size == 288]
    segments = [s for s in image.segments if s["size"]]
    base = min(s["va"] for s in segments)
    end = max(s["va"] + s["size"] for s in segments)
    # Match the synthetic memory bank used in check_board, never a Madrid PA.
    # DarwinBoot places the kernel at the same offset in a 32 MiB block.
    pa, size = (1 << 36) + (base & ((32 << 20) - 1)), 256 << 20
    x0 = pa + ((end - base + 16383) & ~16383)
    if not base <= pc < end or x0 + 16384 > pa + size:
        raise ValueError("synthetic kernel window overflow")
    cpu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM64_MAX)
    cpu.mem_map(pa, size)
    for s in segments:
        start, n = s["fileoff"], s["filesize"]
        if start + n > len(data) or n > s["size"]:
            raise ValueError("segment bounds")
        if n:
            cpu.mem_write(pa + s["va"] - base, data[start:start+n])
    args = bytearray(0x480)
    struct.pack_into("<HH4x4Q", args, 0, 2, 2, base, pa, size, x0 + 16384)
    struct.pack_into("<QQ", args, 0x470, 1, size)
    cpu.mem_write(x0, bytes(args))
    cpu.reg_write(arm.UC_ARM64_REG_X0, x0)
    cpu.reg_write(arm.UC_ARM64_REG_PSTATE, 0x3c5)  # masked EL1h
    reads = set()

    def observe(machine, access, address, width, value, context):
        if width == 8:
            reads.add(address - x0)

    cpu.hook_add(uc.UC_HOOK_MEM_READ, observe, begin=x0, end=x0+len(args)-1)
    address = pa + pc - base
    for step in range(1, 65):
        cpu.emu_start(address, pa + size, count=1)
        address = cpu.reg_read(arm.UC_ARM64_REG_PC)
        if {8, 16, 24, 0x470} <= reads:
            regs = (arm.UC_ARM64_REG_X20, arm.UC_ARM64_REG_X22, arm.UC_ARM64_REG_X23,
                    arm.UC_ARM64_REG_X24, arm.UC_ARM64_REG_X26)
            if tuple(map(cpu.reg_read, regs)) != (x0, base, pa, size, 1):
                raise ValueError("start_first_cpu register mismatch")
            print(f"EL1 entry={pc:#x} steps={step} boot_args offsets={sorted(reads)}")
            return verify_tables(cpu, address, pa, size, base, pc, page)
    raise ValueError(f"entry did not consume boot_args: {sorted(reads)}")


if __name__ == "__main__":
    sys.path.insert(0, sys.argv[1])
    probe(Path(sys.argv[2]).read_bytes(), int(sys.argv[3]))

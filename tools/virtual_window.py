"""Check synthetic ArmVirt span allocation. Never consume a physical board's memory map."""
import re
import struct

from adt import add_chosen, adt_nodes
from wiring import require

FLOOR, PA, SLOTS, PAGE = 0x6e000000, 0x6f004000, 64, 16384
PASS = "MADRID-QEMU final EFI exclusions and usable bytes PASS"


def qemu_span(raw, mib):
    """Add an empty DarwinBoot exclusion table only to the two ArmVirt test ADTs."""
    nodes = adt_nodes(raw)
    chosen = nodes["/device-tree/chosen"]
    prop = "darwinboot-memory-size"
    floor, excluded = "darwinboot-memory-floor", "darwinboot-memory-excluded"
    # Both fixtures leave just under 16 MiB above the end of their span.
    require(mib in (256, 768) and chosen[prop] == struct.pack("<Q", mib << 20)
            and floor not in chosen and excluded not in chosen, "unexpected ArmVirt window")

    return add_chosen(raw, {floor: struct.pack("<Q", FLOOR), excluded: bytes(SLOTS * 16)})


def armvirt_text_capability(raw):
    """The QEMU virt fixture does not implement Apple's Core Trust Region Registers."""
    nodes = adt_nodes(raw)
    require(nodes["/device-tree"]["model"] == b"qemu-entry-fixture\0" and
            nodes["/device-tree"]["compatible"] == b"linux,dummy-virt\0" and
            nodes["/device-tree/defaults"]["vmm-present"] == struct.pack("<I", 1),
            "expected virtual XNU DT")
    return add_chosen(raw, {"kernel-ctrr-to-be-enabled": bytes(4)})


def account(size, head, actual, rows):
    """EFI owns 4 KiB granules. A partial 16 KiB CPU page must be withheld in full."""
    require(size in (256 << 20, 768 << 20) and 32 << 20 < head < actual < size
            and not (head % PAGE) and 1 <= len(rows) <= SLOTS, "missing excluded ranges or headroom")
    end = top = PA + head
    rounded = 0
    for base, length in rows:
        require(end <= base < base+length <= PA+size and (base | length) & 4095 == 0,
                "overlapping or misplaced EFI exclusions")
        end = base+length
        low, high = base & -PAGE, (end + PAGE-1) & -PAGE
        rounded += high - max(top, low)
        top = high
    require(size - actual == sum(length for _, length in rows) and size - rounded > head,
            "bad EFI memory accounting")
    return dict(span_bytes=size, head_bytes=head, usable_bytes=actual, excluded_ranges=len(rows),
                excluded_bytes=size-actual, withheld_16k_bytes=rounded)


def loader_window(serial, size):
    # DarwinBoot prints the map just before its final ExitBootServices retry loop.
    pattern = r"DARWINBOOT: window head=0x([0-9A-Fa-f]+) usable=0x([0-9A-Fa-f]+) excluded ranges=(\d+) of (\d+)"
    match, = re.findall(pattern, serial)
    parts = re.findall(r"DARWINBOOT: excluded 0x([0-9A-Fa-f]+) \+ 0x([0-9A-Fa-f]+)", serial)
    require(int(match[2]) == len(parts) == serial.count("DARWINBOOT: excluded ") and int(match[3]) == SLOTS,
            "incomplete DarwinBoot exclusion report")
    return account(size, int(match[0], 16), int(match[1], 16), [(int(a, 16), int(b, 16)) for a, b in parts])


def guest_window(serial, enabled):
    def records(name, n):
        return [struct.unpack("<"+"Q"*n, bytes.fromhex(line[len(name):]))
                for line in serial.splitlines() if line.startswith(name)]
    lines = ("MADRID-SPAN ", "MADRID-USABLE ", "MADRID-EXCLUDE ")
    if not enabled:
        require(all(marker not in serial for marker in (*lines, PASS, "DARWINBOOT: window head=")),
                "unexpected ArmVirt span")
        return None
    (pa, size, limit), = records(lines[0], 3)
    (actual,), = records(lines[1], 1)
    pairs = records(lines[2], 2)
    require(pa == PA and size == 256 << 20 and serial.count(PASS) == 1
            and [serial.count(name) for name in lines] == [1, 1, len(pairs)], "unexpected guest span")
    before = loader_window(serial, size)
    final = account(size, limit-pa+(32 << 20), actual, pairs)
    require(before["head_bytes"] == final["head_bytes"], "loader head changed")
    return {"pre_exit": before, "guest": final}

"""Independent receiver expectations for the synthetic host and AArch64 HID tests."""
import struct

from wiring import require


def reports():
    def packet(location, ticks, data):
        return struct.pack("<IQB", location, ticks, len(data)) + data

    def finger(down, x, y):
        return struct.pack("<BBBHH", 1, down, 6, x, y) + bytes(9*6) + b"\x01"

    # The main panel's first report is blocked during delivery. The rear
    # panel is rotated counterclockwise and makes progress independently.
    touch = (1 << 42) + 101
    yield packet(0x01a84000, touch, finger(1, 9, 972))
    yield packet(0x01a80000, touch, finger(1, 3, 9))
    yield packet(0x01a80000, touch+1, finger(0, 3, 9))
    # Removing the rear provider prevents a late lift on a stale endpoint.
    qsh = 0x51534800
    base = 1 << 44
    yield packet(qsh+4, base+20, b"\x02\xff")
    yield packet(qsh+4, base+21, b"\x02\x00")
    for kind, scale in enumerate((-102, 1000, 1000)):
        yield packet(qsh+kind, base+30+kind, struct.pack("<Bhhh", 2, scale, 2*scale, 3*scale))
    yield packet(qsh+3, base+33, b"\x02\x01\x00\x00\x00")


def markers():
    return ["MADRID-HID " + row.hex() for row in reports()]


def check_serial(text, *, executed=True):
    expected = markers() if executed else []
    require(text.count("MADRID-HID") == len(expected)
            and [line for line in text.splitlines() if line.startswith("MADRID-HID")] == expected,
            "missing, duplicated, malformed or reordered HID receiver reports")


def consume(data):
    for i, row in enumerate(reports()):
        require(data.startswith(row), f"HID receiver sample {i+1}")
        data = data[len(row):]
    return data

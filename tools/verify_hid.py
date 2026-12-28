"""Decode Goodix and QSH reports from the compiled Madrid drivers with hid-tools."""
from hidtools.hid import ReportDescriptor
import hid_trace
from wiring import require


def sensors(data):
    expected = (
        ("accel", 3, [0x200453, 0x200454, 0x200455], [-102, -204, -306]),
        ("gyro", 9, [0x200457, 0x200458, 0x200459], [1000, 2000, 3000]),
        ("mag", 10, [0x200485, 0x200486, 0x200487], [1000, 2000, 3000]),
        ("ambient", 4, [0x2004d1], [1]),
        ("proximity", 8, [0xc0109], [255]),
    )
    for name, usage, keys, values in expected:
        require(data and 0 < data[0] < len(data), "QSH descriptor length")
        end = data[0] + 1
        descriptor = ReportDescriptor.from_bytes(list(data[1:end]))
        require(set(descriptor.input_reports) == {2} and set(descriptor.feature_reports) == {1}
                and not descriptor.output_reports, "QSH report identifiers")
        packet, feature = descriptor.input_reports[2], descriptor.feature_reports[1]
        axes = len(keys) == 3
        n = 7 if axes else 5 if name == "ambient" else 2
        require(packet.application == feature.application == (0xff000000 | usage)
                and packet.size == n and feature.size == 9 and len(data) >= end+9+n,
                "QSH shape " + name)
        raw = list(data[end:end+9])
        require(raw[0] == 1 and [f.usage for f in feature.fields] == [0x20030e, 0x20031b]
                and [f.get_values(raw)[0] for f in feature.fields] == [20000 if axes else 0, 0],
                "QSH interval and latency")
        raw = list(data[end+9:end+9+n])
        require(raw[0] == 2 and [f.usage for f in packet.fields] == keys
                and [f.get_values(raw)[0] for f in packet.fields] == values, "QSH readings " + name)
        if axes:
            require(all((f.unit_exp, f.logical_min, f.logical_max, f.size) == (-3, -32767, 32767, 16)
                        for f in packet.fields), "QSH signed decimal axes")
        data = data[end+9+n:]
        print("QSH", name, "decoded", values)
    require(not data, "trailing QSH reports")


def verify(data):
    data = hid_trace.consume(data)
    print("HID receivers matched 9 reports from both digitizers and 5 QSH endpoints")
    size = 595 + 2 + 62 * 2
    require(len(data) > size * 2, "HID fixture length")
    for i, (xmax, ymax, physical_x, physical_y) in enumerate(((1207, 2623, 732, 1590), (595, 975, 378, 619))):
        frame = data[i*size:(i+1)*size]
        descriptor = ReportDescriptor.from_bytes(list(frame[:595]))
        require(set(descriptor.input_reports) == {1} and set(descriptor.feature_reports) == {2}
                and not descriptor.output_reports, "digitizer report types")
        packet, feature = descriptor.input_reports[1], descriptor.feature_reports[2]
        require(packet.application == feature.application == 0xd0004 and packet.size == 62
                and feature.size == 2 and len(packet.fields) == 51, "touch screen descriptor")
        maximum, = feature.fields
        require(maximum.usage == 0xd0055 and frame[595] == 2 and maximum.logical_max == 10
                and maximum.get_values(list(frame[595:597])) == [10], "maximum contacts")
        count = packet.fields[-1]
        require((count.usage, count.start, count.size, count.logical_max) == (0xd0054, 488, 8, 10),
                "contact count")
        for slot in range(10):
            fields = packet.fields[5*slot:5*slot+5]
            require(all(f.logical == 0xd0022 and f.logical_min == 0 and f.count == 1 for f in fields)
                    and [f.usage for f in fields] == [0xd0042, 0, 0xd0051, 0x10030, 0x10031]
                    and [f.type for f in fields] == [2, 3, 2, 2, 2]
                    and [f.size for f in fields] == [1, 7, 8, 16, 16]
                    and [f.logical_max for f in fields] == [1, 1, 9, xmax, ymax], "finger fields")
            for f, dimension in zip(fields[3:], (physical_x, physical_y)):
                require((f.unit, f.unit_exp, f.physical_min, f.physical_max) == (0x11, -2, 0, dimension),
                        "HID axis units")
        for start, tip in ((597, 1), (659, 0)):
            raw = list(frame[start:start+62])
            require(raw[0] == 1 and count.get_values(raw) == [2], "active plus released count")
            values = [f.get_values(raw)[0] for f in packet.fields[:-1]]
            corners = [tip, 0, 0, xmax if i else 0, 0, tip, 0, 9, 0 if i else xmax, ymax]
            require(values[:10] == corners and not any(values[10:]), "contact lifecycle or rotation")
        print(f"DSI-{i+1} HID parsed 10 fingers, {xmax+1}x{ymax+1}, IDs 0 and 9 down and up")
    sensors(data[2*size:])

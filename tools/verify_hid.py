"""Decode synthetic Goodix reports from the compiled Madrid driver with hid-tools."""
from hidtools.hid import ReportDescriptor
from wiring import require


def verify(data):
    size = 595 + 2 + 62 * 2
    require(len(data) == size * 2, "HID fixture length")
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

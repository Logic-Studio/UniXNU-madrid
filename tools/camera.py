"""Read only Madrid camera identities from the stock QTI V7 configuration files."""
from hashlib import sha256
import re
import struct

from wiring import require

# Exact common prefix covering CameraModuleData and SlaveInformation through
# sensorIdMask. Later tuning records and the vendor trailer remain opaque.
SCHEMA_PREFIX = "0c65665bc7107e4a7466a12206a48fb0000a4a46889d78598edb8b2c25a5d91b"
SLOTS = ("wide", "front", "ultra", "tele")


def sensor_module(data, filename):
    require(228 <= len(data) <= 32 << 20 and data[:28] == b"QTI Chromatix Header".ljust(28, b"\0"),
            "camera module header")
    length, version = struct.unpack_from("<II", data, 28)
    require(version == 7 and data[40:64].startswith(b"Parameter Parser V7.1.1 ")
            and struct.unpack_from("<II", data, 160) == (168, 5), "camera configuration version")
    name = data[88:152].partition(b"\0")[0].decode("ascii")
    require(filename == name + ".bin" and name.startswith("com.qti.sensormodule.madrid_"),
            "camera module filename")
    module = name.rsplit(".", 1)[1]
    sections, cursor = {}, 228
    for tag, start, size in struct.iter_unpack("<III", data[168:228]):
        require(tag in range(5) and tag not in sections and start == cursor and size > 0
                and start+size <= len(data)-8, "camera section bounds")
        if tag == 4:
            require(start == length and start+size == len(data)-8, "camera schema placement")
        cursor += size
        sections[tag] = memoryview(data)[start:cursor]
    roots, body, identity, refs, schema = [sections[n] for n in range(5)]
    require(len(schema) >= 4880 and sha256(schema[:4880]).hexdigest() == SCHEMA_PREFIX
            and len(identity) == 152 and bytes(identity[:128]).partition(b"\0")[0] == name.encode("ascii")
            and len(roots) >= 96 and len(roots) % 32 == 0 and len(refs) % 12 == 0, "camera schema")
    require(len(body) >= 944 and bytes(roots[32:40]) == bytes.fromhex("843c5f34ac56b5be")
            and bytes(roots[64:72]) == bytes.fromhex("a145d30a096b25a6")
            and struct.unpack_from("<III", roots, 52) == (0, 32, 1)
            and struct.unpack_from("<III", roots, 84) == (32, 912, 2)
            and struct.unpack_from("<8I", body) == (28, 12, 1, 0, 0, 8, 1, 1)
            and struct.unpack_from("<6I", body, 32) == (908, 12, 1, 0, 0, 192), "camera data roots")

    def field(index, expected):
        require(index < len(refs)//12, "camera reference index")
        offset, size, source = struct.unpack_from("<III", refs, 12*index)
        require(944 <= offset <= len(body)-size and size == expected and source <= index and
                struct.unpack_from("<III", refs, 12*source) == (offset, size, source), "camera reference")
        return body[offset:offset+size]

    def text(record, offset):
        size, index = struct.unpack_from("<II", record, offset)
        require(2 <= size <= 80, "camera string length")
        raw = bytes(field(index, size))
        require(raw[-1] == 0 and re.fullmatch(rb"madrid_[a-z0-9_]+", raw[:-1]), "camera string")
        return raw[:-1].decode("ascii")

    record = field(1, 266)
    size, slot = struct.unpack_from("<IH", record)
    require(size == len(record)-4 and slot < len(SLOTS) and module.startswith("madrid_" + SLOTS[slot] + "_")
            and text(record, 14) == text(body, 56) == module, "sensor name or slot")

    def optional(offset):
        present, index = struct.unpack_from("<II", record, offset)
        require(present in (0, 1), "camera optional name")
        value = field(index, present * 8)
        return text(value, 0) if present else None

    actuator, ois, eeprom, flash = (optional(x) for x in (46, 62, 70, 86))
    require(eeprom == module + "_eeprom" and actuator and actuator.endswith("_actuator"), "module attachments")
    group, csi_size, present, lanes = struct.unpack_from("<4I", record, 126)
    require(group == (0, 1, 2, 2)[slot] and csi_size == 32 and present == 1, "camera position or CSI")
    lane_assign, = struct.unpack("<H", field(lanes, 2))
    address, addr_type, data_type, reg, value, mask = struct.unpack_from("<6I", body, 104)
    require(0 < address < 256 and not address % 2 and addr_type == data_type == 2 and
            reg <= 0xffff and 0 < value <= 0xffff and mask in (0xffff, 0xffffffff), "sensor slave info")
    return {"name": module, "slot": slot, "i2c_7bit": address >> 1, "id_register": reg,
            "sensor_id": value, "id_mask": mask, "lane_assign": lane_assign, "actuator": actuator,
            "ois": ois, "eeprom": eeprom, "flash_name": flash}

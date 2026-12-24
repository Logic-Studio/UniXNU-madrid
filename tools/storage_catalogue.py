"""Read a stopped D93AP QEMU guest's IOCatalogue provider dictionary."""
import struct
import xml.etree.ElementTree as ET

from official_boot import require


def tcr_el1(packet):
    # Use the register numbers advertised by this QEMU, as in upstream gdb-stop.py.
    def feature(name):
        xml = ""
        while len(xml) < 1 << 20:
            reply = packet(f"qXfer:features:read:{name}:{len(xml):x},1000")
            require(len(reply) > 1 and reply[0] in "ml", "missing GDB target description")
            xml += reply[1:]
            if reply[0] == "l":
                if "xi:include" in xml and "xmlns:xi=" not in xml:
                    xml = xml.replace("<target", '<target xmlns:xi="http://www.w3.org/2001/XInclude"', 1)
                return ET.fromstring(xml)
        raise ValueError("oversized GDB target description")

    for include in feature("target.xml").findall("{http://www.w3.org/2001/XInclude}include"):
        for reg in feature(include.attrib["href"]).findall("reg"):
            if reg.attrib["name"] == "TCR_EL1":
                value = bytes.fromhex(packet(f'p{int(reg.attrib["regnum"]):x}'))
                require(len(value) == 8, "short TCR_EL1 read")
                return int.from_bytes(value, "little")
    raise ValueError("TCR_EL1 not advertised")


def verify_layout(kernel, symbols):
    # Match the actual accessors for the XNU 12377 aligned-container layout.
    for cls in ("7OSArray", "12OSDictionary"):
        for getter, offset in (("8getCountEv", 20), ("11getCapacityEv", 24)):
            pc = symbols["__ZNK" + cls + getter]
            require(kernel.read(pc, 12) == struct.pack("<III", 0xd503245f, 0xb9400000 | offset << 8, 0xd65f03c0),
                    "collection layout changed")
    pc = symbols["__ZNK11IOCatalogue18getGenerationCountEv"]
    require(kernel.read(pc, 12) == struct.pack("<III", 0xd503245f, 0xb9401800, 0xd65f03c0),
            "catalogue layout changed")
    pc = symbols["__ZNK8OSString9getLengthEv"]
    require(kernel.read(pc, 20) == struct.pack("<5I", 0xd503245f, 0xb9400c08, 0x530e7d08, 0x51000500, 0xd65f03c0),
            "string layout changed")


def providers(read, symbols, tcr, page=4096):
    bits = 64 - ((tcr >> 16) & 63)
    layout = bits, (tcr >> 14) & 3, (tcr >> 30) & 3
    require(layout == {4096: (38, 0, 2), 16384: (39, 2, 1)}.get(page),
            "TCR does not match the recorded guest page size")

    def pointer(data, offset=0):
        # Map an arm64e field to a debugger VA only. No guest calls or writes.
        value = struct.unpack_from("<Q", data, offset)[0]
        return value | ((1 << 64) - (1 << bits))

    def obj(addr, size, *classes):
        data = read(addr, size)
        table = pointer(data)
        require(any(symbols[f"__ZTV{len(cls)}{cls}"] + 16 == table for cls in classes),
                "unexpected catalogue object type")
        return data

    def members(addr, cls):
        data = obj(addr, 40, cls)
        count, capacity = struct.unpack_from("<II", data, 20)
        require(count <= capacity and count <= 128, "invalid catalogue collection bounds")
        if not count:
            return []
        fmt = "<Q" if cls == "OSArray" else "<QQ"
        return list(struct.iter_unpack(fmt, read(pointer(data, 32), count * struct.calcsize(fmt))))

    def string(addr):
        data = obj(addr, 24, "OSSymbol", "OSString")
        length = struct.unpack_from("<I", data, 12)[0] >> 14
        require(1 < length <= 256, "unexpected catalogue string length")
        value = read(pointer(data, 16), length)
        require(value[-1] == 0 and b"\0" not in value[:-1], "invalid catalogue string")
        return value[:-1].decode("ascii")

    catalog = obj(pointer(read(symbols["_gIOCatalogue"], 8)), 40, "IOCatalogue")
    generation = struct.unpack_from("<I", catalog, 24)[0]
    key = pointer(read(symbols["_gIOClassKey"], 8))
    provider_key = pointer(read(symbols["_gIOProviderClassKey"], 8))
    require(generation and string(key) == "IOClass" and string(provider_key) == "IOProviderClass",
            "catalogue not initialized")
    groups = {}
    for provider, values in members(pointer(catalog, 32), "OSDictionary"):
        label = string(provider)
        require(label not in groups, "duplicate provider")
        classes = []
        for item, in members(values, "OSArray"):
            pairs = members(item, "OSDictionary")
            props = dict(pairs)
            require(len(props) == len(pairs) and props.get(provider_key) == provider and key in props,
                    "invalid catalogue personality")
            classes.append(string(props[key]))
        groups[label] = sorted(classes)
    require("ArmCpu" in groups.get("IOPlatformDevice", []) and "ArmDTPlatform" in
            groups.get("IOPlatformExpertDevice", []), "missing catalogue controls")
    return dict(generation=generation, providers=groups, tcr_el1=hex(tcr))


def snapshot(packet, symbols, raw, page=4096, addresses=None):
    def read(addr, size):
        require(0xfffffff000000000 <= addr and addr + size <= 1 << 64 and 0 < size <= 4096
                and len(raw) < 1024, "unexpected catalogue read")
        key = f"{addr:x}:{size:x}"
        if key not in raw:
            value = packet("m" + key.replace(":", ","))
            require(len(value) == size * 2 and not value.startswith("E"), "short catalogue read")
            raw[key] = value
        return bytes.fromhex(raw[key])

    result = providers(read, symbols, tcr_el1(packet), page)
    if addresses:
        from storage_metadata import counts
        for address in addresses.values():
            read(address, 80)
        result["instance_counts"] = counts({"memory": raw}, addresses)
    return result

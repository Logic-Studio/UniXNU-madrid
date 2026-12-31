"""Read a UniXNU-generated ADT for offline checks. Never load raw device memory."""
import struct
import uuid
import zlib


def check_security_inputs(nodes):
    """Inputs for the original V57AP Image4 providers and AMFI. No emulated certificate state."""
    chosen = nodes.get("/device-tree/chosen", {})
    required = {"amfi-only-platform-code": struct.pack("<I", 1), "crypto-hash-method": b"sha2-384\0",
                "osenvironment": b"main\0", "kernel-ctrr-to-be-enabled": bytes(4)}
    for key, expected in required.items():
        if chosen.get(key) != expected:
            raise ValueError("incorrect ADT security input " + key)
    for path in ("defaults", "chosen/manifest-properties"):
        if nodes.get("/device-tree/" + path, {}).get("name") != path.split("/")[-1].encode("ascii") + b"\0":
            raise ValueError("missing ADT security node " + path)
    return {"amfi_only_platform_code": struct.unpack("<I", chosen["amfi-only-platform-code"])[0],
            "crypto_hash_method": chosen["crypto-hash-method"][:-1].decode("ascii"),
            "osenvironment": chosen["osenvironment"][:-1].decode("ascii"), "manifest_properties": True,
            "kernel_ctrr_to_be_enabled": struct.unpack("<I", chosen["kernel-ctrr-to-be-enabled"])[0]}


def check_root(nodes, spec):
    """Require exactly the selected IOMedia volume."""
    volume = str(uuid.UUID(spec["root"]["os_volume_uuid"])).upper()
    chosen = nodes["/device-tree/chosen"]
    expected = ('<dict><key>IOProviderClass</key><string>IOMedia</string>'
                '<key>IOPropertyMatch</key><dict><key>UUID</key><string>' + volume + '</string></dict></dict>\0')
    if (volume != spec["payload"]["adt"]["root_match_volume_uuid"] or
            chosen.get("root-matching") != expected.encode("ascii")):
        raise ValueError("unexpected ADT root match")
    return volume


def check_platform(nodes):
    """Check ArmDTPlatform prerequisites in a newly generated volatile ADT."""
    for key in ("cpus", "arm-io", "defaults", "options"):
        if nodes["/device-tree/" + key]["name"] != key.encode("ascii") + b"\0":
            raise ValueError("invalid platform node " + key)
    chosen = nodes["/device-tree/chosen"]
    for key, value in (("bank-size", 8192), ("bank-count", 1), ("current-bank", 0)):
        if chosen["nvram-" + key] != struct.pack("<I", value):
            raise ValueError("volatile NVRAM " + key)
    bank = chosen["nvram-proxy-data"]
    if len(bank) != 8192 or bank[16:20] != struct.pack("<I", zlib.adler32(bank[20:])):
        raise ValueError("volatile NVRAM checksum")
    for at, name, length in ((0, b"nvram", 32), (32, b"common", 2064), (2096, b"free", 6096)):
        header = bank[at:at+16]
        raw = struct.pack("<BBH12s", 0x70, 0, length // 16, name)
        checksum = sum(raw)
        while checksum > 255:
            checksum = (checksum & 255) + (checksum >> 8)
        if header != raw[:1] + bytes([checksum]) + raw[2:]:
            raise ValueError("volatile NVRAM partition header")
        if any(bank[at+(20 if not at else 16):at+length]):
            raise ValueError("expected empty volatile NVRAM bank")


def add_chosen(raw, additions):
    """Append properties to /chosen of a generated ADT and leave everything else unchanged."""
    # Locate the parent by its full property list, then round-trip the modified tree.
    nodes = adt_nodes(raw)
    chosen = nodes["/device-tree/chosen"]
    if set(additions).intersection(chosen):
        raise ValueError("duplicate ADT chosen property")

    def property_bytes(items):
        return b"".join(struct.pack("<32sI", key.encode("ascii"), len(val))
                        + val + bytes(-len(val) & 3) for key, val in items.items())

    block = property_bytes(chosen)
    off = raw.find(block)
    if raw.count(block) != 1 or off < 8 or struct.unpack_from("<I", raw, off-8)[0] != len(chosen):
        raise ValueError("ambiguous ADT chosen node")
    end = off + len(block)
    result = (raw[:off-8] + struct.pack("<I", len(chosen)+len(additions)) + raw[off-4:end]
              + property_bytes(additions) + raw[end:])
    chosen.update(additions)
    if adt_nodes(result) != nodes:
        raise ValueError("unrelated ADT change")
    return result


def adt_nodes(blob):
    nodes = {}
    def parse(at, parent):
        props, kids = struct.unpack_from("<II", blob, at)
        at += 8
        entries = {}
        for _ in range(props):
            key, size = struct.unpack_from("<32sI", blob, at)
            key = key.rstrip(b"\0").decode()
            if key in entries or at + 36 + size > len(blob):
                raise ValueError("bad ADT property")
            at += 36
            entries[key] = blob[at:at + size]
            at += (size + 3) & ~3
        path = parent + "/" + entries["name"].rstrip(b"\0").decode()
        if path in nodes:
            raise ValueError("duplicate ADT path")
        nodes[path] = entries
        for _ in range(kids):
            at = parse(at, path)
        return at
    if parse(0, "") != len(blob):
        raise ValueError("trailing ADT data")
    return nodes

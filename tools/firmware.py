"""Check selected stock firmware and kernel-module identities without mounting or copying a partition."""
import argparse
from bisect import bisect_right
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import tomllib
import xml.etree.ElementTree as ET
import zlib

from camera import sensor_module
import gen8
from speaker import policy
from check_board import UPSTREAM
from stock import fdt, fields, metadata, one, operation
from wiring import DEVICE, read_tree, require

UNIT = 4096


class Partition:
    """Map a logical range to verified REPLACE, BZ, ZERO or XZ operations."""

    def __init__(self, src, record, begin, end):
        self.src, self.begin = src, begin
        info = fields(one(record, 7))
        self.size = one(info, 1)
        self.digest = one(info, 2).hex()
        require(0 < self.size <= 8 << 30 and not self.size % UNIT, "partition size")
        self.ops, self.spans = [], []
        for index, op in enumerate(map(fields, record[8])):
            kind, start, length = one(op, 1), one(op, 2, 0), one(op, 3, 0)
            require(kind in (0, 1, 6, 8) and length <= 16 << 20 and start+length <= end-begin, "operation")
            cursor = 0
            for extent in map(fields, op[6]):
                at, count = one(extent, 1)*UNIT, one(extent, 2)*UNIT
                require(count and at+count <= self.size, "partition extent")
                self.spans.append((at, at+count, index, cursor))
                cursor += count
            require(0 < cursor <= 16 << 20, "decompressed operation size")
            self.ops.append((start, length, kind, cursor, op))
        self.spans.sort()
        last = 0
        for lo, hi, _, _ in self.spans:
            require(lo == last, "discontinuous OTA extents")
            last = hi
        require(last == self.size, "missing partition tail")
        self.offsets = [s[0] for s in self.spans]

    @lru_cache(maxsize=32)
    def block(self, index):
        return operation(self.src, self.begin, *self.ops[index])

    def read(self, at, length):
        require(0 <= at <= at+length <= self.size and length <= 32 << 20, "out-of-range partition read")
        result = bytearray()
        while length:
            lo, hi, idx, src = self.spans[bisect_right(self.offsets, at)-1]
            offset = src + at-lo
            count = min(length, hi-at)
            result += self.block(idx)[offset:offset+count]
            length -= count
            at += count
        return bytes(result)

    def erofs(self, reader, path):
        # Only the requested, hash-checked partition spans cross the pipe.
        with subprocess.Popen([reader, str(self.size), path], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                while True:
                    row = proc.stdout.readline(128).split()
                    if row == [b"DONE"]:
                        break
                    require(len(row) == 3 and row[0] == b"R", "EROFS input request for " + path)
                    proc.stdin.write(self.read(int(row[1]), int(row[2])))
                    proc.stdin.flush()
                contents = proc.stdout.read((32 << 20)+1)
                require(len(contents) <= 32 << 20 and not proc.wait(), "EROFS result for " + path)
                return contents
            finally:
                if proc.poll() is None:
                    proc.kill()


class Fat16:
    """Read the two Madrid firmware volumes and their split MDT components."""
    def __init__(self, partition):
        self.device = partition
        boot = partition.read(0, 512)
        require(boot[54:62] == b"FAT16   " and boot[510:512] == b"\x55\xaa", "FAT16 firmware volume")
        sector, cluster, reserved, tables, entries, _, _, sectors = struct.unpack_from("<HBHBHHBH", boot, 11)
        require(sector in (512, 1024, 2048, 4096) and cluster and not cluster & (cluster-1), "FAT geometry")
        self.length = cluster * sector
        self.fat = partition.read(reserved * sector, sectors * sector)
        base = (reserved + tables * sectors) * sector
        self.start = base + (entries*32+sector-1)//sector*sector
        root = self.entries(partition.read(base, entries*32))
        directory, size = root["image"]
        require(size == 0, "expected image directory")
        self.files = self.entries(self.chain(directory, 1 << 20))

    @staticmethod
    def entries(data):
        files, suffix = {}, ""
        for at in range(0, len(data), 32):
            entry = data[at:at+32]
            if not entry[0]:
                break
            if entry[0] in (46, 229):
                suffix = ""
                continue
            if entry[11] == 15:
                encoded = entry[1:11]+entry[14:26]+entry[28:32]
                suffix = encoded.decode("utf-16-le").rstrip("\0\uffff") + suffix
                continue
            if not entry[11] & 8:
                name = (suffix or (entry[:8].decode("ascii").strip()+"."+entry[8:11].decode("ascii").strip()
                                   ).rstrip(".")).lower()
                require(name not in files and "/" not in name and "\\" not in name, "ambiguous FAT name")
                files[name] = struct.unpack_from("<HI", entry, 26)
            suffix = ""
        return files

    def chain(self, cluster, limit):
        seen, output = set(), bytearray()
        while cluster < 0xfff8:
            require(2 <= cluster < min(0xfff0, len(self.fat)//2) and cluster not in seen, "FAT chain")
            seen.add(cluster)
            require(len(output) < limit, "excess FAT data")
            output += self.device.read(self.start + (cluster-2)*self.length, self.length)
            cluster, = struct.unpack_from("<H", self.fat, cluster*2)
        return output

    def member(self, name):
        return self.contents(self.files[name])

    def contents(self, entry):
        cluster, size = entry
        require(0 < size <= 96 << 20, "FAT member size")
        data = self.chain(cluster, size)
        require(len(data) >= size, "incomplete FAT chain")
        return data[:size]


def fingerprint(data):
    return {"bytes": len(data), "sha256": sha256(data).hexdigest()}


def module_identity(data, marker):
    """Keep string markers distinct from actual module aliases in .modinfo."""
    require(data[:6] == b"\x7fELF\x02\x01" and len(data) >= 64, "ELF64 module")
    kind, machine = struct.unpack_from("<HH", data, 16)
    start, = struct.unpack_from("<Q", data, 40)
    width, count, names = struct.unpack_from("<HHH", data, 58)
    require((kind, machine, width) == (1, 183, 64) and names < count and start + width*count <= len(data),
            "AArch64 module sections")

    def section(index):
        label, _, _, _, offset, size = struct.unpack_from("<IIQQQQ", data, start + index*width)
        return label, offset, size

    def contents(index):
        _, offset, size = section(index)
        require(offset + size <= len(data), "ELF section bounds")
        return data[offset:offset+size]

    table = contents(names)
    index, = [i for i in range(count) if table.startswith(b".modinfo\0", section(i)[0])]
    fields = contents(index).split(b"\0")
    kernel, = [v[9:].split()[0].decode("ascii") for v in fields if v.startswith(b"vermagic=")]
    require(kernel.endswith("-mi-4k"), "unexpected Android module build")
    item = {"android_kernel": kernel}
    if marker == "qcom,cnss-fig":
        pci = b"alias=pci:v000017CBd00001111sv*sd*bc*sc*i*"
        require(pci in fields, "FIG PCI modalias")
        item["pci_modalias"] = pci[6:].decode("ascii")
    if marker:
        require(marker.encode()+b"\0" in data, marker + " module marker")
        alias = marker if marker.startswith("i2c:") else "of:N*T*C" + marker
        item.update(observed_string=marker, exact_modalias=("alias=" + alias).encode() in fields)
    return item


def touch_header(data, kind, family):
    """Check the vendor envelopes, then identify the patched controller by PID and VID."""
    require(len(data) >= 16, "Goodix header")
    size, = struct.unpack_from("<I", data)
    if kind == "firmware":
        require(32 <= len(data) <= 1 << 20 and size % 2 == 0 and size + 8 == len(data)
                and data[8:14] == family.encode("ascii"), "Goodix firmware family")
        checksum, = struct.unpack_from("<I", data, 4)
        require(sum(w for w, in struct.iter_unpack("<H", data[8:])) & 0xffffffff == checksum,
                "Goodix firmware checksum")
        pid = {"BERLIN": "9926N", "MARSEI": "9615V"}.get(family)
        require(pid is not None and data[17:25] == pid.encode("ascii").ljust(8, b"\0"), "Goodix PID")
        return {"family": family, "payload_bytes": size, "pid": pid, "vid": data[25:29].hex(),
                "checksum": f"{checksum:08x}"}
    if kind == "configuration":
        require(size == len(data), "Goodix configuration size")
        return {"declared_bytes": size}
    magic, revision, size = struct.unpack_from("<4sII", data)
    require(kind == "thp" and magic == b"THPC" and revision == 1 and size + 16 == len(data), "Goodix THPC")
    return {"container": "THPC", "revision": revision, "payload_bytes": size}


def uefi_maps(partition):
    require(partition.size < 1 << 20, "UEFI DTB size")
    blob = partition.read(0, partition.size)
    require(sha256(blob).hexdigest() == partition.digest, "UEFI DTB digest")
    require(blob[:6] == b"\x7fELF\x02\x01", "UEFI DTB container")
    start, = struct.unpack_from("<Q", blob, 32)
    width, count = struct.unpack_from("<HH", blob, 54)
    require(width == 56 and start+width*count <= len(blob), "ELF program headers")
    trees = []
    for i in range(count):
        kind, _, offset, _, _, size = struct.unpack_from("<II4Q", blob, start+width*i)
        if kind != 1:
            continue
        end = offset+size
        require(end <= len(blob), "UEFI DTB segment")
        while offset < end:
            data = fdt(blob[offset:end])
            trees.append(read_tree(data, UPSTREAM))
            offset += len(data)
    require(len(trees) == 12, "UEFI device trees")
    base, = [n for n in trees[0].walk() if n.name == "memorymap"]
    windows = {}
    for region in base.children:
        name, = region.strings("mem-label")
        if name in ("Display_Reserved", "UEFI_FD", "TAGS", "SMEM", "UEFI_DTB", "Kernel"):
            address, size = struct.unpack(">QQ", region.properties["reg"])
            windows[name] = {"base": hex(address), "bytes": size}
    return {"tree_count": len(trees), "base_regions": len(base.children),
            "reference_only": windows, "usable_dram_verified": False}


def amplifier_container(blob):
    """Read the Madrid PM3 device lists and their shared profile references."""
    require(62 <= len(blob) <= 1 << 20 and blob[:6] == b"PM3_01", "TFA container format")
    size, crc = struct.unpack_from("<II", blob, 6)
    require(size == len(blob) and zlib.crc32(blob[14:]) == crc, "TFA size or CRC")
    require(struct.unpack_from("<HHH", blob, 40) == (3, 14, 0), "TFA device/profile count")
    require(blob[58:62] == b"\xa5\xa5\xa5\x06", "TFA index terminator")

    def descriptor(offset, kind, minimum):
        require(0 <= offset <= size-4 and blob[offset+3] == kind, "TFA descriptor type")
        value = int.from_bytes(blob[offset:offset+3], "little")
        require(62 <= value <= size-minimum, "TFA descriptor range")
        return value

    def name(offset):
        start = descriptor(offset, 3, 2)
        end = blob.find(b"\0", start, start+64)
        require(end > start and re.fullmatch(rb"[A-Za-z0-9._-]+", blob[start:end]), "TFA string")
        return blob[start:end].decode("ascii")

    seen, profiles, devices = set(), set(), []
    for slot in range(3):
        dev = descriptor(46+4*slot, 0, 12)
        count, bus, address, function = struct.unpack_from("<BBBB", blob, dev)
        require(bus == function == 0 and address in (0x34, 0x35, 0x36) and address not in seen,
                "TFA device identity")
        seen.add(address)
        begin = dev+12
        require(count and begin+count*4 <= size, "TFA device length")
        sequence = []
        for field in range(begin, begin+count*4, 4):
            if blob[field+3] != 1:
                continue
            profile = descriptor(field, 1, 8)
            length, group, tag = struct.unpack_from("<BBH", blob, profile)
            require(length and profile+4+length*4 <= size and tag == 0x1234 and group == 0,
                    "TFA profile list")
            profiles.add(profile)
            sequence.append(name(profile+4))
        require(len(sequence) == 10 and sequence[0] == "stereo" and sequence[8] == "stereo-f",
                "TFA shared profiles")
        role, = [s for s in sequence if s in ("left", "right", "bottom")]
        devices.append({"slot": slot, "address": address, "name": name(dev+8), "diagnostic": role,
                        "diagnostic_index": sequence.index(role), "profile_count": len(sequence)})
    require(len(profiles) == 14 and len({d["diagnostic"] for d in devices}) == 3, "TFA profile coverage")
    return {"format": "PM3_01", "crc32": f"{crc:08x}", "devices": devices,
            "shared_profiles": {"stereo": 0, "stereo-f": 8}, "unique_profiles": len(profiles)}


def haptic_ram(blob):
    """Decode the two bounded, big-endian RAM directories in the Madrid OTA."""
    require(9 <= len(blob) <= 65536, "Awinic size")
    checksum, base, version, first = struct.unpack_from(">HHBH", blob)
    require(checksum == sum(blob[2:]) & 0xffff, "Awinic checksum")
    require(base == 0x800 and first > base+1 and not (first-base-1) % 4, "Awinic RAM base")
    count = (first-base-1)//4
    limit = base+len(blob)-4
    require(count <= 127 and first < limit <= 0x10000, "Awinic directory range")
    offset, waves = first, []
    for i in range(count):
        start, end = struct.unpack_from(">HH", blob, 5+4*i)
        require(offset == start <= end < limit, "Awinic waveform range")
        waves.append(end-start+1)
        offset = end+1
    require(offset == limit, "Awinic trailing data")
    return {"base": base, "header_byte": version, "checksum": f"{checksum:04x}",
            "waveform_bytes": waves, "selected": False}


def sensor_registry(inputs):
    """Read factory registry defaults only. These are hub-local buses, not AP GPIOs."""
    index = inputs["json.lst"].decode("ascii").splitlines()
    require(len(index) == len(set(index)) and (set(inputs) - {"json.lst"}) <= set(index),
            "SSC registry index")
    tables = {k: json.loads(v) for k, v in inputs.items() if k != "json.lst"}
    require(all(v["config"]["platform_family"] == ["170"] for v in tables.values()),
            "SSC platform family selector")
    defaults = tables["hawi_default_sensors.json"]["default_sensors"]
    selectors = {}
    for name in ("accel", "gyro", "mag", "ambient_light", "proximity"):
        attr = defaults["." + name][".attr_0"]
        selectors[name] = [int(attr[key]["data"]) for key in ("id", "val")]
    require(list(selectors.values()) == [[19, 0]]*3 + [[16, 1]]*2, "SSC default attributes")
    physical = {}
    for name, doc in tables.items():
        for key, table in doc.items():
            if not key.endswith("_platform"):
                continue
            cfg = table[".config"]
            record = {k: int(cfg[k]["data"], 0) for k in
                      ("bus_type", "bus_instance", "slave_config", "max_bus_speed_khz", "dri_irq_num",
                       "i3c_address") if k in cfg}
            if ".orient" in table:
                record["hub_axes"] = [table[".orient"][axis]["data"] for axis in "xyz"]
            sensor = key.removesuffix("_platform")
            require(sensor not in physical, "duplicate SSC platform")
            physical[sensor] = record
    feature = tables["oem_proximity.json"]["oem_proximity"][".feature"]
    require(feature["dynamic_ir_off_feature"]["data"] == "1", "proximity IR feature")
    return {"family_selector": 170, "default_attributes": selectors, "devices": physical,
            "dynamic_ir_off": True, "runtime_verified": False}


def codec_limits(inputs):
    """Intersect numeric limits for ordinary nonsecure video entries on all Art v2 configurations."""
    expected = {"media_codecs_art_v2" + tag + ".xml" for tag in ("", "_no_vvc", "_vendor", "_no_vvc_vendor")}
    require(set(inputs) == expected, "Art v2 codec variants")
    maps = []
    for raw in inputs.values():
        require(0 < len(raw) < 1 << 20 and b"<!DOCTYPE" not in raw.upper() and b"\0" not in raw, "codec XML")
        root = ET.fromstring(raw)
        require(root.tag == "MediaCodecs", "codec XML root")
        current = {}
        for group in ("Decoders", "Encoders"):
            for codec in root.findall(group + "/MediaCodec"):
                name, mime = codec.get("name", ""), codec.get("type", "")
                if not re.fullmatch(r"c2\.qti\.[a-z0-9]+\.(?:de|en)coder", name) or not mime.startswith("video/"):
                    continue
                require(name not in current and name.endswith("." + group[:-1].lower()), "video codec direction")
                current[name] = codec
        maps.append(current)
    common = sorted(set.intersection(*(set(m) for m in maps)))
    result = {}

    def values(entry, key):
        limit, = entry.findall(f"Limit[@name='{key}']")
        if key == "size":
            return [int(n) for side in ("min", "max") for n in limit.attrib[side].split("x")]
        if key in ("alignment", "block-size"):
            return list(map(int, limit.attrib["value"].split("x")))
        if "range" in limit.attrib:
            return list(map(int, limit.attrib["range"].split("-")))
        return [int(limit.attrib[x]) for x in ("min", "max")]

    for name in common:
        entries = [m[name] for m in maps]
        require(len({e.attrib["type"] for e in entries}) == 1, "codec MIME")
        require(all(e.find("Feature[@name='can-swap-width-height'][@required='true']") is not None
                    and e.find("Feature[@name='secure-playback']") is None for e in entries), "video features")
        dims = [values(e, "size") for e in entries]
        require(all(len(d) == 4 for d in dims), "dimensions")
        lo_w, lo_h, hi_w, hi_h = zip(*dims)
        geometry = [max(lo_w), max(lo_h), min(hi_w), min(hi_h)]
        require(0 < geometry[0] <= geometry[2] <= 8192 and 0 < geometry[1] <= geometry[3] <= 8192, "video size")
        align = values(entries[0], "alignment")
        require(align in ([1, 1], [2, 2]) and all(values(e, "alignment") == align and
                values(e, "block-size") == [16, 16] for e in entries), "video block geometry")
        row = {"mime": entries[0].attrib["type"], "size": geometry, "alignment": align[0]}
        for key in ("block-count", "blocks-per-second", "bitrate", "frame-rate"):
            low, high = zip(*(values(e, key) for e in entries), strict=True)
            require(0 < max(low) <= min(high) <= 0xffffffff, "common " + key)
            row[key] = [max(low), min(high)]
        result[name.removeprefix("c2.qti.")] = row
    require(len(result) == 8, "ordinary video codec set")
    return result


def wireless(volume, spec):
    require(spec["partition"] == "modem" and spec["directory"] == "fig" and not spec["selected"]
            and (spec["pci_vendor"], spec["pci_device"]) == (0x17cb, 0x1111), "FIG source")
    cluster, size = volume.files[spec["directory"]]
    require(not size, "expected FIG directory")
    files = volume.entries(volume.chain(cluster, 1 << 20))
    boards = sorted(name for name in files if name.startswith("bd_madrid"))
    families = [name for row in spec["families"] for name in row]
    require(len(files) == 70 and boards == sorted(spec["boards"]) and len(boards) == 4
            and len(set(families)) == len(families) == 8 and set(families) <= files.keys(),
            "FIG candidates")
    # Fingerprint every directory entry even though most are not Madrid boards.
    digests = {name: fingerprint(volume.contents(files[name])) for name in sorted(files)}
    retained = {"modem/image/fig/" + name: digests[name] for name in boards + families}
    return {"entries": len(files), "selected": False, "board_candidates": boards,
            "index_sha256": sha256(json.dumps(digests, sort_keys=True).encode()).hexdigest(),
            "candidates": retained}


def scan(ota, reader):
    inventory = tomllib.loads((DEVICE / "firmware.toml").read_text("utf8"))
    pinned = json.loads((DEVICE / inventory["reference"]["hash_manifest"]).read_bytes())
    with ota.open("rb") as src:
        records, begin, end, digest = metadata(src)
        require(digest == pinned["metadata_sha256"], "wrong OTA metadata")
        parts = {name: Partition(src, records[name], begin, end) for name in
                 ("uefi_dtb", "vendor_dlkm", "vendor", "odm", "modem", "modemfirmware")}
        report = {"metadata_sha256": digest, "uefi": uefi_maps(parts["uefi_dtb"]),
                  "partition_pins": {name: part.digest for name, part in parts.items()}}
        groups, split, touch = {}, {}, {}
        for endpoint in inventory["endpoint"]:
            if "configuration" in endpoint:
                names = endpoint["firmware"] + [endpoint["configuration"]]
                groups[endpoint["node"]] = ["odm/firmware/" + key + ".bin" for key in names]
                groups[endpoint["node"]].append("odm/firmware/" + endpoint["thp"] + ".cfg")
                for path, kind in zip(groups[endpoint["node"]], ("firmware", "configuration", "thp"), strict=True):
                    touch[path] = (kind, endpoint["family"])
            else:
                name = endpoint["partition"]
                volume = Fat16(parts[name])
                for mdt in endpoint["firmware"]:
                    pattern = re.escape(Path(mdt).stem) + r"\.b[0-9]+"
                    chunks = {p: fingerprint(volume.member(p)) for p in sorted(volume.files)
                              if re.fullmatch(pattern, p)}
                    require(chunks, "missing PAS segments")
                    split[name + "/image/" + mdt] = {
                        **fingerprint(volume.member(mdt)), "segment_count": len(chunks),
                        "segment_bytes": sum(c["bytes"] for c in chunks.values()),
                        "segment_index_sha256": sha256(json.dumps(chunks, sort_keys=True).encode()).hexdigest()}
        report["pas"] = split
        report["wireless"] = wireless(Fat16(parts["modem"]), inventory["wireless"])
        groups.update(inventory["files"])
        configs = parts["odm"].erofs(reader, "/lib64/camera").split(b"\0")
        actual = {"odm/lib64/camera/" + p.decode("ascii") for p in configs
                  if p.startswith(b"com.qti.sensormodule.madrid_") and p.endswith(b".bin")}
        require(actual == set(groups["camera_modules"]) and len(actual) == 9, "Madrid sensor module set")
        matches, sensors, video, audio = {}, {}, {}, {}
        graphics, kgsl = {}, None
        for group, files in groups.items():
            matches[group] = {}
            for name in files:
                partition, relative = name.split("/", 1)
                require(".." not in Path(relative).parts and not relative.startswith("/"), "firmware path")
                data = parts[partition].erofs(reader, "/" + relative)
                require(data, "empty file " + name)
                item = fingerprint(data)
                if name in touch:
                    item.update(touch_header(data, *touch[name]))
                elif group == "audio":
                    item.update(amplifier_container(data))
                elif group == "audio_policy":
                    audio[name] = data
                elif group == "camera_modules":
                    item.update(sensor_module(data, Path(name).name))
                elif group == "haptic_candidates" and Path(name).name.startswith("haptic_ram"):
                    item.update(haptic_ram(data))
                elif group == "android_modules":
                    item.update(module_identity(data, inventory["module_markers"].get(Path(name).name)))
                    if name == "vendor_dlkm/lib/modules/msm_kgsl.ko":
                        kgsl = data
                elif group == "gpu_candidates":
                    graphics[name] = data
                elif group == "sensor_registry":
                    sensors[Path(name).name] = data
                elif group == "video_limits":
                    video[Path(name).name] = data
                matches[group][name] = item
        report["files"] = matches
        report["ssc"] = sensor_registry(sensors)
        report["speaker"] = policy(audio, matches["audio"]["odm/firmware/tfa98xx.cnt"])
        report["video"] = codec_limits(video)
        report["adreno"] = gen8.inventory(graphics, kgsl)
        return report


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("ota", type=Path)
    cli.add_argument("--reader", type=Path, required=True, help="compiled tools/erofs reader")
    cli.add_argument("--report", type=Path, help="write a new report instead of comparing with the checked-in one")
    args = cli.parse_args()
    data = scan(args.ota, args.reader.resolve(strict=True))
    if args.report:
        with args.report.open("x", encoding="utf8", newline="\n") as stream:
            stream.write(json.dumps(data, indent=2, sort_keys=True) + "\n")
    else:
        require(data == json.loads((DEVICE / "evidence/firmware.json").read_bytes()), "firmware inventory drift")
    count = sum(len(files) for files in data["files"].values())
    segments = sum(group["segment_count"] for group in data["pas"].values())
    print(f"{count} EROFS files, {len(data['pas'])} MDT files, {segments} segments, "
          f"{data['uefi']['tree_count']} UEFI trees, {data['wireless']['entries']} FIG members")


if __name__ == "__main__":
    main()

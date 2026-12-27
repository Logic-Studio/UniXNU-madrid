"""Exercise Madrid camera metadata parsing on private OTA data. No files are exported."""
import argparse
import json
from pathlib import Path
import struct

from camera import sensor_module
from firmware import Partition, fingerprint
from stock import metadata
from wiring import DEVICE, require


def malformed(raw, name):
    # Use only offsets from a previously validated, hash-matched record.
    sections = {t: base for t, base, _ in struct.iter_unpack("<III", raw[168:228])}
    main, refs = sections[1], sections[3]
    cfg = main + struct.unpack_from("<I", raw, refs+12)[0]
    positions = [
        0, 28, 32, 40, 88, 160, 164, 168, 172, 176, 196, 212, 224,
        sections[0]+32, sections[0]+64, refs+16, refs+20, main+56,
        main+104, main+108, main+112, main+119, main+123, main+124,
        cfg, cfg+4, cfg+14, cfg+46, cfg+62, cfg+70, cfg+86, cfg+126,
        cfg+130, cfg+134, sections[4]+44,
    ]

    def reject(data, field):
        try:
            sensor_module(data, name)
        except ValueError:
            return
        raise AssertionError(f"{name} accepted invalid {field}")

    copy = bytearray(raw)
    for offset in positions:
        copy[offset] ^= 1
        reject(copy, f"byte at {offset}")
        copy[offset] ^= 1
    cuts = [0, 1, 200, 227, 228, refs, main, cfg, cfg+265, len(raw)-1]
    for length in cuts:
        reject(copy[:length], f"length {length}")
    require(copy == raw, "camera mutation fixture")
    return len(positions) + len(cuts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ota", type=Path)
    parser.add_argument("--reader", type=Path, required=True)
    args = parser.parse_args()
    reader = args.reader.resolve(strict=True)
    inventory = json.loads((DEVICE / "evidence/firmware.json").read_bytes())
    files = inventory["files"]["camera_modules"]
    rejected = 0
    with args.ota.open("rb") as src:
        records, begin, end, digest = metadata(src)
        require(digest == inventory["metadata_sha256"], "camera OTA")
        part = Partition(src, records["odm"], begin, end)
        require(part.digest == inventory["partition_pins"]["odm"] and len(files) == 9, "camera partition")
        for key, entry in files.items():
            path = key.removeprefix("odm")
            require(path.startswith("/lib64/camera/") and ".." not in path, "camera path")
            raw = part.erofs(reader, path)
            name = Path(key).name
            require(fingerprint(raw) | sensor_module(raw, name) == entry, "module identity")
            rejected += malformed(raw, name)
    print(f"{len(files)} camera modules, {rejected} malformed copies rejected")


if __name__ == "__main__":
    main()

"""D93AP SHNGROOT v1 pins for the optional, single-device QEMU build."""
import hashlib
import json
from pathlib import Path
import struct
import tomllib
import uuid

from check_board import ROOT, PROFILE
from extract import check
import packed_userdata
from root_media import WINDOWS, root_uuid


def pins():
    profile = tomllib.loads((ROOT / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))
    root_uuid(profile)
    reference = json.loads((ROOT / "evidence/packed-userdata.json").read_bytes())["container"]
    total, layout = packed_userdata.layout(WINDOWS)
    check(total == reference["image_bytes"] and layout == reference["windows"], "unreviewed windows")
    head = bytearray(4096)
    struct.pack_into("<8sIIQ", head, 0, b"SHNGROOT", 1, 2, total)
    for index, row in enumerate(layout):
        struct.pack_into("<32sQQII32s40s", head, 24 + index * 128, row["name"].encode(),
                         row["offset"], row["size"], 512, 1, bytes.fromhex(row["sha256"]), bytes(40))
    head[4064:] = hashlib.sha256(head[:4064]).digest()
    check(hashlib.sha256(head).hexdigest() == reference["manifest_sha256"] and
          packed_userdata.manifest(head, WINDOWS) == layout, "unexpected official header")
    return reference, head


def generate(folder):
    ref, head = pins()

    def octets(digest):
        return "{" + ", ".join(f"0x{b:02x}" for b in bytes.fromhex(digest)) + "}"

    lines = ["static constexpr MadridLayout::Profile madridProfile = {",
             "    " + octets(ref["manifest_sha256"]) + ",", "    {"]
    for row in ref["windows"]:
        name = row["name"]
        identity = str(uuid.UUID(WINDOWS[name]["uuid"])).upper()
        lines.append(f'        {{"{name}", {row["size"]}ULL, "{identity}", {octets(row["sha256"])} }},')
    (Path(folder) / "MadridRootPins.h").write_text("\n".join(lines + ["    }", "};", ""]), encoding="ascii")
    return head


def stage_driver(source, folder):
    """Apply the board's transport additions only to a disposable source file."""
    import subprocess
    import tempfile

    here = Path(__file__).resolve().parent
    original = source.read_bytes()
    abi = json.loads((ROOT / "evidence/d93-storage-abi.json").read_bytes())["storage_objects"]
    check(hashlib.sha256(original).hexdigest() == abi["driver_source"], "different VirtIO driver")
    folder.mkdir()
    target = folder / source.name
    generate(folder)
    patch = here / "virtio-shngroot.patch"
    with tempfile.TemporaryDirectory(prefix="madrid-virtio-") as tmp:
        path = Path(tmp) / source.name
        path.write_bytes(original)
        for flags in (["--check"], []):
            subprocess.run(["git", "-c", "core.autocrlf=false", "apply", "--whitespace=error", *flags, patch], cwd=tmp, check=True)
        staged = path.read_bytes()
    check(staged.count(b'#include "MadridVirtioWindows.inc"') == 1, "missing partition support")
    for first, last in ((b"bool NativeVirtioBlock::authenticatesVolume(",
                         b"IOReturn NativeVirtioBlock::readRawSectors("),
                        (b"bool NativeVirtioBlock::configureQueue()", b"bool NativeVirtioBlock::authenticatesVolume("),
                        (b"IOReturn NativeVirtioBlock::doAsyncReadWrite(", b"void NativeVirtioBlock::stop(")):
        begin, end = original.index(first), original.index(last)
        check(begin < end and staged.count(original[begin:end]) == 1, "unexpected driver control change " + first.decode())
    check(source.read_bytes() == original, "upstream source modified")
    target.write_bytes(staged)
    return target

"""Measure the initial dyld entry on the two original D93AP OS images, read-only."""
import argparse
import json
import os
from pathlib import Path
import re
import struct
import sys

from extract import check
import launchd_media as media

PAGE = 1 << 14
WINDOW = 32
EVIDENCE = Path(__file__).resolve().parents[1] / "evidence"


def source(profile):
    release = media.release_inputs(profile)
    build = release["build"]
    pair = json.loads((EVIDENCE / f"launchd-pair-{build}.json").read_bytes())
    check(pair["inspection"] == "offline" and pair["build"] == build
          and pair["version"] == release["version"]
          and pair["volumes"] == {k: v["sha256"] for k, v in release["volumes"].items()},
          "wrong dyld media pair")
    if profile == media.PROFILE:
        guest = json.loads((EVIDENCE / "launchd-media.json").read_bytes())
        check(all(guest[k] == pair[k] for k in ("dyld", "launchd", "build", "volumes")),
              "different guest startup files")
    return release["volumes"]["OS"], pair


def layout(data, entry, text, code):
    """The first instruction must fall through. Its entire window must be on the same page."""
    check(text["fileoff"] == 0 and text["va"] % PAGE == 0 and
          struct.unpack_from("<II", data, text["command_offset"] + 56) == (5, 5), "expected RX text")
    check(0 < entry <= text["filesize"] - WINDOW and text["filesize"] <= len(data)
          and entry % 4 == 0 and entry % PAGE + WINDOW <= PAGE
          and code["va"] <= text["va"] + entry <= code["va"] + code["size"] - WINDOW,
          "unsafe dyld entry window")
    word, = struct.unpack_from("<I", data, entry)
    check(word & 0xff800000 == 0x91000000, "expected ADD (immediate) at dyld entry")
    return media.digest(data[entry:entry + WINDOW])


def measure(profile, disk, tool):
    from kc_image import Image
    pin, pair = source(profile)
    before = disk.stat()
    check(disk.is_file() and not disk.is_symlink() and before.st_size == pin["size"]
          and media.sha(disk) == pin["sha256"], "wrong original OS image")
    data = media.read_file(tool, disk, "usr/lib/dyld")
    now = disk.stat()
    check(os.path.samestat(before, now) and before.st_mtime_ns == now.st_mtime_ns
          and now.st_size == before.st_size, "OS changed during measurement")
    info = media.inspect_macho(data, loader=True)
    check(info == pair["dyld"], "unexpected loader")
    image = Image(data)
    text, = [s for s in image.segments if s["name"] == "__TEXT"]
    code, = [s for s in image.sections if (s["segment"], s["name"]) == ("__TEXT", "__text")]
    digest = layout(data, info["entry_offset"], text, code)
    return dict(build=pair["build"], os_sha256=pin["sha256"], dyld_sha256=info["sha256"],
                entry_offset=info["entry_offset"], entry32_sha256=digest)


def reference(profile=media.PROFILE):
    pin, pair = source(profile)
    item = json.loads((EVIDENCE / "dyld-entry.json").read_bytes())[pair["build"]]
    offset = item["entry_offset"]
    check(item["build"] == pair["build"] and item["os_sha256"] == pin["sha256"]
          and item["dyld_sha256"] == pair["dyld"]["sha256"] and offset == pair["dyld"]["entry_offset"]
          and 0 < offset <= pair["dyld"]["bytes"] - WINDOW and offset % 4 == 0
          and offset % PAGE + WINDOW <= PAGE and re.fullmatch("[a-f0-9]{64}", item["entry32_sha256"]),
          "unmatched dyld entry evidence")
    return item


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--profile", choices=media.PHONES, required=True)
    for option in ("upstream", "os", "sevenzip"):
        cli.add_argument("--" + option, type=Path, required=True)
    args = cli.parse_args()
    sys.path.insert(0, str(args.upstream.resolve(strict=True) / "kits/XnuPrelink"))
    print(json.dumps(measure(args.profile, args.os, args.sevenzip.resolve(strict=True)), indent=2, sort_keys=True))

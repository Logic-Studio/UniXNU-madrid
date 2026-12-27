"""Enforce one signing granule for a Madrid runtime request or a new developer-built binary."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

from wiring import DEVICE, require

PAGE = 16384


def validate(request, environment):
    require(request.get("target") == "ios27" and request.get("gpu_backend") == "native", "runtime backend")
    require(request.get("page_size") == PAGE and environment.get("UNIXNU_PAGE_SIZE") == str(PAGE),
            "runtime page size")
    require(not request.get("skip_setup"), "initial setup must remain enabled")


def check_native_provider(board, catalog):
    metal, = [c for c in catalog["component"] if c["id"] == "NativeMetal"]
    require("NativeMetal" in board["components"]["include"] and
            any("Adreno 850" in hardware for hardware in metal.get("hardware", ())) and
            "Adreno740" not in metal.get("dependencies", ()),
            "NativeMetal needs an Adreno 850 provider before GPU runtime assembly")


def sign(path):
    # This mode is only for *new*, unsigned developer products. Never re-sign IPSW members.
    require(path.is_file() and not path.is_symlink(), "expected one regular file")
    inspect = ["codesign", "--display", "--verbose=4", path]
    before = subprocess.run(inspect, capture_output=True, text=True, env={**os.environ, "LC_ALL": "C"})
    require(before.returncode != 0 and "not signed at all" in before.stderr, "new unsigned Mach-O required")
    subprocess.run(["codesign", "--sign", "-", "--pagesize", str(PAGE), "--digest-algorithm", "sha256",
                    "--identifier", "org.unixnu.madrid." + path.stem, path], check=True)
    subprocess.run(["codesign", "--verify", "--strict", path], check=True)
    detail = subprocess.run(inspect, capture_output=True, text=True, check=True).stderr
    require(re.search(r"(?m)^Page size=16384$", detail), "unexpected CodeDirectory page size")
    digest = re.search(r"(?m)^CDHash=([0-9a-f]{40})$", detail)
    require(digest is not None, "missing verified CDHash")
    return {"name": path.name, "pagesize": PAGE, "cdhash": digest[1]}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--request", type=Path)
    mode.add_argument("--sign-new", type=Path)
    args = cli.parse_args()
    if args.sign_new:
        print(json.dumps(sign(args.sign_new.absolute())))
    else:
        request = json.loads(args.request.read_bytes())
        validate(request, os.environ)
        if request.get("gpu_addon_enabled", True):
            check_native_provider(tomllib.loads((DEVICE / "board.toml").read_text("utf8")),
                                  tomllib.loads((DEVICE.parent / "UniXNU/components.toml").read_text("utf8")))
        tool = Path(request["tree"]) / "scripts/build-boot-runtime.py"
        subprocess.run([sys.executable, tool, "--request", args.request], check=True)


if __name__ == "__main__":
    main()

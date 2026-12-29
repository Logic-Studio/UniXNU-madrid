"""Prepare raw V57AP media from the seven cached UniXNU inputs and keep a digest receipt."""
import argparse
from contextlib import nullcontext
from hashlib import file_digest, sha256, sha384
import json
from pathlib import Path
import platform
import plistlib
import re
import subprocess
import sys
import tempfile
import tomllib
import zipfile

import volumes
import verify_ipsw
from check_board import UPSTREAM
from wiring import require

OS = tomllib.loads(verify_ipsw.PROFILE.read_text("utf8"))


def unchanged(before, path):
    after = path.stat()
    return (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) == (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)


def check_cache(cache, members):
    inputs = {}
    for key, (member, expected, _) in members.items():
        name = Path(member).name
        source = cache/name
        before = source.stat()
        digest = sha256()
        original = sha384() if key in verify_ipsw.IM4P_KEYS else None
        with source.open("rb") as f:
            while block := f.read(8 << 20):
                digest.update(block)
                if original is not None:
                    original.update(block)
        require(unchanged(before, source) and digest.hexdigest() == OS["ipsw"]["sha256"][name], key+" cache digest")
        inputs[key] = dict(name=name, bytes=before.st_size, sha256=digest.hexdigest())
        if original is not None:
            require(original.digest() == expected, key+" BuildManifest")
            inputs[key]["im4p_sha384"] = original.hexdigest()
    with (cache/"kernelcache.decompressed").open("rb") as f:
        kernel = file_digest(f, "sha256").hexdigest()
    require(kernel == OS["kernel"]["prelink"]["kernelcache_sha256"], "decompressed kernelcache")
    return dict(inputs=inputs, kernelcache_sha256=kernel)


def read_disk(image, directory, size, expected, apple):
    """Use UniXNU for both UDRW and chunked UDIF. Never duplicate a raw image."""
    require(image.size == size, "raw disk size")
    source = Path(image.path)
    raw = source if image.chunks is None else directory/(source.name+".raw")
    before = source.stat()
    digest, manifest, length = sha256(), sha384(), 0
    with (nullcontext(directory) if raw == source else tempfile.TemporaryDirectory(dir=directory)) as stage:
        partial = Path(stage)/"disk"
        with (nullcontext(None) if raw == source else partial.open("xb")) as out:
            for block in image.blocks():
                length += len(block)
                require(length <= size, "UDIF extent")
                digest.update(block)
                manifest.update(block)
                if out is not None:
                    out.write(block)
        require(unchanged(before, source) and length == size and digest.hexdigest() == expected and
                manifest.digest() == apple, "raw disk digest")
        if raw != source:
            # Exclusive creation also protects a previous run if two conversions race.
            raw.hardlink_to(partial)
    return dict(name=raw.name, bytes=length, sha256=digest.hexdigest(), raw_sha384=manifest.hexdigest(),
                format="UDRW" if image.chunks is None else "UDIF")


def prepare(args):
    sys.path.insert(0, str(args.upstream/"scripts"))
    from unixnu import ipsw, udif

    spec = OS["ipsw"]
    with (args.ipsw.open("rb") if args.ipsw else ipsw.RangeFile(spec["url"])) as stream, zipfile.ZipFile(stream) as z:
        manifest = plistlib.loads(z.read("BuildManifest.plist"))
        members = verify_ipsw.selected(z, spec, verify_ipsw.customer_manifests(manifest, spec))
    result = dict(product=spec["product"], build=spec["build"], disks={}, **check_cache(args.cache, members))
    if args.decoded is None:
        require(platform.system() == "Linux", "use Linux for ipsw fw aea or supply --decoded")
        version = subprocess.check_output([args.tool, "version"], stderr=subprocess.STDOUT, text=True)
        require(re.search(r"\bVersion:\s*v?3\.1\.758\b", version), "ipsw v3.1.758")
        result["decoder"] = "Linux ipsw v3.1.758"
    for key, (name, size) in zip(verify_ipsw.IMAGE_KEYS, volumes.IMAGES, strict=True):
        container = args.cache/Path(members[key][0]).name
        plain = (args.decoded or args.output)/container.stem
        if args.decoded is None:
            require(not plain.exists() and not plain.is_symlink(), "use a fresh output directory")
            subprocess.run([args.tool, "fw", "aea", container, "-o", args.output], check=True)
        result["disks"][key] = read_disk(udif.Image(plain), args.output, size, OS["root"][name+"_image_sha256"],
                                          members[key][1])
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--cache", type=Path, required=True, help="UniXNU ipsw fetch cache for 24A446")
    cli.add_argument("--output", type=Path, required=True, help="directory for inputs.json and generated disks")
    cli.add_argument("--ipsw", type=Path, help="local source for the manifest, otherwise use the profile URL")
    cli.add_argument("--upstream", type=Path, default=UPSTREAM)
    cli.add_argument("--tool", default="ipsw", help="Linux ipsw v3.1.758 executable")
    cli.add_argument("--decoded", type=Path, help="directory with both existing ipsw fw aea outputs")
    args = cli.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    receipt = args.output/"inputs.json"
    require(not receipt.exists(), "use a new receipt path")
    result = prepare(args)
    with receipt.open("x", encoding="utf8") as out:
        json.dump(result, out, indent=2, sort_keys=True)
        out.write("\n")
    print(receipt)

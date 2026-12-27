"""Obtain the pinned V57AP members through UniXNU. Keep every Apple file in the staging cache."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tomllib
from types import SimpleNamespace

from check_board import UPSTREAM
from verify_ipsw import PROFILE, fileset
from wiring import require


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, default=UPSTREAM)
    parser.add_argument("--ipsw", help="local restore image, otherwise use the pinned URL")
    args = parser.parse_args()
    tree = args.upstream.resolve()
    sys.path.insert(0, str(tree / "scripts"))
    from unixnu.ipsw import Ipsw, kernelcache

    board = tomllib.loads(PROFILE.read_text("utf8"))
    spec = board["ipsw"]
    ctx = SimpleNamespace(board=board, out_root=tree / "out")
    source = Ipsw(ctx, spec=args.ipsw or spec["url"])
    members = {}
    for key in spec["fetch"]:
        file = source.extract(key)
        data = file.read_bytes()
        require(hashlib.sha256(data).hexdigest() == spec["sha256"][file.name], key + " SHA-256")
        require(hashlib.sha384(data).digest() == source.identity["Manifest"][key]["Digest"], key + " SHA-384")
        members[key] = file
    subprocess.run([sys.executable, tree / "scripts/bundle-ipsw-trust.py", source.cache / "trust.bundle",
                    members["StaticTrustCache"], members["Cryptex1,SystemTrustCache"]], check=True)
    trust = source.cache / "trust.bundle"
    meta = json.loads((source.cache / "trust.bundle.json").read_bytes())
    digest = hashlib.sha256(trust.read_bytes()).hexdigest()
    require(meta["entries"] == [3825, 131] and meta["modified"] is False and
            meta["bundle_sha256"] == digest and board["payload"]["trust_cache_sha256"] == [digest],
            "V57AP unmodified trust bundle")
    cache = kernelcache(ctx, source)
    print(fileset(cache, board["kernel"]["prelink"], tree))


if __name__ == "__main__":
    main()

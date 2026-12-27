"""Validate a local Madrid IPSW against the profile and upstream's actual extractor."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
COMPONENTS = ("KernelCache", "DeviceTree", "StaticTrustCache", "Cryptex1,SystemTrustCache")
VOLUMES = ("OS", "Cryptex1,SystemOS")


def check_profile(spec):
    pins = spec.get("sha256")
    if not isinstance(pins, dict) or len(pins) != len(COMPONENTS + VOLUMES):
        raise ValueError("ipsw.sha256 must map each required member basename to a digest")
    if tuple(spec.get("fetch", ())) != COMPONENTS:
        raise ValueError("expected kernel, device tree and both trust caches")
    for digest in [spec.get("archive_sha256"), *pins.values()]:
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError("expected lowercase SHA-256")
    if any(Path(name).name != name for name in pins):
        raise ValueError("UniXNU looks up basenames")


def verify_member(data, pin, manifest_digest):
    if hashlib.sha256(data).hexdigest() != pin:
        raise ValueError("component differs from the profile")
    if hashlib.sha384(data).digest() != manifest_digest:
        raise ValueError("component differs from BuildManifest")


def verify(ipsw, spec):
    identity = ipsw.identity
    if identity["Info"].get("Variant") != "Customer Erase Install (IPSW)":
        raise ValueError("unexpected BuildIdentity variant")
    names = {key: Path(ipsw.member(key)).name for key in COMPONENTS}
    volumes = {Path(ipsw.member(key)).name for key in VOLUMES}
    if set(names.values()) | volumes != set(spec["sha256"]):
        raise ValueError("BuildIdentity and pinned member set differ")
    for volume, cache in (("OS", "StaticTrustCache"), ("Cryptex1,SystemOS", "Cryptex1,SystemTrustCache")):
        member = ipsw.member(volume)
        if not ipsw.zip.getinfo(member).file_size or names[cache] != Path(member).name + ".trustcache":
            raise ValueError(f"unexpected volume or cache pairing for {volume}")
    for key, name in names.items():
        data = ipsw.extract(key).read_bytes()
        verify_member(data, spec["sha256"][name], identity["Manifest"][key].get("Digest"))
        print(key, name, len(data), "bytes verified")


def volume_pins(ipsw, spec):
    """Check the two original ZIP members in place without writing large files."""
    result = {}
    for component in VOLUMES:
        member = ipsw.member(component)
        with ipsw.zip.open(member) as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        if actual != spec["sha256"][Path(member).name]:
            raise ValueError("volume archive differs from profile: " + component)
        result[component] = actual
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True, help="trusted UniXNU checkout")
    parser.add_argument("--ipsw", type=Path, required=True, help="local, unmodified iPhone17,1 IPSW")
    parser.add_argument("--os", choices=("ios-27.0.1-24A446", "ios-26.5-23F77"),
                        help="check an explicit Madrid phone build, defaulting to the board profile")
    args = parser.parse_args()
    upstream = args.upstream.resolve(strict=True)
    archive = args.ipsw.resolve(strict=True)
    revision = subprocess.check_output(["git", "-C", upstream, "rev-parse", "HEAD"], text=True).strip()
    if subprocess.check_output(["git", "-C", upstream, "status", "--porcelain", "--", "scripts/unixnu"]):
        raise ValueError("upstream Python package has local changes")
    print("UniXNU", revision)
    board = tomllib.loads((ROOT / "board.toml").read_text(encoding="utf-8"))
    profile = ROOT / "os-profiles" / (args.os or board["board"]["os_profile"]) / "profile.toml"
    settings = tomllib.loads(profile.read_text(encoding="utf-8"))
    spec = settings["ipsw"]
    check_profile(spec)
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != spec["archive_sha256"]:
            raise ValueError("IPSW archive digest mismatch")
    sys.path.insert(0, str(upstream / "scripts"))
    from unixnu.ipsw import Ipsw
    with tempfile.TemporaryDirectory() as scratch:
        ipsw = Ipsw(SimpleNamespace(out_root=Path(scratch), board=settings), str(archive))
        with ipsw.stream, ipsw.zip:
            verify(ipsw, spec)
            for key in volume_pins(ipsw, spec):
                print(key, "archive member verified")
    print(spec["product"], spec["build"], "archive and component checks passed")


if __name__ == "__main__":
    main()

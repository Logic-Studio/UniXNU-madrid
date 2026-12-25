"""Reuse a reviewed Actions artifact only while the exact policy inputs are available."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from media import DEVICE, check_profile, require, sha


def restore(pin, upstream, destination):
    def rev(tree, name):
        return subprocess.check_output(["git", "-C", tree, "rev-parse", name], text=True).strip()

    if rev(upstream, "HEAD") != pin["policy"]["upstream"] or any(
            rev(DEVICE, "HEAD:" + path) != blob for path, blob in pin["inputs"].items()):
        return False
    with tempfile.TemporaryDirectory() as tmp:
        cache = Path(tmp) / "policy.zip"
        with cache.open("xb") as output:
            result = subprocess.run(["gh", "api", f"repos/Logic-Studio/UniXNU-madrid/actions/artifacts/{int(pin['artifact'])}/zip"],
                                    stdout=output, timeout=150)
        if result.returncode:
            return False  # Normal after Actions retention expires.
        require(sha(cache) == pin["archive_sha256"], "policy archive digest mismatch")
        with ZipFile(cache) as archive:
            info = json.loads(archive.read("media.json"))
            require(info == pin["policy"], "different policy record")
            check_profile(info)
            destination.mkdir()
            for name in ("media.json", "kernel.macho.vroot", "RootAnchor.o"):
                (destination / name).write_bytes(archive.read(name))
        require(sha(destination / "kernel.macho.vroot") == info["bundle"] and
                sha(destination / "RootAnchor.o") == info["anchor_object"], "wrong sidecar or public anchor")
        return True


if __name__ == "__main__":
    pin = json.loads((DEVICE / "evidence/qemu-root.json").read_bytes())
    try:
        hit = restore(pin, Path(sys.argv[1]), Path(sys.argv[2]))
    except (FileNotFoundError, subprocess.TimeoutExpired):
        hit = False
    print("restored=" + str(hit).lower())

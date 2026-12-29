"""Replay the UFS guest with two generated LUNs, never a host or system disk."""
from contextlib import redirect_stdout
import io
from pathlib import Path
import subprocess
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import ufs
import virtio_guest


def run(work, qemu, elf):
    version = subprocess.check_output([qemu, "--version"], text=True, timeout=10).splitlines()[0]
    legacy = version.startswith("QEMU emulator version 8.2.")
    cases = {}
    for name in (("length",) if legacy else ("read", "backup")):
        folder = work/name
        folder.mkdir()
        with redirect_stdout(io.StringIO()):
            log, disks = ufs.run(folder, qemu, elf, bad_backup=name == "backup")
        ufs.require(disks == ufs.disk_hashes(name), "unexpected UFS fixture")
        cases[name] = ufs.check(log, name)
        for file in disks:
            (folder/file).unlink()
    return dict(cases=cases, read_passed=not legacy, legacy_rejection_only=legacy, synthetic=True)


if __name__ == "__main__":
    virtio_guest.main("ufs_probe", __doc__, lambda: ["ufs", "ufs-lu", "ufs-lu"], ufs.build, run, board=False)

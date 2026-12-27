"""Print active APFS volume features for the two pinned D93AP restore disks."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat

from check_variants import PHONES
from extract import check
from launchd_media import release_inputs
from root_media import inspect_apfs


def inspect(path, pin):
    size = pin["size"]
    check(path.is_file() and not path.is_symlink() and size > 0 and not size % 4096,
          "expected a regular raw volume file")
    with path.open("rb") as disk:
        before = os.fstat(disk.fileno())
        check(stat.S_ISREG(before.st_mode) and size == before.st_size, "different volume length")
        digest = hashlib.file_digest(disk, "sha256").hexdigest()
        check(digest == pin["sha256"], "different raw volume hash")
        disk.seek(0)
        expected = pin["apfs"]
        active = inspect_apfs(disk, {"blocks": size // 4096, "uuid": expected["uuid"]})
        check(all(active[key] == value for key, value in expected.items()), "different active checkpoint")
        for after in (os.fstat(disk.fileno()), path.stat()):
            check(os.path.samestat(before, after) and before.st_size == after.st_size
                  and before.st_mtime_ns == after.st_mtime_ns, "volume changed while reading")
    fields = ("xid", "features", "system_inode_space", "incompatible_features", "role", "group",
              "root_to_xid", "snap_meta_ext_oid", "snapshots", "sealed_flag")
    return dict(apsb=active["checkpoint"]["apsb"], sha256=digest, **{k: active[k] for k in fields})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PHONES, required=True)
    parser.add_argument("--os", type=Path, required=True)
    parser.add_argument("--systemos", type=Path, required=True)
    args = parser.parse_args()
    source = release_inputs(args.profile)
    paths = {"OS": args.os, "SystemOS": args.systemos}
    rows = {k: inspect(paths[k], spec) for k, spec in source["volumes"].items()}
    print(json.dumps({source["build"]: rows}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

"""Compare V57AP restore metadata with a stopped QEMU boot, without changing either input."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import boot_events
from ipsw_media import OS
from check_board import PROFILE, UPSTREAM
from wiring import require


def restore_handoff(blob):
    """Read a restore ADT. Bit 31 in the IM4P lengths is absent from live ADTs."""
    chosen = "/device-tree/chosen"
    wanted = {chosen, chosen+"/memory-map", chosen+"/boot-object-manifests"}
    nodes = {}
    seen = set()

    def read(at, parent, depth):
        require(depth < 64 and at + 8 <= len(blob), "restore ADT node")
        count, children = struct.unpack_from("<II", blob, at)
        at += 8
        values = {}
        for _ in range(count):
            require(at + 36 <= len(blob), "short restore ADT property")
            key, flags = struct.unpack_from("<32sI", blob, at)
            key = key.rstrip(b"\0").decode("ascii")
            size = flags & 0x7fffffff
            at += 36
            end = at + ((size + 3) & ~3)
            require(key and "\0" not in key and key not in values and end <= len(blob), "restore ADT property")
            values[key] = blob[at:at+size]
            at = end
        name = values.get("name", b"").rstrip(b"\0").decode("ascii")
        path = parent + "/" + name
        require(name and "/" not in name and "\0" not in name and path not in seen, "restore ADT path")
        seen.add(path)
        if path in wanted:
            nodes[path] = values
        for _ in range(children):
            at = read(at, path, depth+1)
        return at

    require(read(0, "", 0) == len(blob) and chosen in nodes, "restore ADT extent")
    result = boot_events.handoff(nodes, None)
    del result["os_root_match"]  # The restore tree has no runtime target to compare.
    match = nodes[chosen].get("root-matching")
    result.update(root_matching_bytes=len(match or b""), root_matching_populated=bool(match and any(match)))
    return result


def restore_tree(path, upstream):
    sys.path.insert(0, str(upstream / "scripts"))
    import lzfse
    from unixnu.ipsw import im4p_payload

    raw = path.read_bytes()
    digest = sha256(raw).hexdigest()
    require(digest == OS["ipsw"]["sha256"]["DeviceTree.v57ap.im4p"], "V57AP restore DeviceTree")
    return dict(im4p_sha256=digest, **restore_handoff(lzfse.decompress(im4p_payload(raw))))


def review(boot, files, tree):
    require(boot["profile"] == PROFILE and boot["restore_archive_sha256"] == OS["ipsw"]["archive_sha256"]
            and boot["volumes_rechecked"] is True and boot["volumes"] == files["volumes"]
            and boot["trust_sha256"] == files["trust_sha256"] in OS["payload"]["trust_cache_sha256"],
            "use the same --restore-ipsw and --init-archiver run")
    records = {}
    for name in ("os", "systemos"):
        key = "v57" + name
        volume = boot["volumes"][key]
        require(volume["sha256"] == OS["root"][name+"_image_sha256"] and
                volume["uuid"] == OS["root"][name+"_volume_uuid"], name+" input identity")
        guest = (boot.get("block_reads") or {}).get("guest_apfs", {}).get(key)
        records[key] = dict(volume=volume, apfs=boot["apfs_layout"][key], guest=guest)
    # Leave missing or ambiguous captures unknown. A mount or a file inspected
    # offline cannot establish a successful ioctl, exec, or entry into EL0.
    observation = {k: boot[k] for k in ("revision", "kernel_sha256", "qemu", "synthetic_gpt", "live_handoff",
                                       "root_returns", "root_io", "boot_markers", "panic_observed", "init_program")}
    programs = {k: {field: files[k][field] for field in ("uuid", "bytes", "sha256")} for k in ("launchd", "dyld")}
    libraries = files.get("systemos_cache", {}).get("libraries")
    dependencies = None
    if libraries is not None:
        dependencies = dict(images=len(libraries["images"]), subcaches=len(libraries["subcaches"]),
                            commands=libraries["commands"], unindexed=libraries["unindexed"])
    return dict(profile=PROFILE, archive_sha256=boot["restore_archive_sha256"], trust_sha256=boot["trust_sha256"],
                restore_device_tree=tree, disks=records, guest=observation, offline_executables=programs,
                offline_libraries=dependencies)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--run", type=Path, required=True, help="v57ap.py output with --restore-ipsw and --init-archiver")
    cli.add_argument("--device-tree", type=Path, required=True, help="Original DeviceTree.v57ap.im4p (needs lzfse)")
    cli.add_argument("--output", type=Path, required=True)
    cli.add_argument("--upstream", type=Path, default=UPSTREAM)
    args = cli.parse_args()
    boot = json.loads((args.run/"observed.json").read_bytes())
    files = json.loads((args.run/"init-files.json").read_bytes())
    result = review(boot, files, restore_tree(args.device_tree, args.upstream))
    with args.output.open("x", encoding="utf8") as out:
        json.dump(result, out, sort_keys=True, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()

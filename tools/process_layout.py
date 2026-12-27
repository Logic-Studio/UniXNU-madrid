"""Export field offsets from the kernel's own BSD C build. Never link the probe."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from extract import check

FIELDS = {
    "proc": ("p_list.le_next", "p_proc_ro", "p_ppid", "p_puniqueid", "p_pid", "p_stat", "p_comm"),
    "proc_ro": ("pr_proc", "p_uniqueid", "p_idversion", "p_orig_ppid", "p_orig_ppidversion"),
}
HEADER = (0x4d505243, 1, 8)
MOUNT_FIELDS = {
    "mount": ("mnt_list.tqe_next", "mnt_list.tqe_prev", "mnt_flag",
              "mnt_vfsstat.f_fstypename", "mnt_vfsstat.f_mntonname",
              "mnt_vfsstat.f_mntfromname", "mnt_devvp"),
    "vnode": ("v_flag", "v_type", "v_id"),
}
MOUNT_HEADER = (0x4d564653, 1, 8)
VFS_FIELDS = {
    **MOUNT_FIELDS,
    "vfs_attr": ("f_supported", "f_active", "f_capabilities.capabilities[0]", "f_capabilities.valid[0]"),
}
VFS_HEADER = (MOUNT_HEADER[0], 2, 8)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def translation_unit(original, groups=FIELDS, header=HEADER):
    # The real BSD translation unit supplies all feature macros, typedefs
    # and nested groups. Rebuild a temporary object, retaining no BSD code.
    values = [hex(header[0]), str(header[1]), "sizeof(void *)"]
    for name, fields in groups.items():
        values.append(f"sizeof(struct {name})")
        for key in fields:
            values.extend([f"__builtin_offsetof(struct {name}, {key})", f"sizeof(((struct {name} *)0)->{key})"])
    constants = ""
    if "vfs_attr" in groups:
        constants = ('_Static_assert(VFSATTR_f_capabilities == (1ULL << 14) && VOL_CAPABILITIES_FORMAT == 0 &&\n'
                     '               VOL_CAP_FMT_VOL_GROUPS == 0x01000000 && VOL_CAP_FMT_SEALED == 0x02000000 &&\n'
                     '               MNT_SNAPSHOT == 0x40000000,\n'
                     '               "review root volume attribute bits");\n')
    return (f'#include "{original.as_posix()}"\n{constants}'
            '__attribute__((used, section("__DATA,__madrid_proc")))\n'
            'static const unsigned int madrid_proc_layout[] = {\n  ' + ",\n  ".join(values) + "\n};\n")


def command(record, source, output):
    args = record["arguments"]
    check(args.count(record["file"]) == args.count("-o") == 1 and "-c" in args, "wrong BSD compile record")
    result = []
    skip = False
    for value in args:
        if skip:
            skip = False
        elif value in ("-o", "-MF", "-MT", "-MQ", "-MJ", "-serialize-diagnostics"):
            skip = True
        elif value not in ("-MD", "-MMD", "-MP"):
            result.append(str(source) if value == record["file"] else value)
    return result + ["-fno-lto", "-o", str(output)]


def section(image):
    magic, cpu, subtype, kind, count, size = struct.unpack_from("<6I", image)
    check((magic, cpu, subtype & 255, kind) == (0xfeedfacf, 0x100000c, 2, 1), "expected arm64e object")
    offset, end = 32, 32 + size
    matches = []
    for _ in range(count):
        cmd, length = struct.unpack_from("<II", image, offset)
        check(8 <= length <= end - offset and end <= len(image), "bad load command")
        if cmd == 0x19:
            n, = struct.unpack_from("<I", image, offset + 64)
            check(length == 72 + n * 80, "malformed segment")
            for index in range(n):
                name, segment, _, size, at = struct.unpack_from("<16s16sQQI", image, offset + 72 + 80 * index)
                if (segment.rstrip(b"\0"), name.rstrip(b"\0")) == (b"__DATA", b"__madrid_proc"):
                    check(end <= at and at + size <= len(image), "truncated layout")
                    matches.append(image[at:at + size])
        offset += length
    check(offset == end and len(matches) == 1, "expected exactly one layout section")
    return matches[0]


def decode(raw, schema=FIELDS, header=HEADER, max_width=64):
    count = len(header) + sum(1 + 2 * len(fields) for fields in schema.values())
    check(len(raw) == 4 * count, "wrong field count")
    values = iter(struct.unpack("<" + "I" * count, raw))
    check(tuple(next(values) for _ in header) == header, "wrong BSD layout version")
    groups = {}
    for name, fields in schema.items():
        size = next(values)
        row = groups[name] = {"size": size}
        previous = 0
        for key in fields:
            offset, width = next(values), next(values)
            check(0 < width <= max_width and previous <= offset < offset + width <= size <= 65536,
                  "invalid bounds for " + key)
            row[key] = [offset, width]
            previous = offset + width
    return groups


def export(work, target, *, mounts=False):
    stem, schema, header = ("vfs_subr", VFS_FIELDS, VFS_HEADER) if mounts else ("kern_exec", FIELDS, HEADER)
    root = work / "tree/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    check((root / ".page-size-mode").read_text().strip() == "1", "expected 16 KiB")
    path = root / f"bsd/DEVELOPMENT/{stem}.o.json"
    record = json.loads(path.read_text().strip().rstrip(","))
    original = (Path(record["directory"]) / record["file"]).resolve(strict=True)
    check(original.name == stem + ".c" and not target.exists(), "expected fresh kernel build")
    kernel = work / "kernel/kernel.macho"
    before = sha(kernel)
    with tempfile.TemporaryDirectory() as temp:
        source, output = Path(temp) / "layout.c", Path(temp) / "layout.o"
        source.write_text(translation_unit(original, schema, header))
        subprocess.run(command(record, source, output), cwd=record["directory"], check=True)
        groups = decode(section(output.read_bytes()), schema, header, 1024 if mounts else 64)
    check(sha(kernel) == before, "kernel changed during inspection")
    result = dict(kernel=before, page_bytes=16384, record=sha(path), source=sha(original), fields=groups)
    target.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print("Exported BSD layout from", original.name, "for", before)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("work", type=Path)
    cli.add_argument("target", type=Path)
    cli.add_argument("--mounts", action="store_true", help="measure mount, vnode and volume attribute fields")
    opts = cli.parse_args()
    export(opts.work.resolve(strict=True), opts.target, mounts=opts.mounts)

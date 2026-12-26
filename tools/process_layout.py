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


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def translation_unit(original):
    # The real BSD translation unit supplies all feature macros, typedefs
    # and nested groups. Rebuild a temporary object, retaining no BSD code.
    values = ["0x4d505243", "1", "sizeof(void *)"]
    for name, fields in FIELDS.items():
        values.append(f"sizeof(struct {name})")
        for key in fields:
            values.extend([f"__builtin_offsetof(struct {name}, {key})", f"sizeof(((struct {name} *)0)->{key})"])
    return (f'#include "{original.as_posix()}"\n'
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


def decode(raw):
    count = len(HEADER) + sum(1 + 2 * len(fields) for fields in FIELDS.values())
    check(len(raw) == 4 * count, "wrong field count")
    values = iter(struct.unpack("<" + "I" * count, raw))
    check(tuple(next(values) for _ in HEADER) == HEADER, "wrong process layout version")
    groups = {}
    for name, fields in FIELDS.items():
        size = next(values)
        row = groups[name] = {"size": size}
        previous = 0
        for key in fields:
            offset, width = next(values), next(values)
            check(0 < width <= 64 and previous <= offset < offset + width <= size <= 65536,
                  "invalid bounds for " + key)
            row[key] = [offset, width]
            previous = offset + width
    return groups


def export(work, target):
    root = work / "tree/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    check((root / ".page-size-mode").read_text().strip() == "1", "expected 16 KiB")
    path = root / "bsd/DEVELOPMENT/kern_exec.o.json"
    record = json.loads(path.read_text().strip().rstrip(","))
    original = (Path(record["directory"]) / record["file"]).resolve(strict=True)
    check(original.name == "kern_exec.c" and not target.exists(), "expected fresh kernel build")
    kernel = work / "kernel/kernel.macho"
    before = sha(kernel)
    with tempfile.TemporaryDirectory() as temp:
        source, output = Path(temp) / "layout.c", Path(temp) / "layout.o"
        source.write_text(translation_unit(original))
        subprocess.run(command(record, source, output), cwd=record["directory"], check=True)
        groups = decode(section(output.read_bytes()))
    check(sha(kernel) == before, "kernel changed during inspection")
    result = dict(kernel=before, page_bytes=16384, record=sha(path), source=sha(original), fields=groups)
    target.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print("Exported BSD process layout for", before)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("work", type=Path)
    cli.add_argument("target", type=Path)
    opts = cli.parse_args()
    export(opts.work.resolve(strict=True), opts.target)

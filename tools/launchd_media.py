"""Inspect the original D93AP launchd, dyld and SystemOS cache without mounting either volume."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import struct
import subprocess
import sys
import tomllib
import uuid

from check_board import PROFILE, ROOT
from check_variants import PHONES
from extract import check
import launchd_closure as closure
from root_media import WINDOWS
from stage5 import sha


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inspect_macho(data, loader=False, *, entry_bytes=16):
    """Use XnuPrelink's ARM64-aware image reader on the unmodified file."""
    from kc_image import Image
    check(entry_bytes in (4, 16), "unsupported entry window")
    image = Image(data)
    subtype, = struct.unpack_from("<I", data, 8)
    check(subtype == 0x80000002 and image.kind == (7 if loader else 2), "expected D93AP arm64e image")
    text, = [s for s in image.segments if s["name"] == "__TEXT" and s["fileoff"] == 0]
    code, = [s for s in image.sections if (s["segment"], s["name"]) == ("__TEXT", "__text")]
    entry, dylinker, deps = [], [], {}
    for command, pos, length in image.commands:
        if command == 0x80000028:  # LC_MAIN
            check(length == 24 and not loader, "unexpected LC_MAIN")
            entry.append(struct.unpack_from("<Q", data, pos + 8)[0])
        elif command == 5:  # LC_UNIXTHREAD, ARM_THREAD_STATE64
            check(loader and length == 288 and struct.unpack_from("<II", data, pos + 8) == (6, 68),
                  "expected dyld thread state")
            entry.append(struct.unpack_from("<Q", data, pos + 16 + 32 * 8)[0] - text["va"])
        elif command in (0xe, 0xc, 0x80000018):
            start, = struct.unpack_from("<I", data, pos + 8)
            check(12 <= start < length, "invalid dependency string")
            path = data[pos + start:data.index(0, pos + start, pos + length)].decode()
            if command == 0xe:
                dylinker.append(path)
            else:
                check(path.startswith("/") and path not in deps, "ambiguous dylib")
                deps[path] = "weak" if command == 0x80000018 else "required"
    check(dylinker == ([] if loader else ["/usr/lib/dyld"]), "unexpected dynamic loader")
    check(len(entry) == 1 and entry[0] % 4 == 0 and 0 < entry[0] <= text["filesize"] - entry_bytes
          and text["filesize"] <= len(data)
          and code["va"] <= text["va"] + entry[0] <= code["va"] + code["size"] - entry_bytes,
          "entry outside executable text")
    offset = entry[0]
    return dict(sha256=digest(data), bytes=len(data), header_sha256=digest(data[:32]),
                entry_offset=offset, entry_sha256=digest(data[offset:offset + entry_bytes]), dependencies=deps)


CACHE = "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e"
MAGIC = b"dyld_v1  arm64e\0"


def records(blob, offset, count, fmt):
    size = struct.calcsize(fmt)
    check(0 < count <= 65536 and 0x200 <= offset <= len(blob) - size * count, "cache table bounds")
    return struct.iter_unpack(fmt, blob[offset:offset + size * count])


def index_cache(data):
    # dyld_cache_header, dyld_cache_image_info and dyld_subcache_entry.
    check(data[:16] == MAGIC and len(data) >= 0x200, "wrong cache header")
    check(struct.unpack_from("<I", data, 0xd8)[0] == 2, "expected iOS cache")
    base, = struct.unpack_from("<Q", data, 0xe0)
    lookup = {}
    for addr, _, _, path, _ in records(data, *struct.unpack_from("<II", data, 0x1c0), "<3Q2I"):
        end = data.find(b"\0", path, path + 1024)
        check(0x200 <= path < end and addr >= base, "cache path or address")
        name = data[path:end].decode()
        check(name.startswith("/") and name not in lookup, "ambiguous cache image")
        lookup[name] = addr
    parts = {}
    for expected, offset, raw in records(data, *struct.unpack_from("<II", data, 0x188), "<16sQ32s"):
        suffix = raw.split(b"\0", 1)[0].decode("ascii")
        check(re.fullmatch(r"\.[0-9]{2}(?:\.dyld(?:data|readonly|linkedit))?", suffix)
              and suffix not in parts and expected != bytes(16), "invalid cache suffix or UUID")
        parts[suffix] = (expected, base + offset)
    check(len(set(x[0] for x in parts.values())) == len(parts), "duplicate subcache UUID")
    return lookup, parts


def inspect_cache(read, deps, *, visit=None, subcache=None):
    data = read(CACHE)
    lookup, parts = index_cache(data)
    check(set(deps) <= lookup.keys(), "missing launchd dependency")
    found, total = {}, 0
    layout = hashlib.sha256()
    for suffix, (expected, first) in sorted(parts.items()):
        buf = read(CACHE + suffix)
        check(buf[:16] == MAGIC and buf[0x58:0x68] == expected, "wrong subcache: " + suffix)
        total += len(buf)
        layout.update(suffix.encode() + b"\0" + expected + struct.pack("<Q", len(buf)))
        maps = list(records(buf, *struct.unpack_from("<II", buf, 16), "<3Q2I"))
        check(maps[0][0] == first, "subcache base")
        for vm, size, off, _, prot in maps:
            check(size and vm + size <= 1 << 64 and off + size <= len(buf), "subcache mapping")
            for name in (lookup if visit else deps):
                addr = lookup[name]
                if vm <= addr < vm + size:
                    pos = off + addr - vm
                    check(name not in found and addr + 32 <= vm + size and prot & 4, "image mapping")
                    if visit:
                        visit(name, buf, pos, off + size)
                        if name not in deps:
                            continue
                    magic, cpu, subtype, kind = struct.unpack_from("<4I", buf, pos)
                    check((magic, cpu, subtype & 0xffffff, kind) == (0xfeedfacf, 0x100000c, 2, 6),
                          "expected arm64e dylib " + name)
                    found[name] = suffix
        if subcache:
            subcache(suffix, buf, maps)
        del buf
    check(set(found) == set(deps), "dependency outside subcache mappings")
    return dict(index_sha256=hashlib.sha256(data).hexdigest(), uuid=str(uuid.UUID(bytes=data[0x58:0x68])),
                images=len(lookup), subcaches=len(parts), subcache_bytes=total,
                suffix_uuid_size_sha256=layout.hexdigest(), dependency_files=found)


def unpack_linkedit(meta, source, library):
    """Decode a standard type 14 resource fork in memory with libzbitmap."""
    import ctypes as ct
    magic, method, size = struct.unpack("<4sIQ", meta)
    check((magic, method) == (b"fpmc", 14) and 0 < size <= 1 << 30, "expected ZBM resource fork")
    blocks = (size + 65535) // 65536
    table = struct.unpack_from(f"<{blocks + 1}I", source)
    check(table[0] == (blocks + 1) * 4 and table[-1] == len(source), "resource fork table")
    lib = ct.CDLL(str(library.resolve(strict=True)))
    decode = lib.zbm_decompress
    decode.argtypes = [ct.c_void_p, ct.c_size_t, ct.c_void_p, ct.c_size_t, ct.POINTER(ct.c_size_t)]
    decode.restype = ct.c_int
    output = bytearray(size)
    offset = 0
    for start, stop in zip(table, table[1:]):
        length = min(65536, size - offset)
        check(0 < stop - start <= length + 1, "ZBM chunk bounds")
        chunk = source[start:stop]
        if chunk.startswith(b"\xff"):
            check(len(chunk) == length + 1, "wrong literal length")
            output[offset:offset + length] = chunk[1:]
        else:
            check(chunk.startswith(b"ZBM\x09"), "wrong chunk magic")
            actual = ct.c_size_t()
            dest = (ct.c_ubyte * length).from_buffer(output, offset)
            check(decode(dest, length, chunk, len(chunk), ct.byref(actual)) == 0 and actual.value == length,
                  "failed to decode complete ZBM chunk")
        offset += length
    check(offset == size, "missing resource fork data")
    return output


def read_file(tool, disk, path, stream=None):
    # -so sends data to the pipe. Neither a mount nor an output directory is used.
    member = path.replace("/", os.sep)
    if stream:
        member += ":com.apple." + stream
    cmd = [tool, "x", "-tapfs", "-so", "-spd", "-sccUTF-8", *(["-sns"] if stream else []), disk, member]
    result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
    check(not result.returncode and not result.stderr and result.stdout, "failed to read " + path)
    return result.stdout


def system_reader(tool, disk, library):
    def system(path):
        # The 23F77 index names multiple linkedit subcaches. Each has its own fork.
        if re.fullmatch(re.escape(CACHE) + r"\.[0-9]{2}\.dyldlinkedit", path):
            return unpack_linkedit(read_file(tool, disk, path, "decmpfs"),
                                   read_file(tool, disk, path, "ResourceFork"), library)
        return read_file(tool, disk, path)

    return system


def release_inputs(profile):
    check(profile in PHONES, "unsupported D93AP release")
    source = tomllib.loads((ROOT / "os-profiles" / profile / "profile.toml").read_text("utf8"))
    spec = source["ipsw"]
    evidence = json.loads((ROOT / "evidence/active-checkpoints.json").read_bytes())
    records = [evidence[name] for name in ("guest", "offline") if evidence[name]["build"] == spec["build"]]
    check(len(records) == 1, "ambiguous disk evidence")
    record = records[0]
    check(source["os"]["name"] == profile and spec["product"] == record["product"] == "iPhone17,1"
          and record["version"] == spec["version"] and record["archive"] == spec["archive_sha256"],
          "different restore identity")
    volumes = record["volumes"]
    check(set(volumes) == {"OS", "SystemOS"}, "missing volume")
    for role, volume in volumes.items():
        check(volume["sha256"] == source["root"][role.lower() + "_image_sha256"]
              and volume["apfs"]["uuid"] == source["root"][role.lower() + "_volume_uuid"],
              "different volume identity")
        if profile == PROFILE:
            check(all(volume[field] == WINDOWS[role][field] for field in ("size", "sha256")),
                  "different QEMU window")
    return record


def startup_pair(disks, tool, system, files, launchd):
    graph = closure.Graph(closure.checked_path)
    proxy = closure.SUPPORT[1]
    files[proxy] = read_file(tool, disks["OS"], proxy[1:])
    for path, raw in files.items():
        graph.file(path, raw, 7 if path == closure.DYLD else 2)
    programs = {closure.SUPPORT[0]: launchd, proxy: inspect_macho(files[proxy])}
    deps = set().union(*(info["dependencies"] for info in programs.values()))
    index = system(CACHE)
    lookup, parts = index_cache(index)
    cache = inspect_cache(lambda path: index if path == CACHE else system(path), deps, visit=graph.mapped)
    result = graph.report(programs, lookup, closure.SUPPORT)
    # Store counts and names once. The graph may include the same weak edge from both programs.
    for group in result["groups"].values():
        for mode in group.values():
            edges = mode.pop("unresolved")
            check(all(edge["weak"] for edge in edges), "missing required startup library")
            mode["missing_weak_references"] = len(edges)
            mode["missing_weak_names"] = sorted({edge["chain"][-1] for edge in edges})
    result["linkedit"] = sorted(suffix for suffix in parts if suffix.endswith(".dyldlinkedit"))
    return dict(cache=cache, xpcproxy=programs[proxy], closure=result)


def collect(disks, tool, library, *, profile=PROFILE, startup=False):
    record = release_inputs(profile)
    pins = record["volumes"]
    check(disks.keys() == pins.keys(), "expected both original volumes")
    before = {}
    for role, path in disks.items():
        pin = pins[role]
        check(path.is_file() and path.stat().st_size == pin["size"], "expected a regular volume image")
        before[role] = path.stat()
        check(sha(path) == pin["sha256"], "wrong original " + role + " bytes")

    system = system_reader(tool, disks["SystemOS"], library)
    version = read_file(tool, disks["OS"], "System/Library/CoreServices/SystemVersion.plist")
    info = plistlib.loads(version)
    check((info["ProductVersion"], info["ProductBuildVersion"]) == (record["version"], record["build"]), "wrong OS")
    files = {path: read_file(tool, disks["OS"], path[1:]) for path in (closure.SUPPORT[0], closure.DYLD)}
    launchd = inspect_macho(files[closure.SUPPORT[0]])
    loader = inspect_macho(files[closure.DYLD], loader=True)
    detail = (startup_pair(disks, tool, system, files, launchd) if startup
              else dict(cache=inspect_cache(system, launchd["dependencies"])))
    for role, path in disks.items():
        now = path.stat()
        check(os.path.samestat(before[role], now) and before[role].st_mtime_ns == now.st_mtime_ns
              and before[role].st_size == now.st_size, "volume changed while reading")
    return dict(inspection="offline", volumes={k: pins[k]["sha256"] for k in disks},
                build=info["ProductBuildVersion"], version=info["ProductVersion"],
                system_version_sha256=digest(version), launchd=launchd, dyld=loader, **detail)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--profile", choices=PHONES, default=PROFILE)
    cli.add_argument("--startup-pair", action="store_true", help="trace launchd and xpcproxy dependencies offline")
    for option in ("upstream", "os", "systemos", "sevenzip", "libzbitmap"):
        cli.add_argument("--" + option, type=Path, required=True)
    args = cli.parse_args()
    sys.path.insert(0, str(args.upstream.resolve(strict=True) / "kits/XnuPrelink"))
    inputs = {"OS": args.os.resolve(strict=True), "SystemOS": args.systemos.resolve(strict=True)}
    report = collect(inputs, args.sevenzip.resolve(strict=True), args.libzbitmap,
                     profile=args.profile, startup=args.startup_pair)
    print(json.dumps(report, indent=2, sort_keys=True))

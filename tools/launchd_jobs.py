"""Audit the stock D93AP launchd declarations and direct startup dependencies offline."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import stat
import struct
import sys
import tempfile
import tomllib
from types import SimpleNamespace
from zipfile import ZipFile

from extract import check
import launchd_closure as closure
import launchd_symbols as symbols
import launchd_media as media
import launchd_integrity as integrity
import root_media
from stage5 import sha

CACHE = "/System/Library/xpc/launchd.plist"
FOLDERS = ("LaunchDaemons", "LaunchAngels", "DeveloperModeLaunchDaemons",
           "NanoLaunchDaemons", "NanoLaunchDaemonsAltAccount")
PREFIXES = {"/System/Cryptexes/App/": "AppOS", "/System/Cryptexes/OS/": "SystemOS"}
RAMROD = "/usr/lib/libramrod.dylib"
APP = "043-69297-793.dmg"
APP_HASH = "37f1a44e69120d0a1bab947bb4d69714e2e0dcfb9a8d75c13b71df336463a408"
SUPPORT = ("/sbin/launchd", "/usr/libexec/xpcproxy")
BOARD = root_media.ROOT / "os-profiles" / root_media.PROFILE / "profile.toml"


def checked_path(value):
    check(isinstance(value, str) and len(value) > 1 and value.startswith("/") and not value.startswith("//")
          and "\\" not in value and ":" not in value and "\x00" not in value
          and ".." not in PurePosixPath(value).parts and str(PurePosixPath(value)) == value,
          "invalid launch path")
    return value


def program(row):
    if "Program" in row:
        return checked_path(row["Program"])
    args = row.get("ProgramArguments")
    check(isinstance(args, list) and args, "expected launch arguments")
    return checked_path(args[0])


def same_value(left, right):
    """Ignore plist object sharing, preserve types including bool versus integer."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(same_value(left[k], right[k]) for k in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(same_value(a, b) for a, b in zip(left, right))
    return left == right


def summarize(jobs, physical):
    check(jobs and jobs.keys() <= physical.keys(), "missing source plist")
    labels, delta, counts = Counter(), {}, Counter()
    programs, auto = set(), set()
    for key, job in jobs.items():
        path = checked_path(key)
        directory = PurePosixPath(path).parent
        check(directory.name in FOLDERS and str(directory.parent) == "/System/Library"
              and key.endswith(".plist"), "unexpected launch folder")
        counts[directory.name] += 1
        source = physical[key]
        check(isinstance(job["Label"], str) and job["Label"] and job["Label"] == source["Label"]
              and program(job) == program(source), "inconsistent identity or program")
        labels[job["Label"]] += 1
        programs.add(program(job))
        if job.get("RunAtLoad") is True and job.get("Disabled", False) is False:
            auto.add(program(job))
        diff = sorted(k for k in job.keys() | source.keys() if k not in source or k not in job or
                      not same_value(job[k], source[k]))
        if diff:
            delta[path] = diff
    return dict(declarations=len(jobs), labels=len(labels), folders=dict(counts), program_paths=len(programs),
                repeated_labels={k: n for k, n in labels.items() if n > 1}, differing_keys=delta,
                equal_plists=len(jobs) - len(delta), other_files=sorted(physical.keys() - jobs.keys()),
                run_at_load=sum(row.get("RunAtLoad") is True for row in jobs.values()),
                selected_programs=len(auto)), programs, auto


def app_image(ipsw):
    pins = tomllib.loads(BOARD.read_text(encoding="utf8"))["ipsw"]
    check(ipsw.is_file() and sha(ipsw) == pins["archive_sha256"], "different restore archive")
    with ZipFile(ipsw) as z:
        manifest = plistlib.loads(z.read("BuildManifest.plist"))
        erase, = [r for r in manifest["BuildIdentities"] if r["Info"]["DeviceClass"] == "d93ap"
                  and r["Info"]["Variant"] == "Customer Erase Install (IPSW)"]
        rows = root_media.normal_identities(SimpleNamespace(manifest=manifest, identity=erase))
        check(z.namelist().count(APP) == 1 and z.getinfo(APP).file_size == 16777216, "unexpected AppOS")
        data = z.read(APP)
        check(media.digest(data) == APP_HASH, "wrong AppOS bytes")
        for row in rows:
            entry = row["Manifest"]["Cryptex1,AppOS"]
            check(entry["Info"]["Path"] == APP and entry["Digest"] == hashlib.sha384(data).digest(),
                  "AppOS identity mismatch")
        return data


def zbm(tool, disk, path, library):
    name = checked_path(path)[1:]
    header = media.read_file(tool, disk, name, "decmpfs")
    check(len(header) == 16 and int.from_bytes(header[8:], "little") <= 64 << 20, "unexpected ZBM size")
    return bytes(media.unpack_linkedit(header, media.read_file(tool, disk, name, "ResourceFork"), library))


def macho_header(data, kind):
    check(struct.unpack_from("<IIII", data) == (0xfeedfacf, 0x100000c, 0x80000002, kind),
          "unexpected D93AP image header")


def app_header(data):
    """Select the unique D93 arm64e image in an unmodified AppOS universal file."""
    check(len(data) >= 48 and struct.unpack_from(">II", data) == (0xcafebabe, 2), "expected two Mach-O slices")
    stop = 48
    slices = {}
    for index in (8, 28):
        cpu, subtype, offset, length, align = struct.unpack_from(">5I", data, index)
        check(cpu == 0x100000c and subtype not in slices and align == 14
              and offset % 16384 == 0 and offset >= stop and 32 <= length <= len(data) - offset,
              "invalid universal slice")
        header = data[offset:offset + 32]
        check(struct.unpack_from("<4I", header) == (0xfeedfacf, cpu, subtype, 2), "slice identity mismatch")
        slices[subtype] = header
        stop = offset + length
    check(0x80000002 in slices, "missing arm64e slice")
    return slices[0x80000002]


def standalone(image):
    from kc_image import Image
    macho_header(image, 6)
    load = Image(image)
    (pos, size), = [(pos, size) for cmd, pos, size in load.commands if cmd == 0xd]
    offset, = struct.unpack_from("<I", image, pos + 8)
    check(24 <= offset < size and image[pos + offset:image.index(0, pos + offset, pos + size)] == RAMROD.encode(),
          "wrong standalone library identity")
    return media.digest(image)


def dependencies(selected, cache, standalone_names):
    rows = [(app, lib, kind) for app, image in selected.items() for lib, kind in image["dependencies"].items()]
    outside = [(app, lib, kind) for app, lib, kind in rows if lib not in cache]
    missing = {lib for _, lib, kind in outside if kind == "required" and lib not in standalone_names}
    check(all(kind in ("required", "weak") for _, _, kind in rows), "unknown load kind")
    return dict(programs=len(selected), edges=len(rows), required=sum(t == "required" for _, _, t in rows),
                cache_hits=len(rows) - len(outside), loose_hits=sum(p in standalone_names for _, p, _ in outside),
                required_unresolved=sorted(missing),
                weak_misses=sum(t == "weak" and p not in standalone_names for _, p, t in outside),
                weak_unresolved=sorted({p for _, p, t in outside if t == "weak" and p not in standalone_names}),
                program_hashes=media.digest(json.dumps(sorted((k, r["sha256"]) for k, r in selected.items())).encode()))


def inspect(volume, disks, tool, library, reference, bundle, *, graph=None):
    def read(path, limit=8 << 20):
        item = volume.get_file_entry_by_path(checked_path(path))
        check(item and stat.S_ISREG(item.file_mode) and 0 < item.size <= limit, "missing regular file " + path)
        data = item.read_buffer(item.size)
        check(len(data) == item.size, "short read " + path)
        return data

    raw = read(CACHE)
    jobs = plistlib.loads(raw)["LaunchDaemons"]
    physical = {}
    for folder in FOLDERS:
        prefix = "/System/Library/" + folder
        directory = volume.get_file_entry_by_path(prefix)
        for item in directory.sub_file_entries:
            path = prefix + "/" + item.name
            check(item.name.endswith(".plist") and "/" not in item.name and path not in physical, "bad plist path")
            physical[path] = plistlib.loads(read(path))
    summary, programs, auto = summarize(jobs, physical)
    headers, missing = {}, []
    for path in sorted(programs):
        entry = volume.get_file_entry_by_path(path)
        role = "OS"
        if entry:
            check(stat.S_ISREG(entry.file_mode) and entry.file_mode & 0o111, "not an executable file")
            header = entry.read_buffer(32)
        else:
            prefix = next((p for p in PREFIXES if path.startswith(p)), None)
            if prefix is None:
                missing.append(path)
                continue
            role = PREFIXES[prefix]
            image = zbm(tool, disks[role], "/" + path[len(prefix):], library)
            header = app_header(image) if role == "AppOS" else image[:32]
        macho_header(header, 2)
        headers[path] = (role, media.digest(header))
    system = media.system_reader(tool, disks["SystemOS"], library)
    index = system(media.CACHE)
    check(media.digest(index) == reference["cache"]["index_sha256"], "wrong dyld index")
    names, _ = media.index_cache(index)
    loose = zbm(tool, disks["SystemOS"], RAMROD, library)
    library_hash = standalone(loose)
    if graph:
        graph.file(RAMROD, loose, 6)
    # SpringBoard's __text has exactly one instruction. The launchd
    # observer retains its own, stricter 16-byte comparison unchanged.
    cache = integrity.static_module(bundle)
    selected, slots = {}, {}
    for path in sorted(auto | set(SUPPORT) | {"/usr/lib/dyld"}):
        data = read(path, 64 << 20)
        if path == "/usr/lib/dyld":
            check(media.inspect_macho(data, loader=True) == reference["dyld"], "different dyld")
        else:
            selected[path] = media.inspect_macho(data, entry_bytes=4)
        if graph:
            graph.file(path, data, 7 if path == closure.DYLD else 2)
        slots[path] = integrity.inspect(data, cache)
    coverage = dict(files=len(slots), code_slots=sum(slots.values()), signing_bytes=4096,
                    segment_alignment=16384, trustcache=media.digest(bundle),
                    static_entries=sum(cache.values()), verified_startup={p: slots[p] for p in (*SUPPORT, "/usr/lib/dyld")})
    check(selected[SUPPORT[0]]["sha256"] == reference["launchd"]["sha256"], "different launchd")
    requested = {k for image in selected.values() for k in image["dependencies"] if k in names}
    verified = media.inspect_cache(system, requested, visit=graph.mapped if graph else None,
                                   subcache=graph.subcache if isinstance(graph, symbols.Symbols) else None)
    check(all(verified[k] == v for k, v in reference["cache"].items() if k != "dependency_files"),
          "unexpected subcache metadata")
    mappings = verified["dependency_files"]
    detail = {"closure": graph.report(selected, names, SUPPORT)} if graph else {}
    if isinstance(graph, symbols.Symbols):
        detail["symbols"] = graph.results(SUPPORT)
    return dict(**detail, integrity=coverage, mapped_cache_libraries=len(mappings), mapped_subcaches=len(set(mappings.values())),
                mapping_digest=media.digest(json.dumps(sorted(mappings.items())).encode()),
                summary=summary, cache_sha256=media.digest(raw), plist_signature_sha256=media.digest(read(CACHE + ".sig")),
                available=dict(Counter(role for role, _ in headers.values())), unresolved=missing,
                unresolved_run_at_load=sorted(k for k, row in jobs.items() if row.get("RunAtLoad") is True
                                              and program(row) in missing),
                header_manifest=media.digest(json.dumps(sorted(headers.items())).encode()),
                standalone_library_sha256=library_hash,
                startup=dependencies(selected, names, {RAMROD}), xpcproxy_sha256=selected[SUPPORT[1]]["sha256"])


def check_paths(report, disks):
    """Record exact APFS path matches outside the cache. No runtime overlay is assumed."""
    import pyfsapfs
    misses = report["groups"]["selected"]["including_weak"]["unresolved"]
    names = sorted({row["chain"][-1] for row in misses})
    hits = {}
    for role, path in disks.items():
        fs = pyfsapfs.open(str(path), "r")
        try:
            check(fs.number_of_volumes == 1 and not fs.volumes[0].is_locked(), "expected readable volume")
            hits[role] = [name for name in names if fs.volumes[0].get_file_entry_by_path(checked_path(name))]
        finally:
            fs.close()
    report.update(unresolved_names=len(names), exact_path_matches=hits)


def collect(ipsw, disks, tool, library, bundle, *, transitive=False, audit_symbols=False):
    import pyfsapfs
    check(pyfsapfs.get_version() == "20261030", "use reviewed libfsapfs")
    reference = json.loads((root_media.ROOT / "evidence/launchd-media.json").read_bytes())
    before = {k: p.stat() for k, p in disks.items()}
    for role, record in root_media.WINDOWS.items():
        disk = disks[role]
        check(disk.is_file() and disk.stat().st_size == record["size"] and
              sha(disk) == record["sha256"] == reference["volumes"][role], "wrong raw disk")
    with tempfile.TemporaryDirectory() as temp:
        app = Path(temp) / APP
        app.write_bytes(app_image(ipsw))
        fs = pyfsapfs.open(str(disks["OS"]), "r")
        try:
            check(fs.number_of_volumes == 1 and not fs.volumes[0].is_locked(), "expected single readable OS")
            inputs = dict(disks, AppOS=app)
            graph = (symbols.Symbols(checked_path) if audit_symbols else
                     closure.Graph(checked_path) if transitive else None)
            report = inspect(fs.volumes[0], inputs, tool, library, reference, bundle, graph=graph)
        finally:
            fs.close()
        if transitive or audit_symbols:
            check_paths(report["closure"], inputs)
    for role, old in before.items():
        now = disks[role].stat()
        check(os.path.samestat(old, now) and (old.st_mtime_ns, old.st_size) == (now.st_mtime_ns, now.st_size),
              "media changed during inspection")
    return dict(inspection="offline", build=reference["build"], volumes=dict(reference["volumes"], AppOS=APP_HASH),
                **report)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for option in ("upstream", "ipsw", "os", "systemos", "sevenzip", "libzbitmap", "trustcache"):
        cli.add_argument("--" + option, type=Path, required=True)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--transitive", action="store_true", help="traverse required and weak library references")
    mode.add_argument("--symbols", action="store_true", help="check import names against declared providers")
    a = cli.parse_args()
    sys.path.insert(0, str(a.upstream.resolve(strict=True) / "kits/XnuPrelink"))
    inputs = {"OS": a.os.resolve(strict=True), "SystemOS": a.systemos.resolve(strict=True)}
    check(a.trustcache.is_file() and a.trustcache.stat().st_size == 94884, "expected D93AP bundle")
    report = collect(a.ipsw, inputs, a.sevenzip.resolve(strict=True), a.libzbitmap, a.trustcache.read_bytes(),
                     transitive=a.transitive, audit_symbols=a.symbols)
    if a.transitive or a.symbols:
        evidence = root_media.ROOT / "evidence"
        providers = report.pop("symbols", None)
        report = closure.attest(report, (evidence / "launchd-jobs.json").read_bytes())
        if a.symbols:
            report = symbols.attest(dict(closure=report, symbols=providers),
                                    (evidence / "launchd-closure.json").read_bytes())
    print(json.dumps(report, indent=2, sort_keys=True))

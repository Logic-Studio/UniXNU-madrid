"""Bounded, offline load-command traversal for D93AP. No symbol binding or code execution."""
from collections import Counter, deque
import hashlib
import json
from pathlib import PurePosixPath
import struct

from extract import check

DYLD = "/usr/lib/dyld"
SUPPORT = ("/sbin/launchd", "/usr/libexec/xpcproxy")
WEAK, REEXPORT, UPWARD, DELAYED = 1, 2, 4, 8
LOAD = {0xc: 0, 0x80000018: WEAK, 0x8000001f: REEXPORT, 0x80000023: UPWARD}
ID = 0xd
MARKER = 0x1a741800


def checked_path(value):
    check(isinstance(value, str) and len(value) > 1 and value.startswith("/") and not value.startswith("//")
          and "\\" not in value and ":" not in value and "\x00" not in value
          and ".." not in PurePosixPath(value).parts and str(PurePosixPath(value)) == value,
          "invalid launch path")
    return value


def header(data, pos, limit, path, kind, checked_path):
    """Parse one image inside its own mapping, even when file offsets span subcaches."""
    check(0 <= pos <= limit - 32 and limit <= len(data), "Mach header bounds")
    magic, cpu, sub, actual, count, size, _, _ = struct.unpack_from("<8I", data, pos)
    check((magic, cpu, sub, actual) == (0xfeedfacf, 0x100000c, 0x80000002, kind), "D93AP image kind")
    cursor = pos + 32
    end = cursor + size
    check(0 < count <= 1024 and count * 8 <= size <= 65536 and end <= limit, "load command bounds")
    platform, uuids, install, links = [], [], [], {}
    for _ in range(count):
        check(cursor + 8 <= end, "truncated load command")
        cmd, length = struct.unpack_from("<II", data, cursor)
        stop = cursor + length
        check(8 <= length and not length % 8 and stop <= end, "load command size")
        if cmd == 0x32:  # LC_BUILD_VERSION
            check(length >= 24, "short build version")
            platform.append(struct.unpack_from("<I", data, cursor + 8)[0])
        elif cmd == 0x1b:  # LC_UUID
            check(length == 24, "invalid UUID size")
            uuids.append(data[cursor + 8:stop].hex())
        elif cmd in LOAD or cmd == ID:
            check(length >= 24, "short dylib command")
            off, stamp = struct.unpack_from("<II", data, cursor + 8)
            check(24 <= off < length, "dylib path bounds")
            start = cursor + off
            nul = data.find(b"\0", start, stop)
            check(start < nul <= start + 1024, "unterminated dylib path")
            name = checked_path(data[start:nul].decode())
            if cmd == ID:
                install.append(name)
            else:
                check(name not in links, "duplicate dylib dependency")
                # Apple's UnsafeHeader::loadCommandToDylibKind gives the extended flags precedence.
                if stamp == MARKER and off == 28:
                    flags, = struct.unpack_from("<I", data, cursor + 24)
                    check(not flags & ~15, "unknown dylib attributes")
                else:
                    flags = LOAD[cmd]
                links[name] = flags
        else:
            check(cmd != 0x20, "unexpected lazy dylib command")
        cursor = stop
    check(cursor == end and platform == [2] and len(uuids) == 1 and int(uuids[0], 16), "image metadata")
    check(install == ([path] if kind == 6 else []), "dylib install name mismatch")
    return uuids[0], links


def traverse(graph, roots, *, include_weak):
    """Visit each reachable image once. Preserve the shortest source path to each missing edge."""
    check(roots and set(roots) <= graph.keys(), "missing graph root")
    queue = deque(sorted(set(roots)))
    parents = dict.fromkeys(queue)
    counts = Counter()
    unresolved = []
    while queue:
        path = queue.popleft()
        for name, flags in sorted(graph[path].items()):
            weak = bool(flags & WEAK)
            if weak and not include_weak:
                continue
            counts["weak" if weak else "required"] += 1
            for bit, key in ((REEXPORT, "reexports"), (UPWARD, "upward"), (DELAYED, "delayed_init")):
                counts[key] += bool(flags & bit)
            if name not in graph:
                chain = [name, path]
                while parents[chain[-1]] is not None:
                    chain.append(parents[chain[-1]])
                unresolved.append(dict(weak=weak, chain=chain[::-1]))
            elif name not in parents:
                check(name != DYLD, "dyld referenced as a dylib")
                parents[name] = path
                queue.append(name)
    visited = json.dumps(sorted(parents), separators=(",", ":")).encode()
    return dict(programs=len(set(roots)), libraries=len(parents) - len(set(roots)),
                required=counts["required"], weak=counts["weak"], reexports=counts["reexports"],
                upward=counts["upward"], delayed_init=counts["delayed_init"],
                paths_sha256=hashlib.sha256(visited).hexdigest(), unresolved=unresolved)


class Graph:
    def __init__(self, checked_path):
        self.checked_path = checked_path
        self.images = {}
        self.cache = {}
        self.dyld_uuid = None

    def file(self, path, data, kind):
        check(path not in self.images, "duplicate file")
        uuid, links = header(data, 0, len(data), path, kind, self.checked_path)
        if path == DYLD:
            check(kind == 7 and not links and self.dyld_uuid is None, "unexpected dyld file")
            self.dyld_uuid = uuid
        else:
            self.images[path] = links

    def mapped(self, name, data, pos, limit):
        check(name not in self.cache and name not in self.images, "ambiguous cache mapping")
        uuid, links = header(data, pos, limit, name, 7 if name == DYLD else 6, self.checked_path)
        if name == DYLD:
            check(uuid == self.dyld_uuid and not links, "OS and SystemOS dyld UUID mismatch")
        else:
            self.images[name] = links
        self.cache[name] = uuid

    def report(self, selected, cached, support):
        check(DYLD in self.cache and self.cache.keys() == cached.keys(), "incomplete image coverage")
        for path, image in selected.items():
            check({name: "weak" if bits & WEAK else "required" for name, bits in self.images[path].items()}
                  == image["dependencies"], "inconsistent direct dependency list")
        graph = json.dumps(self.images, sort_keys=True, separators=(",", ":")).encode()
        groups = [(p, [p]) for p in support] + [("selected", sorted(selected))]
        results = {name: dict(required_only=traverse(self.images, roots, include_weak=False),
                              including_weak=traverse(self.images, roots, include_weak=True))
                   for name, roots in groups}
        return dict(dyld_uuid=self.dyld_uuid, cached_images=len(cached), graph_sha256=hashlib.sha256(graph).hexdigest(),
                    groups=results)


def attest(report, baseline):
    jobs = {key: value for key, value in report.items() if key != "closure"}
    check(jobs == json.loads(baseline) and jobs["inspection"] == "offline" and jobs["build"] == "24A446",
          "direct dependency evidence changed")
    return dict(inspection=jobs["inspection"], build=jobs["build"], volumes=jobs["volumes"],
                launchd_jobs=hashlib.sha256(baseline).hexdigest(), **report["closure"])

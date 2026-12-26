"""Check ordinary import names against the designated D93AP library and its re-exports."""
from collections import Counter
import hashlib
import json
import struct

from extract import check
import launchd_closure as closure

IMPORTS, EXPORTS = 0x80000034, 0x80000033
LINKEDIT = ".77.dyldlinkedit"


def ranges(data, pos, expected):
    """Called on headers already bounded and checked by closure.header."""
    check(0 <= pos <= len(data) - 32, "missing Mach header")
    n, size = struct.unpack_from("<2I", data, pos + 16)
    cur, end = pos + 32, pos + 32 + size
    check(0 < n <= 1024 and end <= len(data), "header command bounds")
    tables, segments = [], []
    for _ in range(n):
        check(cur + 8 <= end, "truncated command")
        cmd, length = struct.unpack_from("<2I", data, cur)
        check(8 <= length <= end - cur and not length % 8, "command outside header")
        if cmd == 0x19:
            check(length >= 72, "short segment command")
            seg, vm, span, offset, count = struct.unpack_from("<16s4Q", data, cur + 8)
            if seg.rstrip(b"\0") == b"__LINKEDIT":
                check(0 < count <= span and vm + span <= 1 << 64, "empty linkedit")
                segments.append((vm, offset, count))
        if cmd == expected:
            check(length == 16, "linkedit data command size")
            tables.append(struct.unpack_from("<2I", data, cur + 8))
        cur += length
    check(cur == end and len(segments) == len(tables) == 1, "ambiguous linkedit metadata")
    vm, offset, span = segments[0]
    start, length = tables[0]
    check(offset <= start and start + length <= offset + span and length, "table outside linkedit")
    return vm + start - offset, start, length


def string(data, pos, stop, *, empty=False):
    end = data.find(b"\0", pos, min(pos + 4097, stop))
    check(pos <= end and (empty or pos < end), "symbol name bounds")
    return data[pos:end], end + 1


def imports(blob):
    check(len(blob) >= 28, "short imports header")
    version, _, table, pool, count, fmt, compression = struct.unpack_from("<7I", blob)
    check(version == compression == 0 and fmt in (1, 2), "unsupported import format")
    stride = 4 if fmt == 1 else 8
    check(28 <= table and table + count * stride <= pool < len(blob), "import pool bounds")
    for i in range(count):
        raw, = struct.unpack_from("<I", blob, table + i * stride)
        ordinal = raw & 255
        if ordinal > 240:  # dyld uses signed values only for the reserved ordinals.
            ordinal -= 256
        symbol, _ = string(blob, pool + (raw >> 9), len(blob))
        yield ordinal, bool(raw & 256), symbol


def uleb(blob, pos, end):
    value = 0
    for shift in range(0, 64, 7):
        check(pos < end, "truncated ULEB")
        byte, pos = blob[pos], pos + 1
        check(shift != 63 or byte <= 1, "ULEB overflow")
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
    raise ValueError("oversize ULEB")


def lookup_name(blob, symbol):
    """Read only the trie path for this name. Return None, a local hit, or an alias."""
    node, offset, visited = 0, 0, set()
    while True:
        check(node not in visited and 0 <= node < len(blob), "export trie cycle or bounds")
        visited.add(node)
        size, pos = uleb(blob, node, len(blob))
        stop = pos + size
        check(stop < len(blob), "export terminal bounds")
        if offset == len(symbol):
            if not size:
                return None
            flags, pos = uleb(blob, pos, stop)
            check(not (flags & ~31) and flags & 3 != 3, "unknown export flags")
            if flags & 8:
                ordinal, pos = uleb(blob, pos, stop)
                renamed, pos = string(blob, pos, stop, empty=True)
                check(pos == stop and ordinal, "invalid named re-export")
                return ordinal, renamed or symbol
            _, pos = uleb(blob, pos, stop)
            if flags & 16:
                _, pos = uleb(blob, pos, stop)
            check(pos == stop, "bad export record size")
            return 0, symbol
        count, pos = blob[stop], stop + 1
        match = None
        for _ in range(count):
            edge, pos = string(blob, pos, len(blob))
            child, pos = uleb(blob, pos, len(blob))
            check(0 < child < len(blob), "invalid child offset")
            if symbol.startswith(edge, offset):
                check(match is None, "ambiguous export trie")
                match = (child, offset + len(edge))
        if match is None:
            return None
        node, offset = match


def resolve(tables, graph, library, symbol, active=()):
    """Preserve the original ordinal order. Only re-export edges can extend a search."""
    key = (library, symbol)
    check(key not in active and len(active) < 64, "cyclic or unbounded re-export")
    if library not in tables:
        return None
    found = lookup_name(tables[library], symbol)
    edges = graph[library]
    if found:
        ordinal, renamed = found
        if not ordinal:
            return ("local", library, symbol)
        check(ordinal <= len(edges), "invalid library ordinal in re-export")
        target = tuple(edges)[ordinal - 1]
        linked = resolve(tables, graph, target, renamed, active + (key,))
        if linked:
            return ("named", *linked[1:])
    else:
        for target, flags in edges.items():
            if flags & closure.REEXPORT:
                linked = resolve(tables, graph, target, symbol, active + (key,))
                if linked:
                    return ("whole", *linked[1:])
    return None


class Symbols(closure.Graph):
    def __init__(self, checked_path):
        super().__init__(checked_path)
        self.rows, self.tables, self.locations = {}, {}, {}
        self.linkedit_sha256 = None

    def file(self, path, data, kind):
        super().file(path, data, kind)
        if kind == 7:
            return
        _, offset, size = ranges(data, 0, IMPORTS if kind == 2 else EXPORTS)
        check(offset + size <= len(data), "file table bounds")
        if kind == 2:
            self.rows[path] = list(imports(data[offset:offset + size]))
        else:
            self.tables[path] = bytes(data[offset:offset + size])

    def mapped(self, name, data, pos, limit):
        super().mapped(name, data, pos, limit)
        if name != closure.DYLD:
            self.locations[name] = ranges(data, pos, EXPORTS)

    def subcache(self, suffix, data, maps):
        if suffix != LINKEDIT:
            return
        check(self.linkedit_sha256 is None, "duplicate shared linkedit")
        verified = {}
        for name, (address, start, length) in self.locations.items():
            covered = [off + address - vm for vm, span, off, _, prot in maps
                       if vm <= address and address + length <= vm + span and prot == 1]
            check(covered == [start] and start + length <= len(data), "unmapped shared exports")
            verified[name] = bytes(data[start:start + length])
        self.tables.update(verified)
        self.linkedit_sha256 = hashlib.sha256(data).hexdigest()

    def audit(self, paths):
        stats = dict.fromkeys(("imports", "weak_imports", "weak_library_imports", "required",
                               "local", "whole", "named", "renamed", "missing_required"), 0)
        special, misses = Counter(), []
        digest = hashlib.sha256()
        for path in sorted(paths):
            libs = tuple(self.images[path])
            for ordinal, weak, symbol in self.rows[path]:
                stats["imports"] += 1
                stats["weak_imports"] += weak
                if ordinal <= 0:
                    check(ordinal in (0, -1, -2, -3), "unsupported special library ordinal")
                    special[str(ordinal)] += 1
                    digest.update(json.dumps([path, ordinal, weak, symbol.hex()]).encode())
                    continue
                check(ordinal <= len(libs), "invalid import library ordinal")
                library = libs[ordinal - 1]
                soft = bool(self.images[path][library] & closure.WEAK)
                stats["weak_library_imports"] += soft
                stats["required"] += not (soft or weak)
                found = resolve(self.tables, self.images, library, symbol)
                row = [path, ordinal, library, weak, soft, symbol.hex()]
                if found is None:
                    stats["missing_required"] += not (weak or soft)
                    misses.append(dict(program=path, library=library, symbol_sha256=hashlib.sha256(symbol).hexdigest(),
                                       weak_import=weak, weak_library=soft))
                else:
                    kind, final, target = found
                    stats[kind] += 1
                    stats["renamed"] += target != symbol
                    row.extend([kind, final, target.hex()])
                digest.update(json.dumps(row).encode())
        return dict(programs=len(paths), **stats, special_ordinals=dict(special), missing=misses,
                    resolution_sha256=digest.hexdigest())

    def results(self, support):
        check(self.linkedit_sha256 and set(self.tables) == self.images.keys() - self.rows.keys(),
              "missing library export tables")
        check(set(support) <= self.rows.keys(), "missing startup program")
        groups = {name: self.audit([name]) for name in support}
        groups["selected"] = self.audit(list(self.rows))
        return dict(groups=groups, export_tables=len(self.tables), linkedit_sha256=self.linkedit_sha256)


def attest(report, baseline):
    check(report["closure"] == json.loads(baseline) and report["closure"]["build"] == "24A446"
          and report["closure"]["inspection"] == "offline", "recursive evidence changed")
    return dict(inspection="offline", build="24A446", closure_sha256=hashlib.sha256(baseline).hexdigest(),
                **report["symbols"])

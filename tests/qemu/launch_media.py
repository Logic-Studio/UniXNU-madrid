"""Read the original init, dyld and its cache index from a verified 24A446 pair.

This offline check never starts an executable. The cache index lists install names,
not the result of runtime binding. No signature or trust entry is changed.
"""
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
import re
import struct
import subprocess
import uuid

from wiring import require

CACHE = "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e"
LIBRARY = {0xC: "required", 0x80000018: "weak", 0x8000001F: "reexport", 0x80000023: "upward"}


def read_item(archiver, image, name, limit=2 << 20):
    # Only called for fixed paths after the runner has verified both raw images.
    data = subprocess.run([archiver, "x", "-tapfs", "-so", image, name],
                          stdout=subprocess.PIPE, check=True, timeout=90).stdout
    require(0 < len(data) < limit, "unexpected init file size")
    return data


def cstr(raw, start):
    require(0 <= start < len(raw), "string offset outside input")
    end = raw.find(b"\0", start, start+1024)
    require(end > start, "missing string terminator")
    return raw[start:end].decode("ascii")


def trust_entry(bundle, identity):
    """Match an aligned SHA-256 CDHash in the original static (OS) v2 module only."""
    count, start, end = struct.unpack_from("<III", bundle)
    require(count == 2 and start == 12 and start + 24 <= end < len(bundle), "trust bundle layout")
    version, _, rows = struct.unpack_from("<I16sI", bundle, start)
    require(version == 2 and start + 24*(rows+1) == end, "trust module layout")
    return any(bundle[p:p+20] == identity and bundle[p+20] == 2 for p in range(start+24, end, 24))


def signature(raw, start, length, trust):
    """Read the embedded SHA-256 CodeDirectory as stored, independent of the CPU granule."""
    require(start + length == len(raw), "init signature range")
    blob = raw[start:]
    magic, size, count = struct.unpack_from(">III", blob)
    require(magic == 0xfade0cc0 and 12+8*count <= size <= length, "init signature structure")
    indices = [struct.unpack_from(">II", blob, 12+8*i) for i in range(count)]
    offset, = [pos for slot, pos in indices if slot == 0]
    magic, n, _, _, hashes, ident, special, pages, limit, width, kind, _, shift = struct.unpack_from(
        ">9I4B", blob, offset)
    require(magic == 0xfade0c02 and offset >= 12+8*count and offset+n <= size and limit == start
            and width == 32 and kind == 2 and shift in (12, 14) and 40 <= ident < hashes-special*width
            and hashes+width*pages <= n, "init CodeDirectory")
    directory = blob[offset:offset+n]
    cdhash = sha256(directory).digest()[:20]
    unit = 1 << shift
    require(pages == (limit+unit-1)//unit, "init signature coverage")
    matched = sum(sha256(raw[i*unit:min(limit, (i+1)*unit)]).digest() ==
                  directory[hashes+i*width:hashes+(i+1)*width] for i in range(pages))
    return dict(identifier=cstr(directory, ident), cdhash=cdhash.hex(), static_trust=trust_entry(trust, cdhash),
                hash_page_bytes=unit, signed_bytes=limit, pages=pages, pages_matched=matched)


def executable(raw, trust, expected_type):
    magic, cpu, subtype, kind, ncmds, size = struct.unpack_from("<6I", raw)
    end = 32 + size
    require((magic, cpu, subtype & 0xffffff, kind) == (0xfeedfacf, 0x100000c, 2, expected_type)
            and 32 < end <= len(raw) and 1 <= ncmds <= size//8, "arm64e init image")
    offset, libs = 32, {}
    info = dict(bytes=len(raw), sha256=sha256(raw).hexdigest())
    for _ in range(ncmds):
        op, count = struct.unpack_from("<II", raw, offset)
        require(count >= 8 and not count % 8 and offset+count <= end, "init load command")
        cmd = raw[offset:offset+count]
        if op in LIBRARY or op == 0xE:
            name = cstr(cmd, struct.unpack_from("<I", cmd, 8)[0])
            if op == 0xE:
                info["interpreter"] = name
            else:
                libs[name] = LIBRARY[op]
        elif op == 0x1b:
            info["uuid"] = str(uuid.UUID(bytes=cmd[8:24])).upper()
        elif op == 0x1d:
            info["code"] = signature(raw, *struct.unpack_from("<II", cmd, 8), trust)
        elif op == 0x80000028:
            info["main_file_offset"] = struct.unpack_from("<Q", cmd, 8)[0]
        elif op == 0x32:
            require(struct.unpack_from("<I", cmd, 8)[0] == 2, "expected iOS image")
        offset += count
    require(offset == end and "code" in info and "uuid" in info, "incomplete init image")
    return info, libs


def cached_library(cache, address, index, base):
    """Read the install name and dependency commands of a dylib in a 24A446 text subcache."""
    start, count = struct.unpack_from("<II", cache, 16)
    require(count == 1 and start + 32 <= len(cache), "text subcache mapping")
    vm, size, offset, _, prot = struct.unpack_from("<QQQII", cache, start)
    require(vm == base and vm <= address and address + 32 <= vm + size and offset + size <= len(cache)
            and prot & 5 == 5, "cached library is outside its executable mapping")
    at = address - vm + offset
    magic, cpu, sub, kind, ncmds, length = struct.unpack_from("<6I", cache, at)
    p, end = at+32, at+32+length
    require((magic, cpu, sub & 0xffffff, kind) == (0xfeedfacf, 0x100000c, 2, 6)
            and 0 < ncmds*8 <= length and end <= offset+size, "arm64e cached library header")
    identity = identifier = None
    covered = False
    links = []
    for _ in range(ncmds):
        require(p+8 <= end, "short cached command")
        op, n = struct.unpack_from("<II", cache, p)
        require(n >= 8 and n % 8 == 0 and p+n <= end, "cached load command")
        cmd = cache[p:p+n]
        if op in LIBRARY or op == 0xd:
            require(n >= 24, "short dylib command")
            name_offset, = struct.unpack_from("<I", cmd, 8)
            require(24 <= name_offset < n, "dylib name offset")
            path = cstr(cmd, name_offset)
            if op == 0xd:
                require(identity is None and index.get(path) == address, "cached dylib install name")
                identity = path
            else:
                links.append((path, LIBRARY[op]))
        elif op == 0x19 and cmd[8:24].rstrip(b"\0") == b"__TEXT":
            require(n >= 72 and not covered, "cached text command")
            va, vmsize, fileoff, length = struct.unpack_from("<4Q", cmd, 24)
            require(va == address and fileoff == at and end-at <= length <= vmsize and at+length <= offset+size,
                    "cached text extent")
            covered = True
        elif op == 0x1b:
            require(n == 24 and identifier is None and any(cmd[8:24]), "cached dylib UUID")
            identifier = str(uuid.UUID(bytes=cmd[8:24])).upper()
        p += n
    require(p == end and covered and identity and identifier, "incomplete cached library")
    return identity, identifier, links


def library_graph(raw, index, libs, read):
    """Walk launchd's dependencies using the dyld_subcache_entry array, following aliases once.

    See apple-oss-distributions/dyld, include/mach-o/dyld_cache_format.h.
    No LINKEDIT decoding, binding or execution is inferred from a load command.
    """
    main, = struct.unpack_from("<I", raw, 16)
    require(main + 32 <= len(raw), "main cache mapping offset")
    base, = struct.unpack_from("<Q", raw, main)
    start, count = struct.unpack_from("<II", raw, 0x188)
    require(0 < count < 256 and start + 56*count <= len(raw), "arm64e subcache table")
    addresses, parts = [], {}
    for i in range(count):
        uid, delta, name = struct.unpack_from("<16sQ32s", raw, start + 56*i)
        suffix = name.rstrip(b"\0").decode("ascii")
        require(any(uid) and suffix not in parts and delta and (not addresses or base+delta > addresses[-1]),
                "duplicate or unordered subcache")
        addresses.append(base+delta)
        parts[suffix] = (uid, base+delta)
    suffixes = list(parts)
    pending, seen, missing, commands = {}, set(), [], Counter()

    def queue(parent, links):
        for path, how in links:
            commands[how] += 1
            addr = index.get(path)
            if addr is None:
                missing.append(dict(name=path, parent=parent, link=how))
            elif addr not in seen:
                slot = bisect_right(addresses, addr)-1
                require(slot >= 0 and re.fullmatch(r"\.[0-9]{2}", suffixes[slot]), "expected code subcache")
                pending.setdefault(suffixes[slot], []).append(addr)
                seen.add(addr)

    queue("/sbin/launchd", libs.items())
    images, opened = {}, {}
    while pending:
        suffix = max(pending, key=lambda s: len(pending[s]))
        uid, start = parts[suffix]
        cache = read(CACHE+suffix)
        require(cache[:16] == raw[:16] and cache[88:104] == uid, "wrong code subcache")
        opened[suffix] = str(uuid.UUID(bytes=uid)).upper()
        # Consume new references to this same file while it is in memory.
        while pending[suffix]:
            address = pending[suffix].pop()
            name, uuid_text, dependencies = cached_library(cache, address, index, start)
            images[name] = dict(uuid=uuid_text, subcache=suffix)
            queue(name, dependencies)
        del pending[suffix], cache
    return dict(images=images, subcaches=opened, commands=dict(commands), unindexed=missing)


def shared_cache(raw, libs, read=None):
    # dyld_cache_header and dyld_cache_image_info in Apple's dyld_cache_format.h.
    require(raw[:16] == b"dyld_v1  arm64e\0" and struct.unpack_from("<I", raw, 16)[0] >= 0x1cc,
            "24A446 arm64e shared cache")
    offset, count = struct.unpack_from("<II", raw, 0x1c0)
    require(count and offset+32*count <= len(raw), "shared cache image table")
    names = {}
    for i in range(count):
        address, _, _, name = struct.unpack_from("<QQQI", raw, offset+32*i)
        path = cstr(raw, name)
        require(names.setdefault(path, address) == address, "ambiguous shared cache path")
    result = dict(uuid=str(uuid.UUID(bytes=raw[88:104])).upper(), images=count,
                  dependencies={key: dict(link=kind, indexed=key in names) for key, kind in sorted(libs.items())})
    if read:
        result["libraries"] = library_graph(raw, names, libs, read)
    return result


def inspect(archiver, images, trust, *, libraries=False):
    os_image, system_image = images
    init, libs = executable(read_item(archiver, os_image, "sbin/launchd"), trust, 2)
    require(init.get("interpreter") == "/usr/lib/dyld" and "main_file_offset" in init, "init loader")
    dyld, _ = executable(read_item(archiver, os_image, "usr/lib/dyld"), trust, 7)
    def read(name):
        return read_item(archiver, system_image, name, 160 << 20)
    index = shared_cache(read_item(archiver, system_image, CACHE), libs, read if libraries else None)
    return dict(launchd=init, dyld=dyld, systemos_cache=index, scope="offline inputs only")

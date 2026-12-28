"""QEMU boot collection with just the source-built XNU. No kext or trust inputs."""
from hashlib import sha256
import plistlib
import struct

import boot_collection
from fileset_layout import Layout
from fileset_segmented import SegmentedEmit
from kc_image import Image
from wiring import require

PAGE = 16384
MEMBER = "com.apple.kernel"


def source_input(directory, meta):
    """Use only the single source-built DEVELOPMENT linked with the standalone test."""
    path = directory / "madrid.development.macho"
    require(path.is_file() and not path.is_symlink(), "missing source XNU")
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == meta["fileset_input_sha256"], "standalone source digest")
    source = Image(raw)
    require(source.kind == 2 and not source.entries, "unexpected collection input")
    image, kernel = make(source)
    require(len(kernel.symbols()) and len(kernel.function_starts()) == len(source.function_starts()),
            "source symbol or function table")
    return image, kernel


def shell(source):
    """Plan an empty, single-entry container for the pinned XnuPrelink kit."""
    cursor = 0
    blocks = []
    sizes = {s["name"]: s["size"] for s in source.segments}
    def segment(label, size, prot, section=None):
        nonlocal cursor
        require(size > 0 and size % PAGE == 0, "source KC unaligned " + label.decode())
        offset = cursor
        cursor += size
        sec = b""
        if section:
            sec = struct.pack("<16s16sQQIIIIIIII", section, label, source.base+offset, size, offset, 14, 0, 0, 0, 0, 0, 0)
        blocks.append(struct.pack("<II16sQQQQIIII", 25, 72+len(sec), label, source.base+offset, size,
                                  offset, size, prot, prot, int(bool(section)), 0) + sec)
        return offset

    cpu, subtype = struct.unpack_from("<II", source.data, 4)
    require((cpu, subtype) == (0x100000c, 0xc0000002), "arm64e kernel ABI")
    def header(kind, commands):
        return struct.pack("<8I", 0xfeedfacf, cpu, subtype, kind, len(commands),
                           sum(map(len, commands)), 0, 0) + b"".join(commands)

    segment(b"__TEXT", PAGE, 1)
    start = segment(b"__PRELINK_TEXT", sizes["__TEXT"], 1)
    segment(b"__DATA_CONST", sizes["__DATA_CONST"]+sizes["__LASTDATA_CONST"]+PAGE, 3)
    segment(b"__TEXT_EXEC", sizes["__TEXT_EXEC"]+sizes["__KLD"]+PAGE, 5)
    segment(b"__DATA", sizes["__DATA"], 3)
    info = segment(b"__PRELINK_INFO", PAGE, 1, b"__info")
    link = segment(b"__LINKEDIT", PAGE, 1)
    empty = struct.pack("<8I", 0, 28, 28, 28, 0, 1, 0, 0)
    blocks.append(struct.pack("<IIII", 0x80000034, 16, link, len(empty)))
    off, size = source.command(5)
    blocks.append(source.data[off:off+size])
    ident = sha256(source.data).digest()[:16]
    blocks.append(struct.pack("<II16s", 0x1b, 24, ident))
    blocks.append(struct.pack("<IIQQII24s", 0x80000035, 56, source.base+start, start, 32, 0, MEMBER.encode()))
    raw = bytearray(cursor)
    outer = header(12, blocks)
    require(len(outer) < PAGE, "collection header")
    raw[:len(outer)] = outer
    placeholder = header(2, [struct.pack("<II16sQQQQIIII", 25, 72, b"__TEXT", source.base+start,
                                         PAGE, start, PAGE, 1, 1, 0, 0)])
    raw[start:start+len(placeholder)] = placeholder
    raw[link:link+len(empty)] = empty
    xml = plistlib.dumps({"_PrelinkInfoDictionary": [], "_PrelinkKCID": ident, "OSPrelinkInfoContainsUUIDs": True})
    require(len(xml) < PAGE, "empty extension list")
    raw[info:info+len(xml)] = xml
    return Image(bytes(raw))


class SourceLayout(Layout):
    def place_text(self):
        # XNU derives both coalesced ranges from the embedded kernel.
        # Reserve one zero alignment page in each and use the kit's
        # full overlap, ordering and page alignment validation.
        require(not self.occupied, "unexpected resident code")
        const = self.roots["__DATA_CONST"]
        boundary = const["va"] + const["size"]
        code = self.roots["__TEXT_EXEC"]["va"]
        self.occupied.extend([(boundary-PAGE, boundary), (code, code+PAGE)])
        super().place_text()


def make(source):
    require(source.kind == 2 and not source.entries and source.base == boot_collection.LINK
            and source.command(0x80000034), "source-only development input required")
    template = shell(source)
    require(set(template.entries) == {MEMBER} and not template.fixups(), "single source entry required")
    build = SegmentedEmit(template, source, {}, set(), page_size=PAGE)
    build.layout = SourceLayout(template, source, set(), page_size=PAGE)
    layout = build.layout
    require(layout.text_rodata is None and "__NATIVE_DATA" not in layout.roots, "unexpected split source layout")
    build.fileoff = layout.placements["__TEXT"] - template.base
    build.data.extend(bytes(layout.size - len(build.data)))
    for s in source.segments:
        if not s["filesize"]:
            continue
        at, length = layout.placements[s["name"]] - template.base, s["filesize"]
        require(0 < length <= layout.span(s["name"]), "source exceeds reserved span")
        build.data[at:at+length] = source.read(s["va"], length)
    xml = layout.roots["__PRELINK_INFO"]["fileoff"]
    orig = next(s for s in template.segments if s["name"] == "__PRELINK_INFO")
    build.data[xml:xml+PAGE] = template.read(orig["va"], PAGE)
    build.table_cursor = layout.table_begin
    build.rewrite_native_chains()
    build.rebuild_linkedit()
    build.rewrite_branches()
    build.seal_components()
    build.patch_entry_header()
    build.patch_headers()
    require(not build.missing and not build.original_branches, "unexpected external reference")
    image = Image(bytes(build.data))
    require(set(image.entries) == {MEMBER}, "unexpected collection member")
    kernel = Image(image.data, image.entries[MEMBER][1])
    info = boot_collection.header(image, kernel)
    require(boot_collection.prelink(image, info) == {} and len(image.fixups()) == len(source.fixups()),
            "unexpected extension or relocation count")
    return image, kernel

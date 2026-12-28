"""Read back the two nested FFS2 volumes of the disposable ArmVirtQemu build."""
from hashlib import sha256
import lzma
from pathlib import Path
import struct
import sys
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/"tools"))
from stage_ramdisk import DRIVER, DRIVER_GUID
from verify_efi import inspect
from wiring import require

EDK2 = "fbe0805b2091393406952e84724188f8c1941837"
APP = "9B665204-A133-47A2-9396-9E2B370A4E25"
REGISTER = "29B950CF-586D-49EA-9D71-F88645CCDAF6"
LOADER = "1B64AF87-8415-4B57-9B16-680D70913B9F"
# PI PUSH, PUSH, AND, END from the two variable architecture protocols.
DEPEX = (b"\x02" + UUID("1E5668E2-8481-11D4-BCF1-0080C73C8881").bytes_le
         + b"\x02" + UUID("6441F818-6362-4E44-B570-7DBA31DD2453").bytes_le + b"\x03\x08")
MODULES = {APP: ("UniXNU.efi", 9, None), REGISTER: ("UniXNUDxe.efi", 7, DEPEX),
           LOADER: ("DarwinBoot.efi", 7, None), DRIVER_GUID: (DRIVER, 7, b"\x06\x08")}


def u24(buf):
    return int.from_bytes(buf, "little")


def files(blob):
    """Pinned FFS2 layout, excluding pad files and extended large-file headers."""
    require(len(blob) >= 72 and blob[16:32] == UUID("8C8CE578-8A3D-4F1C-9935-896185C32DD3").bytes_le,
            "ArmVirt FFS2 volume")
    size, tag, attr, length, _, ext, reserved, rev = struct.unpack_from("<Q4sIHHHBB", blob, 32)
    require(size <= len(blob) and tag == b"_FVH" and attr & 0x800 and 72 <= length < size
            and length % 8 == 0 and not reserved and rev == 2
            and not sum(struct.unpack_from(f"<{length//2}H", blob)) % 65536, "firmware volume header")
    if ext:
        require(length+24 <= ext <= size-20 and struct.unpack_from("<I", blob, ext+16)[0] == 20, "FV extension")
    pos = length
    while pos+24 <= size:
        head = blob[pos:pos+24]
        if head == b"\xff"*24:
            break
        kind, flags, state = head[18], head[19], head[23]
        n = u24(head[20:23])
        require(not flags & 1 and 24 <= n < 0xffffff and pos+n <= size and state == 0xf8
                and (sum(head)-state-head[17]) % 256 == 0, "FFS file header")
        body = blob[pos+24:pos+n]
        require(head[17] == ((-sum(body)) % 256 if flags & 0x40 else 0xaa), "FFS file checksum")
        if kind != 0xf0:
            yield UUID(bytes_le=head[:16]), kind, body
        pos += (n+7) & -8
    require(all(b == 0xff for b in blob[pos:size]), "data after FV free space")


def sections(blob):
    pos = 0
    while pos < len(blob):
        require(pos+4 <= len(blob), "short PI section")
        n = u24(blob[pos:pos+3])
        require(4 <= n < 0xffffff and pos+n <= len(blob), "PI section length")
        yield blob[pos+3], blob[pos+4:pos+n]
        pos += (n+3) & -4


def main_volume(fd):
    require(len(fd) == 64 << 20, "ArmVirt pflash capacity")
    outer = list(files(fd[0x1000:]))
    child, = [data for guid, kind, data in outer if kind == 11 and
              guid == UUID("9E21FD93-9C72-4C15-8C4B-E77F1DB2D792")]
    (kind, body), = sections(child)
    require(kind == 2 and body[:16] == UUID("EE4E5898-3914-4259-9D6E-DC7BD79403CF").bytes_le
            and struct.unpack_from("<HH", body, 16) == (24, 1), "ArmVirt GUID-defined section")
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=64 << 20)
    raw = decoder.decompress(body[20:], max_length=16 << 20)
    require(decoder.eof and not decoder.unused_data, "incomplete or oversized DXE image")
    records = list(sections(raw))
    require([k for k, _ in records] in ([0x17], [0x19, 0x17]), "expected one aligned FV image")
    main = records[-1][1]
    require(len(main) == struct.unpack_from("<Q", main, 32)[0], "encapsulated FV length")
    return main


def audit(fd, hashes):
    main = main_volume(fd)
    entries = list(files(main))
    actual = {}
    for ident, (name, expected, depends) in MODULES.items():
        (kind, data), = [(k, v) for g, k, v in entries if g == UUID(ident)]
        require(kind == expected, "wrong FV file type " + name)
        records = list(sections(data))
        require([k for k, _ in records] == ([0x13] if depends else [])+[0x10, 0x15], "module sections " + name)
        if depends:
            require(records[0][1] == depends, "module dependencies " + name)
        require(records[-1][1].decode("utf-16-le") == Path(name).stem+"\0", "module name " + name)
        actual[name] = inspect(records[-2][1], application=expected == 9)
    require(actual == hashes and len(set(actual.values())) == 4, "embedded RELEASE modules changed")
    return dict(main_sha256=sha256(main).hexdigest(), bytes=len(main), files=len(entries),
                module_count=len(actual), registrar_dependencies=True)

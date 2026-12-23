"""Host-only APFS probes using immutable 23F77 input files and disposable guest RAM."""
import hashlib
import re
import struct

# SHA-384 of the complete IPSW member as checked against BuildManifest.
MEMBERS = {
    "RestoreRamDisk": ("5d84a3a56977f706a6ac6c05d266c1c79695c8e4bb9048d49edbe27a25663809"
                       "d6b4e5cca615450934c6e46c6fab044f"),
    "Cryptex1,AppOS": ("b9d782f49f981f68927fd4af2fad0be893147fc333428c01f862ae57dd1a17a"
                       "ff645ec191b3b404f83e1d96b62d658fa"),
}


def disk_payload(path):
    if not path.is_file() or path.stat().st_size not in (232783899, 14680064):
        raise ValueError("expected a regular 23F77 disk component")
    return verified_member(path.read_bytes())


def verified_member(raw):
    from unixnu.ipsw import im4p_payload
    digest = hashlib.sha384(raw).hexdigest()
    for name, expected in MEMBERS.items():
        if digest == expected:
            payload = im4p_payload(raw) if name == "RestoreRamDisk" else raw
            magic, block, count = struct.unpack_from("<4sIQ", payload, 32)
            if magic != b"NXSB" or block != 4096 or block * count != len(payload):
                raise ValueError("bad APFS container bounds")
            return name, payload
    raise ValueError("unverified 23F77 input")


def return_site(image, points):
    from kc_image import scan
    symbols = {name: pc for pc, name in points.items()}
    start = symbols["_bsd_init"]
    calls = scan(image.read(start, 4096), start)[0]
    site, = [pc + 4 for pc, dest, link in calls if link and dest == symbols["_vfs_mountroot"]]
    return site


def mount_result(lines, points):
    """First vfs_mountroot call only. Require the caller's PC and same SP."""
    stack = None
    pending = None
    for line in lines:
        pc = re.match(r"\s*PC=([0-9a-fA-F]+)\s+X00=([0-9a-fA-F]+)\b", line)
        if pc:
            pending = points.get(int(pc[1], 16))
            if pending == "_panic":
                return None
            result = int(pc[2], 16) & 0xffffffff
            continue
        if pending not in ("_vfs_mountroot", "vfs_mountroot return"):
            continue
        frame = re.search(r"\bX30=([0-9a-fA-F]+)\s+SP=([0-9a-fA-F]+)\b", line)
        if not frame:
            continue
        lr, sp = (int(x, 16) for x in frame.groups())
        if pending == "_vfs_mountroot":
            if not sp or stack is not None or points.get(lr) != "vfs_mountroot return":
                raise ValueError("unexpected VFS mount caller")
            stack = sp
        elif stack != sp:
            raise ValueError("unexpected VFS return stack")
        else:
            return result
        pending = None
    return None


def counted_lines(lines):
    """Count only supervisor calls originating at EL0 after an EL1 return."""
    entered = False
    pending = False
    count = 0
    for line in lines:
        if "Exception return from AArch64 EL1 to AArch64 EL0 " in line:
            entered = True
        if entered and pending and line.strip() == "...from EL0 to EL1":
            count += 1
        pending = "Taking exception 2 [SVC] on CPU 0" in line
        yield line, count


def user_calls(lines):
    count = 0
    for _, count in counted_lines(lines):
        pass
    return count

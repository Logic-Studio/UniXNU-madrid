"""Read-only, host-only 23F77 volume input for the QEMU virt md0 experiment."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess

# BuildManifest hashes of the plain inner DMGs (before any UDIF conversion).
DIGESTS = {
    "OS": ("9a9917e6adae969d00ff1f2d88a5cc810ef285e535fca34a2cf4095554377c6c"
           "ffe1ee44a941a532e6f4934ab9fc1241"),
    "Cryptex1,SystemOS": ("69ba817ff21d8eedc50302347dd8aa18f5e34a51c2b57dd38d6416ade7471dad"
                          "ee38b05295af60bb4be3e195f6ca8f39"),
}


def volume(path, directory):
    path = path.resolve(strict=True)
    if not path.is_file():
        raise ValueError("expected a regular 23F77 disk image")
    with path.open("rb") as src:
        digest = hashlib.file_digest(src, "sha384").hexdigest()
    names = [k for k, expected in DIGESTS.items() if digest == expected]
    if path.stat().st_size == 232783899:
        from qemu_mount import disk_payload
        name, data = disk_payload(path)
        if name != "RestoreRamDisk":
            raise ValueError("unexpected control disk")
        dest = directory / "restore.raw"
        dest.write_bytes(data)
        check_container(data[:48], len(data))
        return name, dest, len(data)
    if len(names) != 1:
        raise ValueError("unexpected 23F77 plain disk digest")
    from unixnu.udif import Image
    image = Image(path)
    if image.chunks is not None:
        path = directory / "raw.dmg"
        with path.open("xb") as dest:
            for block in image.blocks():
                dest.write(block)
    with path.open("rb") as src:
        header = src.read(48)
    check_container(header, path.stat().st_size)
    if image.size != path.stat().st_size:
        raise ValueError("unexpected raw image length")
    return names[0], path, image.size


def check_container(header, length):
    if len(header) != 48:
        raise ValueError("truncated APFS header")
    magic, block, count = struct.unpack_from("<4sIQ", header, 32)
    if (magic != b"NXSB" or block != 4096 or count * block != length
            or not length or length % 16384):
        raise ValueError("bad APFS container geometry")


def memory_bytes(size):
    # Keep the staging buffer in XNU's owned RAM. Leave at least 1 GiB for XNU.
    size = (size + (1 << 30) + 0x1fffff) & ~0x1fffff
    if size > 16 << 30:
        raise ValueError("disk plus guest memory exceeds DarwinBoot window")
    return size


def memory_args(name, page_size):
    """Size XNU pools for the 1 GiB beside the wired OS disk, in guest units."""
    if name != "OS":
        return []
    if page_size not in (4096, 16384):
        raise ValueError("unsupported XNU page size")
    # XNU counts all owned RAM, including the large RAMDisk. Without a cap
    # its compressor VA claim alone exceeds the remaining kernel VA budget.
    pages = (256 << 20) // page_size
    return [f"vm_compression_limit={pages}".encode("ascii"),
            b"memorystatus_critical_threshold_mb=64"]


def devices(clang, directory, path, start, size):
    """Stage the signed input via a temporary read-only transport, never a host drive."""
    if not path.is_file() or path.stat().st_size != size or start % 16384:
        raise ValueError("invalid staged volume")
    ld = directory / "stage.ld"
    ld.write_text("ENTRY(_start)\nSECTIONS { . = 0x41200000; .text : { *(.text.entry) *(.text*) } }\n")
    subprocess.run([clang, "--target=aarch64-none-elf", "-O2", "-ffreestanding",
                    "-fno-stack-protector", "-mgeneral-regs-only", "-Wall", "-Wextra", "-Werror",
                    "-nostdlib", "-fuse-ld=lld", "-Wl,--oformat=binary", "-T", ld,
                    f"-DDISK_BASE={start}ULL", f"-DDISK_BYTES={size}ULL",
                    Path(__file__).with_suffix(".c").resolve(), "-o", directory / "stage.bin"],
                   check=True)
    node = {"driver": "raw", "node-name": "stage", "read-only": True,
            "file": {"driver": "file", "filename": str(path.resolve()), "read-only": True}}
    return ["-global", "virtio-mmio.force-legacy=false", "-blockdev", json.dumps(node),
            "-device", "virtio-blk-device,drive=stage", "-device",
            "loader,file=jump.bin,addr=0x41000000,force-raw=on", "-device",
            "loader,file=stage.bin,addr=0x41200000,force-raw=on,cpu-num=0"]

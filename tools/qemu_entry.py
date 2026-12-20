"""Trace early XNU in a disposable QEMU virt guest. Never prepares device media."""

import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from types import SimpleNamespace

from kernel_collection import digest

MILESTONES = (
    "_arm_init",
    "_arm_vm_init",
    "_pmap_bootstrap",
    "_kernel_bootstrap_thread",
    "_trust_cache_runtime_init",
    "_panic",
)


def apple_handles(blob):
    out = bytearray()
    pos = 0

    def visit():
        nonlocal pos
        start = len(out)
        n, c = struct.unpack_from("<II", blob, pos)
        out.extend(blob[pos : pos + 8])
        pos += 8
        props = {}
        for _ in range(n):
            key, width = struct.unpack_from("<32sI", blob, pos)
            stop = pos + 36 + ((width + 3) & -4)
            props[key.rstrip(b"\0")] = blob[pos + 36 : pos + 36 + width]
            out.extend(blob[pos:stop])
            pos = stop
        if b"phandle" in props and b"AAPL,phandle" not in props:
            if len(props[b"phandle"]) != 4:
                raise ValueError("invalid phandle")
            struct.pack_into("<I", out, start, n + 1)
            out.extend(struct.pack("<32sI4s", b"AAPL,phandle", 4, props[b"phandle"]))
        for _ in range(c):
            visit()

    visit()
    if pos != len(blob):
        raise ValueError("trailing ADT bytes")
    return bytes(out)


def trace(log, symbols, layout):
    delta = int(layout["new"], 16) - int(layout["old"], 16)
    seen = []
    for line in log:
        match = re.match(r"^0x([0-9a-fA-F]+):", line)
        if not match:
            continue
        for name in symbols.get(int(match[1], 16) - delta, ()):
            if name in MILESTONES and name not in seen:
                seen.append(name)
                if name == "_panic":
                    return seen
    return seen


def trust_caches(config, cache, source):
    from unixnu import ipsw

    s = ipsw.Ipsw(
        SimpleNamespace(board=config, out_root=cache), source or config["ipsw"]["url"]
    )
    for component in ("StaticTrustCache", "Cryptex1,SystemTrustCache"):
        data = s.read(component)
        if hashlib.sha384(data).digest() != s.identity["Manifest"][component]["Digest"]:
            raise ValueError(f"bad manifest digest: {component}")
        yield ipsw.im4p_payload(data)


def probe(args, p):
    work = args.work.resolve()
    tree = work / "tree"
    sys.path[:0] = [
        str(tree / "kits/XnuPrelink"),
        str(args.upstream.resolve() / "scripts"),
    ]
    from kc_image import Image
    from unixnu.devicetree import generate
    from unixnu.profiles import merge

    board = Path(__file__).resolve().parents[1]
    cfg = tomllib.loads((board / "board.toml").read_text())
    profile = board / "profiles/os" / cfg["board"]["os_profile"] / "profile.toml"
    config = merge(tomllib.loads(profile.read_text()), cfg)
    spec = config["kernel"]["prelink"]
    b = (work / "kernel/kernel.macho").read_bytes()
    native = (tree / spec["kernel"]).read_bytes()
    record = json.loads((work / "kernel/kernel.json").read_bytes())
    if (
        not record["candidate_written"]
        or not record["mapping_complete"]
        or record["missing"]
        or record["stubbed"]
        or record["candidate_sha256"] != digest(b)
        or record["inputs"]["native_sha256"] != digest(native)
        or record["inputs"]["kernelcache_sha256"] != spec["kernelcache_sha256"]
    ):
        raise ValueError("expected matching, complete D93AP prelink inputs")
    tc, cry = trust_caches(config, work.parents[2], args.ipsw)
    image = Image(b)
    pc = next(
        struct.unpack_from("<Q", b, off + 272)[0]
        for cmd, off, n in image.commands
        if cmd == 5
    )
    base = image.base
    # Preserve the virtual offset within the 32 MiB bootstrap window.
    pa = 0x42000000 + (base & 0x1FFFFFF)
    mem = 256 << 20
    config["payload"]["adt"].update(
        owned_memory_size=mem, loader_inputs=True, owned_memory_outside_ranges=16
    )
    (p / "guest.dts").write_text(
        f'/include/ "madrid.dts"\n/ {{ memory@{pa:x} {{ device_type = "memory"; reg = <0 0x{pa:x} 0 0x10000000>; }}; }};\n'
    )
    dtb = p / "guest.dtb"
    subprocess.run(
        [
            "dtc",
            "-I",
            "dts",
            "-O",
            "dtb",
            "-i",
            board / "dts",
            "-i",
            args.soc / "dts",
            "-o",
            dtb,
            p / "guest.dts",
        ],
        check=True,
    )
    adt = apple_handles(
        generate(dtb, config, unique_chip_id="1", data=True, trust=True)
    )
    f = p / "guest.bin"
    with f.open("wb") as out:
        for s in image.segments:
            if s["filesize"]:
                out.seek(s["va"] - base)
                out.write(b[s["fileoff"] : s["fileoff"] + s["filesize"]])
        off = (max(s["va"] + s["size"] - base for s in image.segments) + 16383) & -16384
        x0 = pa + off
        top = pa + off + 16384 + ((len(adt) + 16383) & -16384)
        trust = struct.pack("<III", 2, 12, 12 + len(tc)) + tc + cry
        tag = struct.pack("<32sI", b"TrustCache", 16)
        if adt.count(tag) != 1 or top + len(trust) > pa + mem:
            raise ValueError("invalid guest layout")
        adt = bytearray(adt)
        struct.pack_into("<QQ", adt, adt.index(tag) + 36, top, len(trust))
        out.seek(top - pa)
        out.write(trust)
        top += (len(trust) + 16383) & -16384
        boot_args = bytearray(0x480)
        struct.pack_into("<HH4x4Q", boot_args, 0, 2, 2, base, pa, mem, top)
        struct.pack_into("<QI", boot_args, 96, base + off + 16384, len(adt))
        struct.pack_into("<QQ", boot_args, 0x470, 0, mem)
        out.seek(off)
        out.write(boot_args)
        out.seek(off + 16384)
        out.write(adt)
    # Load x0 with boot_args, then branch via x1 to the physical entry.
    (p / "jump.bin").write_bytes(
        struct.pack(
            "<4I2Q", 0x58000080, 0x580000A1, 0xD61F0020, 0xD503201F, x0, pa + pc - base
        )
    )
    cmd = [
        args.qemu,
        "-machine",
        "virt,gic-version=3",
        "-accel",
        "tcg,thread=single",
        "-icount",
        "shift=0,align=off,sleep=off",
        "-cpu",
        "max",
        "-m",
        "768M",
        "-smp",
        "1",
        "-nodefaults",
        "-display",
        "none",
        "-nic",
        "none",
        "-monitor",
        "none",
        "-serial",
        "none",
        "-no-reboot",
        "-device",
        f"loader,file={f.name},addr={pa:#x},force-raw=on",
        "-device",
        "loader,file=jump.bin,addr=0x41000000,force-raw=on,cpu-num=0",
        "-d",
        "in_asm,int",
        "-D",
        "trace.txt",
    ]
    try:
        subprocess.run(cmd, cwd=p, timeout=args.seconds, check=True)
    except subprocess.TimeoutExpired:
        pass

    with (p / "trace.txt").open(errors="replace") as log:
        seen = trace(
            log,
            Image(native).symbols(),
            record["statistics"]["segment_layout"]["__TEXT_EXEC"],
        )
    print(
        json.dumps(
            {
                "page_size": record["page_size"],
                "translated": seen,
                "runtime_qualified": False,
            }
        )
    )
    if "_panic" in seen:
        raise SystemExit("guest panic, inspect the last translated milestone")
    if seen != list(MILESTONES[:-1]):
        raise SystemExit("incomplete early boot trace")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for path in ("work", "upstream", "soc"):
        parser.add_argument("--" + path, required=True, type=Path)
    parser.add_argument("--ipsw", help="local 24A446 IPSW or profile URL by default")
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--seconds", type=int, choices=range(1, 31), default=6)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        probe(options, Path(temp))

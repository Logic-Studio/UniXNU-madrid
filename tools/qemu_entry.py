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


# QEMU virt GICv3 and timer, verified with -machine virt,gic-version=3,dumpdtb=...
# Replace the node inside the temporary guest tree only.
VIRT_DTS = """
/delete-node/ &gic;
/ {
 interrupt-parent = <&gic>;
 soc {
  gic: interrupt-controller@8000000 {
   compatible = "arm,gic-v3";
   unixnu,adt-name = "intc";
   #interrupt-cells = <3>;
   #address-cells = <0>;
   interrupt-controller;
   reg = <0 0x08000000 0 0x10000>, <0 0x080a0000 0 0xf60000>;
   interrupts = <1 9 4>;
  };
 };
};
&{/timer} { interrupts = <1 13 4>, <1 14 4>, <1 11 4>, <1 10 4>; };
"""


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


REGISTRATIONS = (
    "_coretrust_interface_register",
    "_img4_interface_register",
    "_amfi_interface_register",
    "_amfi_core_entitlements_register",
    "_load_static_trust_cache",
    "_OSKextRemoveKextBootstrap",
    "_machine_lockdown",
    "_PE_lockdown_iokit",
    "__ZN6ArmCpu6mapGicEv",
    "__ZN6ArmCpu9enableGicEv",
    "__ZN6ArmCpu9interruptEv",
    "_rtclock_intr",
    "_bsd_init",
    "_IOFindBSDRoot",
    "_mdevadd",
    "_mdevlookup",
    "_mdevopen",
    "_mountroot",
    "_vfs_mountroot",
    "_vfs_fsadd",
    "_mdevstrategy",
    "_load_init_program",
    "_exec_activate_image",
    "_decmpfs_read_compressed",
    "_load_machfile",
    "_load_dylinker",
    "_IOKitBSDInit",
)


def watchpoints(symbols, layout):
    delta = int(layout["new"], 16) - int(layout["old"], 16)
    wanted = set(MILESTONES + REGISTRATIONS)
    points = {}
    for address, names in symbols.items():
        for name in wanted.intersection(names):
            if address + delta in points or name in points.values():
                raise ValueError("ambiguous early boot symbol")
            points[address + delta] = name
    if set(points.values()) != wanted:
        raise ValueError("missing early boot symbol")
    return points


def panic_reason(image, pointer):
    # Only report known diagnostics. Guest strings can contain sensitive data.
    try:
        value = image.read(pointer, 64).split(b"\0", 1)[0].split(b" @", 1)[0]
    except ValueError:
        return "unknown"
    if value in (b"image4 interface not available", b"amfi interface not available"):
        return value.decode("ascii")
    for prefix, label in ((b"kmem_range_init: vm_map_store_lookup_hole()", "kmem range allocation failed"),
                          (b"Gate used is invalid", "invalid gate"),
                          (b"Process 1 exec of ", "process 1 exec failed"),
                          (b'"Failed to find the root snapshot', "missing root snapshot"),
                          (b"rootvp not authenticated", "root authentication failed")):
        if value.startswith(prefix):
            return label
    return "unknown"


MD_BYTES = 4 << 20


def memory_disk(adt, address, end, size=MD_BYTES):
    tag = struct.pack("<32sI", b"RAMDisk", 16)
    if (adt.count(tag) != 1 or address <= 0 or address % 16384
            or size <= 0 or size % 16384 or address + size > end):
        raise ValueError("invalid simulated RAMDisk range")
    offset = adt.index(tag) + len(tag)
    if adt[offset:offset+16] != bytes(16):
        raise ValueError("RAMDisk descriptor already populated")
    struct.pack_into("<QQ", adt, offset, address, size)
    return address + size


def check_disk_call(name, line, log, disk_va, size):
    # XNU's mdevadd ABI uses 4 KiB units even with 16 KiB CPU pages.
    if name == "_mdevadd":
        fields = dict(re.findall(r"\b(X0[0-3])=([0-9a-fA-F]+)\b", line + " " + next(log, "")))
        args = [int(fields.get(f"X0{i}", "-1"), 16) for i in range(4)]
        if args != [0xffffffff, disk_va >> 12, size >> 12, 0]:
            raise ValueError("incorrect md0 base, length or registration flags")
    if name == "_mdevlookup" and int(re.search(r"X00=([0-9a-fA-F]+)", line)[1], 16):
        raise ValueError("unexpected memory disk number")


def reached_md0(seen):
    expected = ["_IOFindBSDRoot", "_mdevadd", "_mdevlookup", "_vfs_mountroot", "_mdevopen"]
    return "_panic" not in seen and [s for s in seen if s in expected] == expected


def reached_apfs(seen, md0):
    expected = ["APFS vfs_fsadd caller"]
    if md0:
        expected += ["_vfs_mountroot", "_mdevopen", "_mdevstrategy"]
    return "_panic" not in seen and [s for s in seen if s in expected] == expected


def trace(log, points, image, disk_va=None, apfs_text=None, size=MD_BYTES):
    log = iter(log)
    seen = []
    pending = False
    for line in log:
        if pending:
            lr = re.search(r"\bX30=([0-9a-fA-F]+)\b", line)
            if lr:
                pending = False
                if int(lr[1], 16) in apfs_text and "APFS vfs_fsadd caller" not in seen:
                    seen.append("APFS vfs_fsadd caller")
        match = re.match(r"^\s*PC=([0-9a-fA-F]+)\s+X00=([0-9a-fA-F]+)\b", line)
        if not match:
            continue
        name = points.get(int(match[1], 16))
        pending = name == "_vfs_fsadd" and apfs_text is not None
        if name and name not in seen:
            if disk_va is not None:
                check_disk_call(name, line, log, disk_va, size)
            seen.append(name)
            if name == "_panic":
                return seen, panic_reason(image, int(match[2], 16))
    return seen, None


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


def reached_coretrust(seen):
    expected = [*MILESTONES[:4], "_coretrust_interface_register", "_trust_cache_runtime_init"]
    return [s for s in seen if s in expected] == expected


def reached_amfi(seen):
    expected = ["_coretrust_interface_register", "_img4_interface_register", "AMFI wrapper",
                "_amfi_interface_register", "_amfi_core_entitlements_register",
                "_trust_cache_runtime_init", "_load_static_trust_cache",
                "_OSKextRemoveKextBootstrap", "_machine_lockdown"]
    return [s for s in seen if s in expected] == expected


def reached_root_search(seen):
    # CPU registration and BSD initialization run on different threads.
    # Only require ordering within each execution path.
    bsd = ["_machine_lockdown", "_PE_lockdown_iokit", "_bsd_init",
           "_IOKitBSDInit", "_IOFindBSDRoot"]
    irq = ["__ZN6ArmCpu6mapGicEv", "__ZN6ArmCpu9enableGicEv",
           "__ZN6ArmCpu9interruptEv", "_rtclock_intr"]
    return "_panic" not in seen and all(
        [s for s in seen if s in path] == path for path in (bsd, irq)
    )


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
    # Report the real virtual environment here only, never in board data.
    config["adt"].setdefault("defaults", {}).setdefault("u32", {})["vmm-present"] = 1
    # XNU DEVELOPMENT requires a declared CTRR state. virt has no Apple CTRR.
    config["adt"]["chosen"]["u32"]["kernel-ctrr-to-be-enabled"] = 0
    spec = config["kernel"]["prelink"]
    stem = work / "kernel" / ("apfs" if args.apfs else "amfi" if args.amfi else "kernel")
    b = stem.with_suffix(".macho").read_bytes()
    native = (tree / spec["kernel"]).read_bytes()
    record = json.loads(stem.with_suffix(".json").read_bytes())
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
    apfs_text = None
    if args.amfi:
        from kernel_registration import AMFI, verify
        from kernel_providers import APFS
        if (APFS in image.entries) != args.apfs:
            raise ValueError("unexpected filesystem component selection")
        if args.apfs:
            driver = Image(b, image.entries[APFS][1])
            code, = [s for s in driver.segments if s["name"] == "__TEXT_EXEC"]
            apfs_text = range(code["va"], code["va"] + code["filesize"])
        if AMFI not in image.entries:
            raise ValueError("missing AMFI component")
        init = {AMFI: int(record["early_security_init"][AMFI], 16)}
        verify(image, init, int(record["collection_slide"], 16))
    pc = next(
        struct.unpack_from("<Q", b, off + 272)[0]
        for cmd, off, n in image.commands
        if cmd == 5
    )
    base = image.base
    # Preserve the virtual offset within the 32 MiB bootstrap window.
    pa = 0x42000000 + (base & 0x1FFFFFF)
    from qemu_mount import disk_payload, return_site, mount_result, user_calls, verified_member
    disk_name, payload = ("blank", bytes(MD_BYTES)) if args.probe_md0 else (None, b"")
    if args.disk_component:
        disk_name, payload = disk_payload(args.disk_component)
    elif args.restore_md0:
        from unixnu.ipsw import Ipsw
        src = Ipsw(SimpleNamespace(board=config, out_root=work.parents[2]),
                   args.ipsw or config["ipsw"]["url"])
        raw = src.read("RestoreRamDisk")
        if hashlib.sha384(raw).digest() != src.identity["Manifest"]["RestoreRamDisk"]["Digest"]:
            raise ValueError("RestoreRamDisk manifest mismatch")
        disk_name, payload = verified_member(raw)
        if disk_name != "RestoreRamDisk":
            raise ValueError("unexpected restore input")
        del raw
    system_disk = getattr(args, "system_disk", None)
    disk_size = len(payload)
    mem = (512 if disk_name not in (None, "blank") else 256) << 20
    if system_disk:
        from qemu_disk import devices, memory_args, memory_bytes, volume
        disk_name, raw_path, disk_size = volume(system_disk, p)
        mem = memory_bytes(disk_size)
    config["payload"]["adt"].update(
        owned_memory_size=mem, loader_inputs=True, owned_memory_outside_ranges=16
    )
    (p / "guest.dts").write_text(
        f'/include/ "madrid.dts"\n/ {{ memory@{pa:x} {{ device_type = "memory"; reg = <0 0x{pa:x} 0x{mem >> 32:x} 0x{mem & 0xffffffff:x}>; }}; }};\n' + VIRT_DTS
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
    # Only declare a RAM disk for the md0 test. An empty RAMDisk descriptor
    # would send IOFindBSDRoot to physical address zero.
    adt = apple_handles(
        generate(dtb, config, unique_chip_id="1", data=args.probe_md0, trust=True)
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
        disk_va = None
        if args.probe_md0:
            disk_va = base + top - pa
            out.seek(top - pa)
            disk_pa = top
            top = memory_disk(adt, top, pa + mem, disk_size)
            if not system_disk:
                out.write(payload)
        boot_args = bytearray(0x480)
        struct.pack_into("<HH4x4Q", boot_args, 0, 2, 2, base, pa, mem, top)
        struct.pack_into("<QI", boot_args, 96, base + off + 16384, len(adt))
        params = [b"rd=md0"] if args.probe_md0 else []
        if system_disk:
            params.extend(memory_args(disk_name, record["page_size"]))
        if args.amfi and record["page_size"] == 4096:
            # Native __TEXT shares the prelink region. Keep page attributes
            # consistent when XNU tightens the enclosing range at lockdown.
            params.append(b"use_contiguous_hint=0")
        struct.pack_into("1024s", boot_args, 0x6C, b" ".join(params))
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
    symbols = Image(native).symbols()
    layout = record["statistics"]["segment_layout"]["__TEXT_EXEC"]
    points = watchpoints(symbols, layout)
    if args.amfi:
        points[(init[AMFI] + int(record["collection_slide"], 16)) % (1 << 64)] = "AMFI wrapper"
    if args.apfs and args.probe_md0:
        points[return_site(image, points)] = "vfs_mountroot return"
    addresses = set(points)
    if disk_name in ("RestoreRamDisk", "OS"):
        from qemu_ignition import locate, observe, ignition_status
        sites = locate(image, symbols, layout)
        addresses.update(sites.addresses())
    loaders = ["-device", "loader,file=jump.bin,addr=0x41000000,force-raw=on,cpu-num=0"]
    if system_disk:
        loaders = devices(args.clang, p, raw_path, disk_pa, disk_size)
    cmd = [
        args.qemu,
        "-machine",
        "virt,gic-version=3",
        "-accel",
        "tcg,thread=single",
        "-icount",
        "shift=0,align=off,sleep=off",
        "-cpu",
        "max,cntfrq=19200000",
        "-m",
        f"{(mem >> 20) + 256}M" if system_disk else "768M",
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
        *loaders,
        "-d",
        "cpu,int" if disk_name in ("RestoreRamDisk", "OS") else "cpu",
        "-dfilter",
        ",".join(f"{pc:#x}+4" for pc in sorted(addresses)),
        "-D",
        "trace.txt",
    ]
    counts = None
    if getattr(args, "service_snapshot", False):
        from kernel_service import service_layout, snapshot
        classes = service_layout(image, symbols, record["statistics"]["segment_layout"])
        counts = snapshot(cmd, p, args.seconds, classes, base, pa, off)
    else:
        try:
            subprocess.run(cmd, cwd=p, timeout=args.seconds, check=True)
        except subprocess.TimeoutExpired:
            pass

    with (p / "trace.txt").open(errors="replace") as log:
        seen, reason = trace(log, points, image, disk_va, apfs_text, disk_size)
        result = None
        if args.apfs and args.probe_md0:
            log.seek(0)
            result = mount_result(log, points)
        log.seek(0)
        calls = user_calls(log) if disk_name in ("RestoreRamDisk", "OS") else None
        ignition = status = None
        if disk_name in ("RestoreRamDisk", "OS"):
            log.seek(0)
            ignition = observe(log, sites)
            status = ignition_status(ignition)
    print(
        json.dumps(
            {
                "page_size": record["page_size"],
                "collection": stem.name,
                "md0": disk_name,
                "el0_svc_count": calls,
                "image4": ignition,
                "image4_status": status,
                "class_instance_counts": counts,
                "vfs_mountroot_result": result,
                "executed_blocks": seen,
                "panic_reason": reason,
                "runtime_qualified": False,
            }
        )
    )
    if not reached_coretrust(seen):
        raise SystemExit("incomplete early boot trace through CoreTrust registration")
    if args.amfi:
        if not reached_amfi(seen):
            raise SystemExit("AMFI registration or trust cache initialization incomplete")
    if "_panic" in seen:
        if args.check_coretrust and reason == "amfi interface not available" and "_img4_interface_register" in seen:
            print("::warning::Image4 registration entry observed. Guest panicked at AMFI initialization.")
            return
        if args.check_coretrust and reason == "image4 interface not available":
            print("::warning::CoreTrust entry observed. Guest panicked at Image4 initialization.")
            return
        raise SystemExit("guest panic, inspect panic_reason")
    if args.amfi and not reached_root_search(seen):
        raise SystemExit("incomplete GIC, timer or BSD root discovery trace")
    if args.probe_md0 and not reached_md0(seen):
        raise SystemExit("missing blank md0 registration, root selection or device open")
    if args.apfs and args.probe_md0:
        if disk_name in ("Cryptex1,AppOS", "Cryptex1,SystemOS") or result != (19 if disk_name == "blank" else 0):
            raise SystemExit("unexpected APFS root result")
    if disk_name in ("RestoreRamDisk", "OS"):
        expected = ["vfs_mountroot return", "_load_init_program", "_exec_activate_image",
                    "_decmpfs_read_compressed", "_load_machfile", "_load_dylinker"]
        if disk_name == "OS":
            expected.remove("_decmpfs_read_compressed")
        if not calls or [name for name in seen if name in expected] != expected:
            raise SystemExit("incomplete disk exec or EL0 trace")
    if args.apfs and not reached_apfs(seen, args.probe_md0):
        raise SystemExit("missing APFS registration call or memory disk I/O")
    if getattr(args, "require_ignition", False) and status != "handler-succeeded":
        raise SystemExit(f"Image4 verification incomplete: {status}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for path in ("work", "upstream", "soc"):
        parser.add_argument("--" + path, required=True, type=Path)
    parser.add_argument("--ipsw", help="local 23F77 IPSW or profile URL by default")
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--seconds", type=int, choices=range(1, 121), default=6)
    parser.add_argument("--amfi", action="store_true", help="run the separate strict AMFI collection")
    parser.add_argument("--apfs", action="store_true",
                        help="include APFS in the AMFI experiment")
    source = parser.add_mutually_exclusive_group()
    parser.add_argument("--clang", default="clang", help="clang with LLD for large virt-only disks")
    source.add_argument("--system-disk", type=Path,
                        help="plain 23F77 OS, SystemOS or original RestoreRamDisk control via virtio")
    source.add_argument("--restore-md0", action="store_true",
                        help="read the 23F77 restore component from the profile IPSW for a virt EL0 test")
    source.add_argument("--disk-component", type=Path,
                        help="verified local 23F77 RestoreRamDisk or AppOS member in disposable guest RAM")
    parser.add_argument("--probe-md0", action="store_true",
                        help="test a blank memory disk in virt, without a filesystem")
    parser.add_argument("--check-coretrust", action="store_true",
                        help="test only the CoreTrust milestone, reporting Image4 or AMFI initialization stops")
    parser.add_argument("--service-snapshot", action="store_true",
                        help="sample IOKit class counts at the end of an APFS trial")
    parser.add_argument("--require-ignition", action="store_true",
                        help="require a matched service and successful ignition handler return")
    options = parser.parse_args()
    if options.require_ignition and not (options.system_disk or options.restore_md0 or options.disk_component):
        parser.error("--require-ignition requires an OS or restore input")
    if options.disk_component or options.restore_md0 or options.system_disk:
        if options.probe_md0:
            parser.error("choose a blank disk or an IPSW member")
        options.apfs = options.probe_md0 = True
    if options.service_snapshot and not options.apfs:
        parser.error("--service-snapshot requires an APFS collection")
    if options.apfs:
        options.amfi = True
    if options.probe_md0 and not options.amfi:
        parser.error("--probe-md0 requires --amfi")
    if options.amfi and options.check_coretrust:
        parser.error("use distinct control and AMFI runs")
    with tempfile.TemporaryDirectory() as temp:
        probe(options, Path(temp))

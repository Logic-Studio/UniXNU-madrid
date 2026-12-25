"""Stage a real 24A446 source kernel on a read-only QEMU ESP and verify entry."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tomllib

DEVICE = Path(__file__).resolve().parents[1]
PROFILE = "ios-27.0.1-24A446"
STATIC = "28838d2c5f1c37c11ba4e58cad498ba9f65fd69a4cd62f42818019440dd6ef36"
WINDOW = 512 << 20
BOOT_ARGS = "-v serial=3 debug=0x14e kt_fixed_zones=120"
ENTRY = "madrid-ios27"
CONFIG = f"""version = 1
[boot]
timeout = 2
default = "{ENTRY}"
[kits]
autoload = false
[[driver]]
path = "Payloads/DarwinBoot.efi"
[[entry]]
id = "{ENTRY}"
title = "Madrid iOS 27 - XNU 12377 (QEMU)"
type = "xnu"
path = "Payloads/kernel.macho"
args = "{BOOT_ARGS}"
"""


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(tool, *args):
    subprocess.run([sys.executable, "-B", str(tool), *map(str, args)], check=True)


def revision(root):
    return subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip()


def inspect_kernel(kernel, page, *, expected_traps=None, native_entry_only=False):
    from kc_image import Image
    meta = json.loads(kernel.with_suffix(".json").read_bytes())
    profile = tomllib.loads((DEVICE / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))
    require(profile["os"]["xnu_version"] == "12377.121.6", "wrong source baseline")
    require(sha(kernel) == meta["candidate_sha256"] and kernel.stat().st_size == meta["candidate_bytes"],
            "kernel does not match kernel.json")
    image = Image(kernel.read_bytes())
    if image.kind == 12:
        require(meta["inputs"]["kernelcache_sha256"] == profile["kernel"]["prelink"]["kernelcache_sha256"]
                and meta["mapping_complete"] and not meta["missing"] and meta["stubbed"] == (expected_traps or {})
                and meta["page_size"] == page, "unexpected D93AP fileset or reporting traps")
        inner = Image(image.data, image.entries["com.apple.kernel"][1])
    else:
        # A bare chained arm64e executable has no collection fixups. Reaching
        # arm_init on it is not a usable ESP boot. Require a prelinked image.
        require(native_entry_only or not image.command(0x80000034),
                "chained native MH_EXECUTE requires kernel_platform.py prelink before ESP staging")
        config = "madrid_ios27" if page == 16384 else "madrid_ios27_4k"
        require(meta["mode"] == "native-only" and meta["native_sha256"] == meta["candidate_sha256"]
                and f"/{PROFILE}/{config}/" in meta["native"], "expected native 24A446 source kernel")
        inner = image
    require(inner.kind == 2 and inner.data[inner.at + 8] == 2, "expected arm64e MH_EXECUTE")
    require(b"Darwin Kernel Version 25.5.0:" in image.data, "wrong Darwin source generation")
    (thread,) = [off for cmd, off, size in image.commands if cmd == 5 and size == 288]
    require(struct.unpack_from("<II", image.data, thread + 8) == (6, 68), "wrong thread flavor")
    pc, = struct.unpack_from("<Q", image.data, thread + 272)
    symbols = inner.symbols()
    targets = {"entry": pc}
    for label in ("_arm_init", "_PE_init_platform"):
        (targets[label],) = [va for va, names in symbols.items() if label in names]
    for va in targets.values():
        require(any(s["name"] == "__TEXT_EXEC" and s["va"] <= va <= s["va"] + s["filesize"] - 16
                    for s in inner.segments), "target outside XNU executable text")
    return image, targets


def handoff(log, base, pc, *, window=WINDOW):
    markers = ["UNIXNU: config: loaded", "DARWINBOOT: loader v2 installed EL1",
               "UNIXNU: menu: shown", f"UNIXNU: boot: entry '{ENTRY}'",
               "UNIXNU: xnu: handing off", "DARWINBOOT: ARM64 va=",
               "DARWINBOOT: inputs validated; exiting boot services"]
    offset = 0
    for marker in markers:
        offset = log.index(marker, offset) + len(marker)
    require(not any(s in log for s in ("ASSERT", "DARWINBOOT: boot refused", "DARWINBOOT-FIXTURE")),
            "invalid or synthetic handoff")
    (fields,) = re.findall(r"DARWINBOOT: ARM64 va=(0x\w+) pa=(0x\w+) args=(0x\w+) entry=(0x\w+) owned=(0x\w+)", log)
    va, pa, args, entry, size = map(lambda s: int(s, 16), fields)
    require(va == base and size == window and entry == pa + pc - va
            and pa <= entry < pa + size and pa <= args < pa + size, "inconsistent DarwinBoot relocation")
    return pa, args, entry


def observe(upstream, out, image, targets, page, previous=None):
    esp = out / "esp"
    payloads = esp / "EFI/UniXNU/Payloads"
    stop = "_PE_init_platform" if previous and image.kind == 12 else "_arm_init"
    fixture = out / ("replay" if previous else "discovery")
    options = []
    if previous:
        options += ["--trace-address", hex(previous[2])]
        if stop != "_arm_init":
            options += ["--trace-address", hex(targets["_arm_init"])]
    else:
        options += ["--read-entry-region", "0:0:480"]
    for va in targets.values():
        options += ["--read-memory", f"{va:x}:10"]
    run(upstream / "scripts/qemu-entry/gdb-stop.py", hex(targets[stop]),
        "--fixture", fixture, "--esp", esp, "--kernel", payloads / "kernel.macho",
        "--system-registers", "--timeout", 60, "--qemu-accel", "tcg", "--smp", 2,
        "--gic-version", 3, "--qemu-ramfb", "--qemu-memory-mib", 1024, *options)
    report = json.loads((fixture / "gdb-stop.json").read_bytes())
    log = (fixture / "gdb-uart.log").read_text("utf8", errors="replace")
    placed = handoff(log, image.base, targets["entry"])
    pa, args, physical_pc = placed
    require(report["boot_path"] == "uefi-unixnu-darwinboot" and report["stop"].startswith("T05")
            and not report["bounded_timeout_interrupted"] and int(report["pc"], 16) == targets[stop]
            and report["kernel_sha256"] == hashlib.sha256(image.data).hexdigest(), "no verified XNU stop")
    for va in targets.values():
        require(report["memory"][f"{va:x}:10"] == image.read(va, 16).hex(), "guest text mismatch")
    if previous:
        trace = report["trace_events"]
        expected = [(physical_pc, args)]
        if stop != "_arm_init":
            expected.append((targets["_arm_init"], image.base + args - pa))
        require([(int(t["pc"], 16), int(t["x0"], 16)) for t in trace] == expected,
                "missing physical entry or invalid boot_args pointer")
    else:
        data = bytes.fromhex(report["entry_regions"]["0:0:480"]["bytes"])
        require(struct.unpack_from("<HH4xQQQ", data) == (2, 2, image.base, pa, WINDOW)
                and struct.unpack_from("<I", data, 104)[0] == (payloads / "kernel.macho.adt").stat().st_size
                and data[108:].split(b"\0", 1)[0] == BOOT_ARGS.encode(), "boot_args mismatch")
    if stop == "_arm_init":
        require(int(report["x0"], 16) == image.base + args - pa, "unexpected virtual boot_args")
    verify_mmu(report, page)
    return placed


def verify_mmu(report, page):
    regs = {k: int(v, 16) for k, v in report["system_registers"].items()}
    tcr = regs["TCR_EL1"]
    require((tcr >> 14 & 3, tcr >> 30 & 3) == ((2, 1) if page == 16384 else (0, 2))
            and regs["SCTLR_EL1"] & 1 and regs["TTBR0_EL1"] and regs["TTBR1_EL1"]
            and regs["CNTFRQ_EL0"] == 62500000, "unexpected page tables or timer")
    return regs


def stage(args, root, out, *, boot_args=BOOT_ARGS, dt_options=(), prepare_dt=None):
    out.mkdir(parents=True)  # Never reuse logs or pass an existing ESP to stage-esp.
    inputs = out / "inputs"
    inputs.mkdir()
    tree = out / "config/EFI/UniXNU"
    tree.mkdir(parents=True)
    (tree / "unixnu.toml").write_text(CONFIG.replace(BOOT_ARGS, boot_args), encoding="utf8", newline="\n")
    adt, trust = inputs / "kernel.macho.adt", inputs / "kernel.macho.trustcache"
    run(root / "scripts/qemu-entry/make-dt.py", "--armvirt", "--armcpu", "--smp", 2,
        "--owned-memory-size", hex(WINDOW), "--dram-size", "0x40000000", "--trust-cache", *dt_options, "--output", adt)
    if prepare_dt:
        prepare_dt(adt)
    run(root / "scripts/bundle-ipsw-trust.py", trust, args.trust)
    require(json.loads(trust.with_suffix(".trustcache.json").read_bytes())["modules_sha256"] == [STATIC],
            "wrong D93AP 24A446 static trust cache")
    files = {"EFI/BOOT/BOOTAA64.EFI": args.unixnu_efi,
             "EFI/UniXNU/Payloads/DarwinBoot.efi": args.darwinboot,
             "EFI/UniXNU/Payloads/kernel.macho": args.kernel,
             "EFI/UniXNU/Payloads/kernel.macho.adt": adt,
             "EFI/UniXNU/Payloads/kernel.macho.trustcache": trust}
    run(root / "package/Scripts/stage-esp.py", "-o", out / "esp", out / "config",
        *(arg for dest, path in files.items() for arg in ("--put", f"{path}={dest}")))
    files["EFI/UniXNU/unixnu.toml"] = tree / "unixnu.toml"
    hashes = {name: sha(path) for name, path in files.items()}
    require(all(sha(out / "esp" / name) == expected for name, expected in hashes.items()), "staging mismatch")
    return hashes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("upstream", "unixnu-efi", "darwinboot", "kernel", "trust", "out"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--page", type=int, choices=(4096, 16384), required=True)
    parser.add_argument("--native-entry-only", action="store_true",
                        help="allow a bare chained MH_EXECUTE for an arm_init-only diagnostic")
    args = parser.parse_args()
    root, out = args.upstream.resolve(), args.out.resolve()
    sys.path.insert(0, str(root / "kits/XnuPrelink"))
    image, targets = inspect_kernel(args.kernel, args.page, native_entry_only=args.native_entry_only)
    hashes = stage(args, root, out)
    first = observe(root, out, image, targets, args.page)
    pa, boot_args, pc = observe(root, out, image, targets, args.page, first)
    result = dict(upstream=revision(root), xnu_prelink=revision(root / "kits/XnuPrelink"),
                  profile=PROFILE, page=args.page, sha256=hashes, physical_entry=hex(pc),
                  physical_base=hex(pa), boot_args=hex(boot_args),
                  virtual={name: hex(value) for name, value in targets.items()},
                  last_stop="_PE_init_platform" if image.kind == 12 else "_arm_init")
    (out / "entry.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf8")
    print(json.dumps(result))


if __name__ == "__main__":
    main()

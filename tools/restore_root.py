"""Boot the unmodified D93AP restore RAM disk from a copy of the Madrid QEMU ESP."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import sys
import tomllib

from kernel_platform import TRAP
from official_boot import WINDOW, handoff, require, revision, run, sha, verify_mmu
from platform_init import check_frequency, check_return, console, printed_args, qemu_dt
from root_stop import ADT, CONFIG, KERNEL, hashes, inputs, media_check, normalized

# RestoreRamDisk of the D93AP Erase identity. These pins cover the entire IM4P
# and its raw payload independently. Neither file belongs in the repository.
DIGEST = ("61c77abba5c3f107bdc8b356f7161e8162cfd1ca244505540db2dc9f90ad5f3a"
          "45020a6c2a616a912282d0389edba0f1")
RAW = "b696840732446c8f95a118f6ac229c61cd4aebe633b08b6978d14c48b8a0af72"
SIZE = 232 << 20
INITRD = "Payloads/restore.raw"
MEDIA = (Path(CONFIG).parent / INITRD).as_posix()
TRACE = ("_IOFindBSDRoot", "_mdevadd", "_vfs_mountroot", "_mdevopen", "_mdevioctl", "_mdevsize", "_mdevstrategy")
ENTRY = "_thread_setentrypoint"
QUERY = "_shared_region_check_np"


def unpack(path):
    require(path.is_file() and path.stat().st_size == SIZE + 27, "expected D93AP RestoreRamDisk IM4P")
    data = path.read_bytes()
    require(hashlib.sha384(data).hexdigest() == DIGEST, "RestoreRamDisk manifest digest mismatch")
    from unixnu.ipsw import im4p_payload
    raw = im4p_payload(data)
    require(len(raw) == SIZE and hashlib.sha256(raw).hexdigest() == RAW
            and struct.unpack_from("<4sIQ", raw, 32) == (b"NXSB", 4096, SIZE // 4096),
            "unexpected restore APFS container")
    return raw


def arguments(command, image4):
    from image4_service import ARG
    require(not any(s.startswith("madrid-qemu-aes=") for s in command.split()), "duplicate AES option")
    return command + " rd=md0" + (" " + ARG if image4 else "")


def menu(data, command, *, image4=False):
    entry, = tomllib.loads(data.decode())["entry"]
    key = f'args = "{command}"'.encode()
    require(entry["args"] == command and "initrd" not in entry and data.count(key) == 1
            and not any(s.startswith(("rd=", "rootdev=", "boot-uuid=")) for s in command.split()),
            "unexpected root selection")
    return data.replace(key, f'initrd = "{INITRD}"\nargs = "{arguments(command, image4)}"'.encode())


def stage(upstream, original, out, record, source, *, image4=False):
    adt = out / "restore.adt"
    raw = unpack(source)
    run(upstream / "scripts/qemu-entry/make-dt.py", "--armvirt", "--armcpu", "--smp", 2,
        "--owned-memory-size", hex(WINDOW), "--dram-size", "0x40000000", "--trust-cache",
        "--nvram-proxy", "--qemu-vmm-present", "--crypto-hash-method", "sha2-384",
        "--amfi-platform-only", "--ramdisk", "--output", adt)
    check_frequency(qemu_dt(adt, runtime=True), 62500000)
    tree = normalized(adt)
    require(tree["/device-tree/chosen/memory-map"].pop("RAMDisk") == bytes(16)
            and tree == normalized(original / ADT), "unexpected restore ADT change")
    esp = out / "esp"
    shutil.copytree(original, esp)
    shutil.copyfile(adt, esp / ADT)
    (esp / CONFIG).write_bytes(menu((original / CONFIG).read_bytes(), record["boot_args"], image4=image4))
    with (esp / MEDIA).open("xb") as f:
        f.write(raw)
    return esp


def layout(image, tree_size):
    # DarwinBoot places boot_args and the ADT after the last mapped segment.
    def align(size):
        return (size + 16383) & -16384
    args = align(max(s["va"] + s["size"] for s in image.segments))
    address = args + 16384 + align(tree_size)
    require(image.base < address <= image.base + WINDOW - SIZE, "restore disk outside owned memory")
    return args, address


def collection(path, record, source):
    from kc_image import Image
    from kernel_platform import diagnostic_policy
    from official_boot import inspect_kernel
    from platform_init import TRAPS
    from storage_prelink import APFS, EFFACEABLE, IMAGE4, WATCHDOG, ZLIB

    meta = json.loads(path.with_suffix(".json").read_bytes())
    traps = {IMAGE4: TRAPS[IMAGE4]}
    diagnostic_policy(meta, traps)
    require(source["candidate_sha256"] == record["sha256"][KERNEL]
            and meta["restore_probe"] == {"source": record["sha256"][KERNEL], "strict_missing": traps}
            and all(meta[key] == source[key] for key in ("inputs", "reference_sha256", "early_security_init"))
            and meta["platform_probe"] == source["platform_probe"]
            and set(meta["closure"]) == set(source["closure"]) | {APFS, WATCHDOG, EFFACEABLE, ZLIB}
            and meta["stubbed"] == traps, "unexpected restore diagnostic")
    image, targets = inspect_kernel(path, record["page"], expected_traps=traps)
    require({APFS, ZLIB} <= image.entries.keys(), "missing APFS or zlib")
    kernel = Image(image.data, image.entries["com.apple.kernel"][1])
    names = {n: pc for pc, labels in kernel.symbols().items() for n in labels}
    return image, targets, kernel, names, meta["candidate_sha256"]


def capture(observer, directory, esp, names, address, target, *, image4=False):
    directory.mkdir()
    msg = names["_msgbuf"]
    opts = ["--read-memory", f"{msg:x}:18", "--read-indirect", f"{names['_BootArgs']:x}:6c:100"]
    for pos in (address, address + SIZE - 4096):
        opts.extend(["--read-memory", f"{pos:x}:1000"])
    for offset in range(0, 32768, 4096):
        opts.extend(["--read-indirect", f"{msg+16:x}:{offset:x}:1000"])
    for name in TRACE:
        opts.extend(["--trace-address", hex(names[name])])
    if target == ENTRY:
        opts.extend(["--follow-entrypoint-arg", 1, "--step-followed-entry", 4])
        if image4:
            from qemu_ignition import MATCH
            opts.extend(["--cstring-log-address", hex(names[MATCH])])
    else:
        opts.append("--finish-function")
    run(observer, hex(names[target]), "--also-stop", hex(names[TRAP]), "--also-stop", hex(names["_panic"]),
        "--fixture", directory, "--esp", esp, "--kernel", esp / KERNEL, "--system-registers",
        "--timeout", 90, "--qemu-accel", "tcg", "--smp", 2, "--gic-version", 3,
        "--qemu-ramfb", "--qemu-memory-mib", 1024, *opts)


def mounted(log, address, device):
    # Check the memory disk as well as the BSD and APFS views of its size.
    messages = [f"Added memory device md0/rmd0 ({device:08X}/", f"at {address:X} for {SIZE:016X}",
                f"BSD root: md0, major {device >> 24}, minor 0",
                "md0 device_handle block size 512 block count 475136 ",
                "md0s1 mounting volume ramdisk,", "md0s1 vol-uuid: A21BAD53-1478-4E76-8EB4-19970D00EE06 "
                "block size: 4096 block count: 59392 ", "md0s1 mount-complete volume ramdisk,"]
    start = 0
    for value in messages:
        start = log.index(value, start) + len(value)
    require(device > 0 and device & 0xffffff == 0 and "cannot mount root" not in log
            and "Waiting on " not in log and "Still waiting for root device" not in log, "root selection failed")


def user_entry(report, names):
    entry = report["followed_user_entry"]
    pc = int(entry["user_entry"], 16)
    require(entry["observed"] and entry["argument"] == 1 and int(entry["kernel_entry"], 16) == names[ENTRY]
            and 0 < pc < 1 << 47 and not pc & 3 and not int(entry["pstate"], 16) & 31
            and len(entry["steps"]) == 4 and entry["steps"][-1]["pc"] == report["pc"],
            "missing actual user entry")
    code = bytes.fromhex(entry["entry_bytes"])
    for index, step in enumerate(entry["steps"], 1):
        data = bytes.fromhex(step["bytes"])
        require(len(code) == len(data) == 16 and code[4:] == data[:12]
                and int(step["pc"], 16) == pc + 4 * index and not int(step["pstate"], 16) & 31,
                "expected four EL0 steps")
        code = data
    return dict(user_pc=hex(pc), steps=4, entry_sha256=hashlib.sha256(bytes.fromhex(entry["entry_bytes"])).hexdigest())


def observe(args):
    baseline, _, record, _, _, _, _, _ = inputs(args)
    upstream = args.upstream.resolve()
    out = args.out.resolve()
    require(not out.is_relative_to(args.diagnostic.resolve().parent), "keep reports outside the diagnostic")
    source = json.loads(args.kernel.with_suffix(".json").read_bytes())
    image, targets, kernel, names, digest = collection(args.diagnostic, record, source)
    points = [names[n] for n in (*TRACE, ENTRY, QUERY, TRAP, "_panic")]
    require(len(set(points)) == len(points) and set(points) <= set(kernel.function_starts()), "invalid trace points")
    out.mkdir(parents=True)
    if args.image4:
        import image4_service
        meta = json.loads(args.diagnostic.with_suffix(".json").read_bytes())
        service = image4_service.check_collection(image, names, meta)
    esp = stage(upstream, baseline, out, record, args.ramdisk, image4=args.image4)
    shutil.copyfile(args.diagnostic, esp / KERNEL)
    expected = record["sha256"] | {KERNEL: digest, CONFIG: sha(esp / CONFIG),
                                    MEDIA: RAW, ADT: sha(out / "restore.adt")}
    va, address = layout(image, (esp / ADT).stat().st_size)
    observer = upstream / "scripts/qemu-entry/gdb-stop.py"
    command = arguments(record["boot_args"], args.image4)
    result = dict(upstream=revision(upstream), page=record["page"], kernel=expected[KERNEL], ramdisk=RAW,
                  adt=expected[ADT], menu=expected[CONFIG], observer=sha(observer), disk_va=hex(address))
    require(hashes(esp) == expected, "unexpected restore ESP")
    for target, name in ((ENTRY, "entry"), (QUERY, "query")):
        directory = out / name
        capture(observer, directory, esp, names, address, target, image4=args.image4)
        path, uart = directory / "gdb-stop.json", directory / "gdb-uart.log"
        report = json.loads(path.read_bytes())
        require(hashes(esp) == expected and hashes(baseline) == record["sha256"]
                and report["kernel_sha256"] == expected[KERNEL], "changed ESP or kernel")
        media_check(report)
        verify_mmu(report, record["page"])
        transcript = uart.read_text("utf8", errors="replace")
        pa, boot, pc = handoff(transcript, image.base, targets["entry"])
        require(boot - pa == va - image.base and pc == int(record["physical_entry"], 16)
                and "DARWINBOOT: command line: " + command in transcript,
                "wrong restore handoff")
        events = report["trace_events"]
        times = [e["elapsed_seconds"] for e in events]
        require(times == sorted(times) and [int(e["pc"], 16) for e in events] == [names[n] for n in TRACE]
                and int(events[1]["x0"], 16) == 0xffffffff and int(events[1]["x1"], 16) << 12 == address,
                "wrong memory device creation or I/O sequence")
        device = int(events[3]["x0"], 16)
        require(all(int(e["x0"], 16) == device for e in events[4:6]), "inconsistent media handles")
        with (esp / MEDIA).open("rb") as raw:
            for offset in (0, SIZE - 4096):
                raw.seek(offset)
                require(bytes.fromhex(report["memory"][f"{address+offset:x}:1000"]) == raw.read(4096),
                        "restore disk boundary mismatch")
        log = console(report, names["_msgbuf"])
        line = bytes.fromhex(report["indirect_memory"][f"{names['_BootArgs']:x}:6c:100"]["bytes"])
        require(printed_args(log, command) and line.startswith(command.encode() + b"\0")
                and "load_init_program: attempting to load /sbin/launchd" in log
                and "failed loading /sbin/launchd" not in log and "unregistered type 4" not in log,
                "unexpected exec or compressed file failure")
        mounted(log, address, device)
        if target == ENTRY:
            details = user_entry(report, names)
            if args.image4:
                caller = image4_service.request_site(report, names, service)
        else:
            check_return(report, names[QUERY])
            require("[1(launchd)] check_np(" in log and report["system_registers"]["ESR_EL1"] == "0x56000080",
                    "missing PID 1 syscall")
            details = dict(return_code=report["x0"])
        result[name] = dict(report=sha(path), uart=sha(uart), physical_entry=hex(pc), **details)
    if args.image4:
        result["image4"] = image4_service.observe(observer, out, esp, expected, record, image, targets,
                                                   names, service, caller, command)
        require(hashes(baseline) == record["sha256"], "source ESP changed")
    with args.ramdisk.open("rb") as source_file:
        require(hashlib.file_digest(source_file, "sha384").hexdigest() == DIGEST, "restore input changed")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("upstream", "runtime", "kernel", "diagnostic", "ramdisk", "out"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--image4", action="store_true", help="Enable and verify the QEMU SoftwareAES service")
    args = parser.parse_args()
    args.esp = None
    sys.path[:0] = [str(args.upstream.resolve() / p) for p in ("scripts", "kits/XnuPrelink")]
    report = observe(args)
    with (args.out / "restore.json").open("x", encoding="utf8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(report["page"], report["entry"], report["query"])
    if args.image4:
        code = report["image4"]["ignition"]["errno"]
        print("IOAESAccelerator returned, ignition_blob errno", code)
        if code:
            raise SystemExit("Image4 request returned an error")

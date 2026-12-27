"""Read-only QEMU Stage 5 from fresh upstream builds. Never accepts a physical disk."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import tomllib
from types import SimpleNamespace

from check_board import ROOT, PROFILE, unpack_adt
from check_inputs import check_profile, verify
from extract import check

# virt does not implement the board-specific SPI range starting at INTID 1004.
BOOT_ARGS = ("-v serial=3 debug=0x14e kt_fixed_zones=120 smp=1 ml-timeout-global-scale=100 "
             "madrid-log-args=1 armcpu-self-ipi=1 armcpu-spi-ipi=0")
GIB = 1 << 30
COUNTERS = {
    "armdt_platform_configured": 4, "armdt_platform_cpu_count": 4,
    "armdt_platform_bus_count": 4, "armdt_platform_device_count": 4,
    "armdt_platform_defaults_count": 4, "armdt_platform_nvram_proxy": 4,
    "_ZL8gSelfIpi": 1, "_ZL7gSpiIpi": 1,
    "_ZL15gCoreOnlineMask": 4, "armcpu_ipi_sent": 8,
    "processor_avail_count": 4, "sched_tick": 4,
    "armcpu_registered": 4, "armcpu_gic_ready": 4, "armcpu_timer_interrupts": 8,
    "armcpu_irq_phase": 4, "armcpu_irq_id": 4, "armcpu_ipi_interrupts": 8, "armcpu_smp_running": 4,
    "armcpu_core_sgi": 32, "armcpu_smp_requested": 4,
    "armcpu_smp_conduit": 4, "armcpu_smp_step": 32, "armcpu_smp_fail": 32,
    "armcpu_smp_seen_mpidr": 32, "armcpu_smp_psci_rc": 32, "armcpu_core_timer": 32,
}


SMP_COUNTERS = {"_ZL12gSmpSpiReady": 4, "_ZL19gExpectedOnlineMask": 4,
                "_ZZN6ArmCpu11startThreadEPviE7started": 4}


PROVIDERS = {"img4_interface_register": "img4if", "image4_v2_interface_register": "_image4_v2_interface",
             "amfi_interface_register": "amfi"}


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_build(folder, revision, files):
    check((folder / "upstream.txt").read_text().strip() == revision, "different upstream")
    sums = {line[66:]: line[:64] for line in (folder / "SHA256SUMS").read_text().splitlines()}
    for name in [*files, "upstream.txt", "device.txt", "modules.txt", "status.json"]:
        check(sha(folder / name) == sums[name], f"artifact mismatch: {name}")
    state = json.loads((folder / "status.json").read_bytes())
    check(state["name"] == "madrid" and state["configuration"] == "madrid_defconfig"
          and state["board"]["os"]["name"] == PROFILE and
          state["board"]["os"]["xnu_version"] == "12377.121.6",
          "unexpected device configuration")


def check_native(kernel):
    meta = json.loads(kernel.with_suffix(".json").read_bytes())
    check(meta["mode"] == "native-only" and meta["format"] == "MH_EXECUTE"
          and meta["prelink_skipped"] and not meta["kernelcache_kexts_added"], "native build required")
    check(kernel.stat().st_size == meta["candidate_bytes"] and
          sha(kernel) == meta["candidate_sha256"] == meta["native_sha256"], "native data mismatch")
    with kernel.open("rb") as f:
        check(struct.unpack("<II4xI", f.read(16)) == (0xfeedfacf, 0x100000c, 2), "kernel header")


def describe_virt(adt):
    """Report QEMU's lack of Apple CTRR to XNU's development kernel."""
    from unixnu.devicetree import node
    original = adt.read_bytes()
    tree = unpack_adt(original)

    def serialize(path):
        children = [serialize(child) for child in tree if child.rsplit("/", 1)[0] == path]
        properties = [(k, v) for k, v in tree[path].items() if k != "name"]
        return node(path.rsplit("/", 1)[1], properties, children)

    root = "/device-tree"
    check(serialize(root) == original and tree[root]["compatible"] == b"linux,dummy-virt\0",
          "expected canonical QEMU ADT")
    chosen = tree[root + "/chosen"]
    check(chosen.setdefault("kernel-ctrr-to-be-enabled", bytes(4)) == bytes(4),
          "unexpected Apple CTRR on QEMU")
    encoded = serialize(root)
    check(unpack_adt(encoded) == tree, "QEMU ADT serialization mismatch")
    adt.write_bytes(encoded)
    return tree


def check_qemu_vmm(tree):
    """Only the upstream ArmVirt fixture may report the virtual machine."""
    check(tree["/device-tree"]["compatible"] == b"linux,dummy-virt\0" and
          tree["/device-tree/defaults"].get("vmm-present") == struct.pack("<I", 1),
          "expected QEMU VMM declaration in /defaults")


def prepare(a):
    from unixnu.ipsw import Ipsw
    profile = tomllib.loads((ROOT / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))
    spec = profile["ipsw"]
    check_profile(spec)
    check(a.ipsw.is_file() and sha(a.ipsw) == spec["archive_sha256"], "wrong local IPSW")
    scripts = a.upstream / "scripts"
    shell = [sys.executable, "-B"]
    prefix = "EFI/UniXNU/Payloads/"
    with tempfile.TemporaryDirectory(dir=a.out) as directory:
        tmp = Path(directory)
        ipsw = Ipsw(SimpleNamespace(out_root=tmp, board=profile), str(a.ipsw.resolve()))
        with ipsw.stream, ipsw.zip:
            verify(ipsw, spec)
            caches = [ipsw.extract(n) for n in ("StaticTrustCache", "Cryptex1,SystemTrustCache")]
        trust = tmp / "kernel.macho.trustcache"
        subprocess.run([*shell, scripts / "bundle-ipsw-trust.py", trust, *caches], check=True)
        adt = tmp / "kernel.macho.adt"
        subprocess.run([*shell, scripts / "qemu-entry/make-dt.py", "--armvirt", "--armcpu", "--qemu-vmm-present",
                        "--nvram-proxy", "--amfi-platform-only", "--trust-cache", "--crypto-hash-method", "sha2-384",
                        "--osenvironment", "main", "--smp", str(a.cpus), "--qemu-accel", "tcg",
                        "--dram-size", str(2 * GIB), "--owned-memory-size", str(512 << 20),
                        "--output", adt], check=True)
        tree = describe_virt(adt)
        for path in ["defaults", "options", "chosen", "cpus", "arm-io/intc", "psci"]:
            check("/device-tree/" + path in tree, f"missing {path}")
        check_qemu_vmm(tree)
        check(tree["/device-tree"]["compatible"] == b"linux,dummy-virt\0" and
              tree["/device-tree/arm-io/intc"]["compatible"] == b"arm,gic-v3\0" and
              tree["/device-tree/chosen"]["nvram-proxy-data"], "unexpected platform tree")
        check(len([p for p in tree if "/cpus/cpu" in p]) == a.cpus, "CPU count")
        check(tree["/device-tree/psci"]["method"] == b"hvc\0", "PSCI conduit")
        for i in range(a.cpus):
            cpu = tree[f"/device-tree/cpus/cpu{i}"]
            check(cpu["reg"] == struct.pack("<I", i) and
                  cpu["timebase-frequency"] == struct.pack("<I", 62500000), "non-virt CPU")
        menu = tmp / "unixnu.toml"
        menu.write_text(f'''version = 1
[boot]
timeout = 2
default = "madrid"
[kits]
autoload = false
[[driver]]
path = "Payloads/DarwinBoot.efi"
[[entry]]
id = "madrid"
title = "Madrid - XNU 12377 (QEMU)"
type = "xnu"
path = "Payloads/kernel.macho"
args = "{BOOT_ARGS}"
''', encoding="ascii", newline="\n")
        source = tmp / "empty"
        source.mkdir()
        files = {a.package / "UniXNU.efi": "EFI/BOOT/BOOTAA64.EFI",
                 menu: "EFI/UniXNU/unixnu.toml"}
        for path in [a.package / "DarwinBoot.efi", a.collection / "kernel.macho", adt, trust]:
            files[path] = prefix + path.name
        esp = a.out / "esp"
        check(not esp.exists(), "a new ESP directory is required")
        cmd = [*shell, a.upstream / "package/Scripts/stage-esp.py", "-o", esp, source]
        for src, target in files.items():
            cmd.extend(["--put", f"{src}={target}"])
        subprocess.run(cmd, check=True)
        hashes = {target: sha(esp / target) for target in files.values()}
        check(all(sha(src) == hashes[target] for src, target in files.items()), "staged payload mismatch")
        return hashes


def symbols(kernel):
    from kc_image import Image
    image = Image(kernel.read_bytes())
    check(image.kind == 12, "expected a D93AP fileset")
    image = Image(image.data, image.entries["com.apple.kernel"][1])
    lookup = {name[1:]: addr for addr, labels in image.symbols().items() for name in labels
              if name.startswith("_")}
    for key in ["arm_init", "panic", "msgbuf", "rtclock_intr", "thread_dispatch", "machine_switch_context", *COUNTERS,
                "unixnu_fileset_unmapped", "trust_cache_runtime_init", "amfi_darwin26", *PROVIDERS, *PROVIDERS.values()]:
        check(key in lookup, f"missing XNU symbol {key}")
    return lookup


def console(report, address):
    meta = bytes.fromhex(report["memory"][f"{address:x}:18"])
    magic, size, used, _, pointer = struct.unpack("<IIIIQ", meta)
    check(magic == 0x63061 and 0 < used < size and used <= 32768, "invalid or wrapped console")
    chunks = []
    for offset in range(0, used, 4096):
        entry = report["indirect_memory"][f"{address+16:x}:{offset:x}:1000"]
        check(int(entry["address"], 16) == pointer + offset, "inconsistent console pointer")
        chunks.append(bytes.fromhex(entry["bytes"]))
    data = b"".join(chunks)
    check(len(data) >= used, "short kernel console")
    return data[:used].decode("utf8", "replace")


def observe(a, names, function, skip=0, start=None):
    direct = function == "arm_init"
    after_smp = start == "smp_ready_site"
    prefix = "smp-" if after_smp else ""
    folder = a.out / f"{prefix}{function}-{skip}"
    folder.mkdir()
    kernel = a.out / "esp/EFI/UniXNU/Payloads/kernel.macho"
    cmd = [sys.executable, "-B", a.upstream / "scripts/qemu-entry/gdb-stop.py", hex(names[function]),
           "--fixture", folder, "--firmware", a.firmware, "--esp", a.out / "esp", "--kernel", kernel,
           "--timeout", "120", "--smp", str(a.cpus), "--gic-version", "3", "--qemu-accel", "tcg",
           "--qemu-memory-mib", "2048", "--qemu-ramfb", "--system-registers",
           "--also-stop", hex(names["panic"]), "--skip-target-hits", str(skip),
           "--also-stop", hex(names["unixnu_fileset_unmapped"])]
    if start:
        cmd.extend(["--primary-start-address", hex(names[start])])
    if direct:
        cmd.extend(["--read-entry-region", "0:0:480"])
    else:
        if function == "machine_switch_context":
            cmd.extend(["--read-entry-region", "0:0:10", "--read-entry-region", "2:0:10"])
        fields = COUNTERS | SMP_COUNTERS if after_smp else COUNTERS
        for name, length in fields.items():
            cmd.extend(["--read-memory", f"{names[name]:x}:{length:x}"])
        trace = [*PROVIDERS, "trust_cache_runtime_init"]
        if function == "rtclock_intr":
            trace.extend(["thread_invoke", "thread_dispatch", "sched_timeshare_maintenance_continue",
                          "IOFindBSDRoot"])
        for name in trace:
            cmd.extend(["--trace-address", hex(names[name])])
        for name in PROVIDERS.values():
            cmd.extend(["--read-memory", f"{names[name]:x}:8"])
        msg = names["msgbuf"]
        cmd.extend(["--read-memory", f"{msg:x}:18"])
        for offset in range(0, 32768, 4096):
            cmd.extend(["--read-indirect", f"{msg+16:x}:{offset:x}:1000"])
    with (folder / "probe.log").open("wb") as log:
        subprocess.run(cmd, check=True, stdout=log, stderr=subprocess.STDOUT, timeout=145)
    report = json.loads((folder / "gdb-stop.json").read_bytes())
    check(report["kernel_sha256"] == sha(kernel) and report["boot_path"] == "uefi-unixnu-darwinboot",
          "incorrect boot path")
    if not direct:
        text = console(report, names["msgbuf"])
        (folder / "console.log").write_text(text, encoding="utf8")
    check(not report["bounded_timeout_interrupted"] and int(report["pc"], 16) == names[function],
          f"{function} missed, stopped at {report['pc']}")
    check(report["skipped_target_hits"] == skip, "incorrect breakpoint count")
    if start:
        check(int(report["primary_start_event"]["pc"], 16) == names[start], "missing initial event")
    return report


def counters(report, names, fields=COUNTERS):
    result = {}
    for name, size in fields.items():
        data = bytes.fromhex(report["memory"][f"{names[name]:x}:{size:x}"])
        check(len(data) == size, f"truncated {name}")
        result[name] = list(struct.unpack("<8I", data)) if size == 32 else int.from_bytes(data, "little")
    return result


def inputs(a):
    for path in ["kits/XnuPrelink", "drivers/ArmCpu", "drivers/DarwinBoot"]:
        expected = subprocess.check_output(["git", "-C", a.upstream, "rev-parse", "HEAD:" + path],
                                           text=True).strip()
        check(f" {expected} {path} " in (a.kernel / "modules.txt").read_text(), "unexpected gitlink")
    version = subprocess.check_output(["git", "-C", a.upstream, "rev-parse", "HEAD"], text=True).strip()
    check(not subprocess.check_output(["git", "-C", a.upstream, "status", "--porcelain", "--",
                                       "scripts", "package/Scripts", "kits/XnuPrelink"]), "dirty tools")
    kit = a.upstream / "kits/XnuPrelink"
    check(subprocess.check_output(["git", "-C", kit, "rev-parse", "HEAD"]) ==
          subprocess.check_output(["git", "-C", a.upstream, "rev-parse", "HEAD:kits/XnuPrelink"]),
          "different XnuPrelink revision")
    check(not subprocess.check_output(["git", "-C", kit, "status",
                                       "--porcelain"]), "modified XnuPrelink checkout")
    check_build(a.package, version, ["DarwinBoot.efi", "UniXNU.efi"])
    check_build(a.kernel, version, ["kernel.macho", "kernel.json"])
    for name in ["device.txt", "modules.txt"]:
        check((a.kernel / name).read_bytes() == (a.package / name).read_bytes(), "mixed build revisions")
    check_native(a.kernel / "kernel.macho")
    return version


def parse():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ["upstream", "kernel", "package", "ipsw", "firmware", "out"]:
        parser.add_argument("--" + field, type=Path, required=True)
    parser.add_argument("--cpus", type=int, choices=[2, 8], default=8)
    parser.add_argument("--collection", type=Path, required=True)
    parser.add_argument("--extended", action="store_true",
                        help="also require a separate cold boot to reach timer hit 17")
    parser.add_argument("--observe-smp", action="store_true",
                        help="also sample timers on two cold boots after the secondary startup threads converge")
    args = parser.parse_args()
    check(args.firmware.is_file() and args.ipsw.is_file(), "regular firmware and IPSW files required")
    args.out.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(args.upstream / "scripts"))
    sys.path.insert(0, str(args.upstream / "kits/XnuPrelink"))
    return args


def check_entry(report, uart, adt_size):
    check((int(report["pstate"], 16) >> 2) & 3 == 1, "expected EL1")
    check(report["qemu_memory_mib"] == 2048 and report["qemu_cpu_model"] == "cortex-a710"
          and report["qemu_accelerator"] == "tcg", "unexpected QEMU machine")
    offset = 0
    for marker in ["UNIXNU: config: loaded", "DARWINBOOT: loader v2 installed EL1",
                   "UNIXNU: menu: shown 1 entries", "UNIXNU: menu: timeout, booting default 0",
                   "DARWINBOOT: inputs validated", "DARWINBOOT: hand-off to the kernel"]:
        index = uart.find(marker, offset)
        check(index >= 0, f"missing or out-of-order serial marker: {marker}")
        offset = index + len(marker)
    check("UNIXNU: config: 1 entries, 1 drivers, 0 dt patches, 0 acpi tables, 0 slices, 0 kits loaded, 0 skipped" in uart
          and "UNIXNU: boot: entry 'madrid'" in uart and "DARWINBOOT: command line: " + BOOT_ARGS in uart,
          "unexpected menu or boot arguments")
    video = re.search(r"DARWINBOOT: video base=(0x[0-9a-fA-F]+) display=1 row=3200 width=800 height=600 depth=32", uart)
    check(video is not None and int(video.group(1), 16) > 0, "ramfb missing")
    match = re.search(r"DARWINBOOT: ARM64 va=(0x\w+) pa=(0x\w+) args=(0x\w+) entry=(0x\w+) owned=(0x\w+)", uart)
    check(match is not None, "missing DarwinBoot placement")
    va, pa, args, entry, size = (int(s, 16) for s in match.groups())
    data = bytes.fromhex(report["entry_regions"]["0:0:480"]["bytes"])
    check(len(data) == 0x480 and struct.unpack_from("<HH4xQQQ", data) == (2, 2, va, pa, size),
          "incorrect kernel memory window")
    check(size == 512 << 20 and pa <= entry < pa + size and pa <= args < pa + size and
          int(report["x0"], 16) == va + args - pa, "boot_args address translation")
    check(struct.unpack_from("<I", data, 104)[0] == adt_size and
          data[108:].split(b"\0", 1)[0] == BOOT_ARGS.encode(), "kernel ADT or command line mismatch")
    regs = {key: int(value, 16) for key, value in report["system_registers"].items()}
    tcr = regs["TCR_EL1"]
    check(((tcr >> 14) & 3, (tcr >> 30) & 3) == (2, 1) and regs["SCTLR_EL1"] & 1
          and regs["TTBR0_EL1"] and regs["TTBR1_EL1"] and regs["CNTFRQ_EL0"] == 62500000,
          "expected 16 KiB pages, MMU and TCG timer")
    return {"ramfb": video.group(0), "arm_init_pc": report["pc"], "el": 1, "page_bytes": 16384, "adt_bytes": adt_size,
            "owned_bytes": size, "tcr_el1": hex(tcr), "entry_pa": hex(entry), "boot_args": hex(args), "virtual_base": hex(va),
            "ttbr0": hex(regs["TTBR0_EL1"]), "ttbr1": hex(regs["TTBR1_EL1"]),
            "physical_base": hex(pa), "clock_hz": regs["CNTFRQ_EL0"], "command": BOOT_ARGS}


def registrations(report, names):
    events = {int(event["pc"], 16): event for event in report["trace_events"]}
    order = list(events)
    runtime = names["trust_cache_runtime_init"]
    check(runtime in order, "trust cache initialization not reached")
    for routine, slot in PROVIDERS.items():
        address = names[routine]
        check(address in events and order.index(address) < order.index(runtime),
              f"missing early provider {routine}")
        raw = report["memory"][f"{names[slot]:x}:8"]
        value = int.from_bytes(bytes.fromhex(raw), "little")
        supplied = int(events[address]["x0"], 16)
        # darwin26-kpi.patch copies AMFI v5 into XNU's older interface layout.
        expected = names["amfi_darwin26"] if slot == "amfi" else supplied
        check(supplied and value and value == expected, f"invalid {slot} registration")
    return [key for addr in order for key in [*PROVIDERS, "trust_cache_runtime_init"] if names[key] == addr]


def kernel_log(text, expected=BOOT_ARGS):
    version = re.search(r"(?m)^\[ *\d+\.\d+\]: (Darwin Kernel Version 25\.5\.0: [^\n]+)$", text)
    args = re.search(r"(?m)^\[ *\d+\.\d+\]: XNU boot arguments: ([^\n]+)$", text)
    check(version and args and args.group(1) == expected, "missing kernel version or exact boot arguments")
    return {"version": version.group(1), "boot_args": args.group(1)}


def validate_platform(state, cpus):
    for name in ["armdt_platform_configured", "armdt_platform_nvram_proxy",
                 "armcpu_registered", "armcpu_gic_ready", "armcpu_smp_requested"]:
        check(state[name] == 1, f"{name} not ready")
    check(state["armdt_platform_cpu_count"] == cpus and state["armdt_platform_bus_count"] and
          state["armdt_platform_defaults_count"] and state["armdt_platform_device_count"],
          "missing CPU, bus, defaults or devices")
    check(state["processor_avail_count"] == cpus and state["armcpu_smp_running"] == cpus - 1
          and state["_ZL15gCoreOnlineMask"] == (1 << cpus) - 1, "incomplete CPU online set")
    check(state["armcpu_smp_conduit"] == 2, "expected PSCI HVC")
    for core in range(1, cpus):
        # startThread writes 3 even when initCPU already wrote 7 during registration.
        # The online bitmap, Mach processor count and running secondaries must all agree.
        check(state["armcpu_smp_step"][core] in (3, 7) and not state["armcpu_smp_fail"][core] and
              state["armcpu_smp_seen_mpidr"][core] & 0xffffff == core and
              state["armcpu_smp_psci_rc"][core] == 0, f"CPU {core} did not start cleanly")


def context_switch(report, names):
    """Validate the first arm64 machine_switch_context(old, continuation, new) after a timer."""
    start = report["primary_start_event"]
    check(int(start["pc"], 16) == names["rtclock_intr"] and report["skipped_target_hits"] == 0
          and int(report["pc"], 16) == names["machine_switch_context"], "wrong scheduler observation")
    pointers = []
    for arg in (0, 2):
        pointer = int(report[f"x{arg}"], 16)
        region = report["entry_regions"][f"{arg}:0:10"]
        check(0xfffffff000000000 < pointer <= (1 << 64) - 16 and not pointer % 8
              and int(region["address"], 16) == pointer and len(bytes.fromhex(region["bytes"])) == 16,
              "invalid thread argument")
        pointers.append(pointer)
    check(pointers[0] != pointers[1], "switch to self")
    return dict(symbol="machine_switch_context", after="rtclock_intr", hit=1,
                argument_registers=["x0", "x2"], readable_bytes=16, pc=report["pc"])


def validate_sgi_mode(state):
    # ArmCpu counts both SPI and SGI in armcpu_core_sgi. Verify the live mode too.
    check(state.get("_ZL8gSelfIpi") == 1 and state.get("_ZL7gSpiIpi") == 0,
          "expected QEMU SGI self-IPI mode")


def validate_ipi_delivery(state, cpus):
    received = state["armcpu_core_sgi"][:cpus]
    check(len(received) == cpus and all(received) and state["armcpu_ipi_sent"] >= cpus,
          "missing per-core self-IPI")


def validate_convergence(state, cpus, hits):
    validate_platform(state, cpus)
    validate_sgi_mode(state)
    validate_ipi_delivery(state, cpus)
    check(state["_ZZN6ArmCpu11startThreadEPviE7started"] == cpus - 1
          and state["_ZL12gSmpSpiReady"] == 1
          and state["_ZL19gExpectedOnlineMask"] == (1 << cpus) - 1,
          "incomplete secondary startup at SPI retarget")
    check(hits in (9, 17) and state["armcpu_irq_id"] == 27 and state["armcpu_irq_phase"] == 2
          and state["sched_tick"] > 1 and state["armcpu_timer_interrupts"] >= hits
          and sum(state["armcpu_core_timer"]) >= hits, "missing post-startup timer activity")


def observe_smp(a, names, image):
    from root_handoff import direct_call
    caller = "_ZN6ArmCpu11startThreadEPvi"
    target = "_ZL17spiSelectAffinityjPj"
    check(all(k in names for k in (caller, target, *SMP_COUNTERS)), "missing ArmCpu SMP symbols")
    # ArmCpu also calls spiSelectAffinity outside this path. Arm the timer at
    # the direct call inside the last starter, never at the shared function.
    site = direct_call(image, names, caller, target)
    probes = dict(names, smp_ready_site=site)
    summary = {"start_offset": site - names[caller], "samples": []}
    for hits in (9, 17):
        stop = observe(a, probes, "rtclock_intr", hits - 1, "smp_ready_site")
        registrations(stop, names)
        kernel_log(console(stop, names["msgbuf"]))
        state = counters(stop, names, COUNTERS | SMP_COUNTERS)
        validate_convergence(state, a.cpus, hits)
        folder = a.out / f"smp-rtclock_intr-{hits - 1}"
        summary["samples"].append({"hits": hits, "state": state,
                                   "elapsed_seconds": stop["primary_start_event"]["elapsed_seconds"],
                                   "stop": sha(folder / "gdb-stop.json"), "uart": sha(folder / "gdb-uart.log")})
    return summary


def validate_runtime(result):
    timer = result["timer"]
    validate_platform(timer, result["cpus"])
    early = result["scheduler"]
    # A switch is sampled on a separate cold boot and can precede secondary startup.
    check(early["armdt_platform_configured"] and early["armcpu_gic_ready"] and
          early["armcpu_timer_interrupts"] > 0 and early["processor_avail_count"] >= 1,
          "switch before timer or platform initialization")
    check(result["timer_hits"] == 9 and sum(timer["armcpu_core_timer"]) >= 9 and
          timer["armcpu_timer_interrupts"] > 1,
          "timer did not repeat")
    check(timer["armcpu_irq_id"] == 27 and timer["armcpu_irq_phase"] == 2, "expected virtual timer")
    validate_ipi_delivery(timer, result["cpus"])
    check(timer["sched_tick"] > 1, "scheduler ticks did not advance")
    check(result["distinct_threads"], "no distinct scheduler threads")


def collection_metadata(a, rev):
    image = a.collection / "kernel.macho"
    meta = json.loads((a.collection / "kernel.json").read_bytes())
    check(meta["candidate_written"] and not meta["allow_missing"] and not meta["missing"] and
          meta["mapping_complete"] and meta["page_size"] == 16384 and
          meta["inputs"]["native_sha256"] == sha(a.kernel / "kernel.macho") and
          meta["candidate_sha256"] == sha(image) and meta["upstream"] == rev and
          meta["device"] == (a.kernel / "device.txt").read_text().strip(), "unmatched collection")
    strict = json.loads((a.collection / "strict.json").read_bytes())
    profile = tomllib.loads((ROOT / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))
    check(meta["inputs"]["kernelcache_sha256"] == profile["kernel"]["prelink"]["kernelcache_sha256"]
          and meta["stubbed"] == strict["missing"] and strict["inputs"] == meta["inputs"] and
          not meta["runtime_qualified"] and not meta["loadable"] and
          (not meta["stubbed"] or meta["stub_symbol"] == "_unixnu_fileset_unmapped"),
          "unexpected prelink diagnostics")
    return meta


def main():
    a = parse()
    rev = inputs(a)
    image = a.collection / "kernel.macho"
    meta = collection_metadata(a, rev)
    names = symbols(image)
    qemu = subprocess.check_output(["qemu-system-aarch64", "--version"], text=True).splitlines()[0]
    result = {"qemu": qemu, "upstream": rev, "cpus": a.cpus, "edk2": sha(a.firmware),
              "build": (a.kernel / "device.txt").read_text().strip(),
              "prelink": {key: meta[key] for key in ["inputs", "closure", "reference_sha256",
                          "early_security_init", "page_size", "stubbed", "missing", "tablet_sha256"]},
              "esp": prepare(a)}
    def save():
        (a.out / "report.json").write_text(json.dumps(result, indent=2) + "\n")

    save()
    entry = observe(a, names, "arm_init")
    uart = (a.out / "arm_init-0/gdb-uart.log").read_text(errors="replace")
    adt = a.out / "esp/EFI/UniXNU/Payloads/kernel.macho.adt"
    result["handoff"] = check_entry(entry, uart, adt.stat().st_size)
    print(result["handoff"], flush=True)
    save()
    root = observe(a, names, "IOFindBSDRoot")
    root_counts = counters(root, names)
    result["platform"] = {k: v for k, v in root_counts.items() if k.startswith("armdt_")}
    check(root_counts["armdt_platform_configured"] and root_counts["armdt_platform_nvram_proxy"]
          and root_counts["armdt_platform_cpu_count"] == a.cpus and
          root_counts["armdt_platform_defaults_count"] and root_counts["armdt_platform_bus_count"],
          "missing platform expert at root lookup")
    result["root_lookup_pc"] = root["pc"]
    result["providers"] = registrations(root, names)
    result["console"] = kernel_log(console(root, names["msgbuf"]))
    save()
    timer = observe(a, names, "rtclock_intr", skip=8)
    result["timer"] = counters(timer, names)
    result["timer_pc"] = timer["pc"]
    result["observed"] = [name for name in ("thread_invoke", "thread_dispatch",
                          "sched_timeshare_maintenance_continue", "IOFindBSDRoot")
                          if any(int(event["pc"], 16) == names[name] for event in timer["trace_events"])]
    result["timer_hits"] = timer["skipped_target_hits"] + 1
    registrations(timer, names)
    kernel_log(console(timer, names["msgbuf"]))
    print(result["timer"], flush=True)
    save()
    # A processor bootstrap can dispatch with no outgoing thread. Observe
    # the actual ARM64 context switch independently of the bootstrap count.
    switch = observe(a, names, "machine_switch_context", start="rtclock_intr")
    result["scheduler"] = counters(switch, names)
    result["switch"] = context_switch(switch, names)
    result["distinct_threads"] = int(switch["x0"], 16) != int(switch["x2"], 16)
    registrations(switch, names)
    kernel_log(console(switch, names["msgbuf"]))
    check("thread_dispatch" in result["observed"], "missing independent dispatch event")
    save()
    if a.observe_smp:
        result["after_smp"] = observe_smp(a, names, image)
        save()
    validate_runtime(result)
    validate_sgi_mode(result["timer"])
    for folder in ["arm_init-0", "IOFindBSDRoot-0", "rtclock_intr-8", "machine_switch_context-0"]:
        result.setdefault("traces", {})[folder] = {
            name: sha(a.out / folder / name) for name in ["gdb-uart.log", "gdb-stop.json"]}
    check(all(sha(a.out / "esp" / path) == digest for path, digest in result["esp"].items()),
          "ESP changed during QEMU run")
    result["qemu_stage5"] = True
    save()
    print("QEMU platform checkpoints passed", a.out / "report.json")
    if a.extended:
        # Never convert a panic or early stop into a passing endurance result.
        result["timer_17"] = False
        save()
        extended = observe(a, names, "rtclock_intr", skip=16)
        state = counters(extended, names)
        validate_platform(state, a.cpus)
        validate_sgi_mode(state)
        validate_ipi_delivery(state, a.cpus)
        check(sum(state["armcpu_core_timer"]) >= 17 and state["armcpu_irq_id"] == 27
              and state["armcpu_timer_interrupts"] >= 17 and state["sched_tick"] > 1,
              "extended timer observation failed")
        registrations(extended, names)
        kernel_log(console(extended, names["msgbuf"]))
        check(all(sha(a.out / "esp" / path) == digest for path, digest in result["esp"].items()),
              "ESP changed during extended observation")
        result["traces"]["rtclock_intr-16"] = {
            name: sha(a.out / "rtclock_intr-16" / name) for name in ["gdb-uart.log", "gdb-stop.json"]}
        result["timer_17"] = True
        result["extended"] = state
        save()


if __name__ == "__main__":
    main()

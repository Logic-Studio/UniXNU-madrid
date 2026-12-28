"""Observe a source-only Madrid XNU in QEMU virt. Never accepts a fileset or a device disk."""
import argparse
from bisect import bisect_right
from hashlib import sha256
import json
from pathlib import Path
from queue import Empty, Queue
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from threading import Thread
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from adt import adt_nodes, check_platform, check_security_inputs
from check_board import UPSTREAM
from standalone import verified_input
from verify_efi import inspect
import virtual_window
from wiring import require

WATCH = ("_start_cpu", "_start_first_cpu", "_arm_init", "_static_if_init", "_PE_init_platform",
         "_arm_vm_init", "_pmap_bootstrap", "_machine_startup", "_kernel_bootstrap", "_vm_mem_bootstrap",
         "_kernel_bootstrap_thread", "_PE_init_iokit", "_bsd_init", "_IOKitBSDInit", "_panic",
         "_OSlibkernInit", "_PE_current_console", "_PE_init_printf", "_IOLibInit", "_IOFindBSDRoot",
         "_StartIOKitMatching", "_trust_cache_runtime_init", "_halt_all_cpus", "_panic_spin_forever",
         "__ZN13ArmDTPlatform9configureEP9IOService", "__ZN6ArmCpu5startEP9IOService",
         "__ZN11MadridBoard5probeEP9IOServicePi", "__ZN11MadridBoard5startEP9IOService",
         "_sleh_invalid_stack", "_arm_vm_prot_finalize", "_PE_init_kprintf",
         "__ZN6OSKext10initializeEv", "_OSRuntimeInitializeCPP",
         "__ZN6OSKext25initWithPrelinkedInfoDictEP12OSDictionaryb7kc_kind",
         "_image4_dlxk_get", "_image4_dlxk_link", "_image4_v2_interface_register",
         "_mac_policy_init", "_mac_policy_initmach", "_mac_policy_initbsd",
         "_source_pthread_bootstrap", "_source_corecrypto14_bootstrap",
         "__ZL32bootstrapRecordStartupExtensionsv", "__ZN12KLDBootstrap21readStartupExtensionsEv",
         "__ZN12KLDBootstrap20readBooterExtensionsEv",
         "__ZN12KLDBootstrap23readPrelinkedExtensionsEP14mach_header_647kc_kind",
         "__ZN12KLDBootstrap24loadKernelComponentKextsEv", "__ZN12KLDBootstrap28loadKernelExternalComponentsEv",
         "__ZL31bootstrapLoadSecurityExtensionsv", "__ZN12KLDBootstrap22loadSecurityExtensionsEv",
         "__ZN6OSKext22loadKextWithIdentifierEPKcbbhhP7OSArray",
         "_OSKextLoadKextWithIdentifier", "__ZN6OSKext5startEb",
         "_img4_interface_register", "_amfi_interface_register", "_coretrust_interface_register",
         "_amfi_core_entitlements_register", "_compression_interface_register", "_pthread_kext_register",
         "_decmpfs_init", "_pthread_init",
         "_load_static_trust_cache", "_trust_cache_static_init", "_DebuggerTrapWithState", "_IOKitInitializeTime",
         "_kernel_image4_get_monitor_exports", "_xnu_image4_get_monitor_exports",
         "_kern_timeout_try_panic", "_PE_set_kc_header", "_PE_get_kc_header", "_PE_get_primary_kc_format",
         "_source_corecrypto14_original", "__Z16OSUnserializeXMLPKcPP8OSString",
         "__Z16OSUnserializeXMLPKcR11OSSharedPtrI8OSStringE",
         "__ZN6OSKext26addKextsFromKextCollectionEP14mach_header_64P12OSDictionaryPKcPP6OSData7kc_kind",
         "__ZN6OSKext26addKextsFromKextCollectionEP14mach_header_64P12OSDictionaryPKcR11OSSharedPtrI6OSDataE7kc_kind")
RAM, OWNED, FV_OWNED = 1536, 768, 256
MACHINE = "virt,virtualization=off,secure=off,gic-version=3"
COMMAND = "-v serial=3"
ICOUNT = "shift=1,align=off,sleep=on"


def verify_virt(adt, cpus, ram, owned, *, trust=False, volumes=None):
    """Require the upstream TCG fixture to match the guest we actually start."""
    check_platform(adt)
    check_security_inputs(adt)
    chosen = adt["/device-tree/chosen"]
    memory_map = {"name": b"memory-map\0"}
    if trust:
        memory_map["TrustCache"] = bytes(16)
    require(cpus in (1, 2) and ram in (1024, 1536, 2048) and owned in (FV_OWNED, 512, 768) and owned < ram and
            adt["/device-tree"]["model"] == b"qemu-entry-fixture\0" and
            adt["/device-tree"]["compatible"] == b"linux,dummy-virt\0" and
            adt["/device-tree/defaults"]["vmm-present"] == struct.pack("<I", 1) and
            chosen["darwinboot-memory-size"] == struct.pack("<Q", owned << 20) and
            chosen["dram-base"] == struct.pack("<Q", 0x40000000) and
            chosen["dram-size"] == struct.pack("<Q", ram << 20) and
            adt["/device-tree/chosen/memory-map"] == memory_map and
            "boot-manifest-hash" not in chosen and ("root-matching" in chosen) == bool(volumes),
            "unexpected virtual ADT")
    if volumes:
        from adt import check_root
        require(trust and check_root(adt, volumes), "original root and trust cache required")
    prefix = "/device-tree/cpus/"
    require({key for key in adt if key.startswith(prefix)} ==
            {prefix + f"cpu{i}" for i in range(cpus)}, "QEMU CPU count")
    for index in range(cpus):
        cpu = adt[prefix + f"cpu{index}"]
        require(cpu["reg"] == struct.pack("<I", index) and
                cpu["compatible"] == b"arm,cortex-a710\0" and cpu["device_type"] == b"cpu\0" and
                cpu["timebase-frequency"] == struct.pack("<I", 62500000) and
                cpu["state"] == (b"waiting\0" if index else b"running\0"), "QEMU CPU or timer")
    psci = adt.get("/device-tree/psci")
    require((psci is None if cpus == 1 else psci and psci["compatible"] == b"arm,psci-1.0\0" and
             psci["method"] == b"hvc\0"), "QEMU PSCI")
    gic = adt["/device-tree/arm-io/intc"]
    require(adt["/device-tree/arm-io"]["ranges"] == struct.pack("<QQQ", 0, 0x08000000, 0x04000000) and
            gic["compatible"] == b"arm,gic-v3\0" and
            gic["reg"] == struct.pack("<QQQQ", 0, 0x10000, 0xa0000, 0xf60000), "QEMU GICv3")


def virtual_layout(blob, adt, cpus):
    """Match pre-boot QEMU resources against the selected Apple DT, not the phone DTB."""
    sys.path.insert(0, str(UPSTREAM / "scripts"))
    from unixnu.devicetree import read_fdt, registers as ranges
    nodes = list(read_fdt(blob).walk())

    def device(compatible):
        node, = [n for n in nodes if compatible in n.strings("compatible")]
        return node

    def cells(path, key, fmt):
        return struct.unpack("<" + fmt, adt["/device-tree/" + path][key])

    dram, = [n for n in nodes if n.strings("device_type") == ["memory"]]
    memory = (cells("chosen", "dram-base", "Q")[0], cells("chosen", "dram-size", "Q")[0])
    require(ranges(dram) == [memory], "QEMU RAM and ADT differ")
    bus, base, size = cells("arm-io", "ranges", "QQQ")
    a, n, b, m = cells("arm-io/intc", "reg", "4Q")
    gic = [(base+a-bus, n), (base+b-bus, m)]
    require(ranges(device("arm,gic-v3")) == gic and
            all(base <= pa < pa+length <= base+size for pa, length in gic), "QEMU GIC ranges")
    cpu = [n for n in nodes if n.strings("device_type") == ["cpu"]]
    require(len(cpu) == cpus and all(n.strings("compatible") == ["arm,cortex-a710"] for n in cpu)
            and sorted(ranges(n) for n in cpu) ==
            [[(cells(f"cpus/cpu{i}", "reg", "I")[0], 0)] for i in range(cpus)], "FDT CPU affinity")
    if cpus == 2:
        require(device("arm,psci-1.0").properties["method"] == adt["/device-tree/psci"]["method"] and
                all(n.strings("enable-method") == ["psci"] for n in cpu), "FDT PSCI")
    interrupts = device("arm,armv8-timer").cells("interrupts")
    require(len(interrupts) >= 12 and interrupts[6:8] == [1, 11] and
            ranges(device("arm,pl011")) == [(0x9000000, 0x1000)], "virtual timer PPI or PL011")
    return {"smp": cpus, "memory": memory, "gicv3": gic, "psci": "hvc" if cpus == 2 else None,
            "virtual_timer_ppi": 27, "pl011": "0x9000000", "dtb_sha256": sha256(blob).hexdigest()}


def dump_virt(root, cpus, ram, firmware, qemu, boot=None):
    cmd = [qemu, "-M", MACHINE + ",dumpdtb=virt.dtb", "-display", "none", "-nic", "none",
           "-accel", "tcg", "-cpu", "cortex-a710", "-m", str(ram), "-smp", str(cpus),
           *(boot or ["-drive", f"if=pflash,format=raw,readonly=on,file={firmware.resolve()}"])]
    subprocess.run(cmd, cwd=root, timeout=15, check=True)
    return (root/"virt.dtb").read_bytes()


def probe(root, cpus, ram, firmware, qemu="qemu-system-aarch64", *, boot=None):
    blob = dump_virt(root, cpus, ram, firmware, qemu, boot)
    adt = adt_nodes((root / "esp/EFI/UniXNU/Payloads/kernel.macho.adt").read_bytes())
    return virtual_layout(blob, adt, cpus)


def configuration_hash(raw):
    """Compare all serialized properties except the per-boot entropy. Never reuse a seed."""
    seed = adt_nodes(raw)["/device-tree/chosen"].get("random-seed")
    require(seed is not None and len(seed) == 256 and any(seed), "ArmVirt random seed")
    field = struct.pack("<32sI", b"random-seed", len(seed)) + seed
    require(raw.count(field) == 1, "ambiguous entropy property")
    start = raw.index(field) + 36
    return sha256(raw[:start] + bytes(len(seed)) + raw[start+len(seed):]).hexdigest()


def armvirt_tree(tree, cpus=1, ram=RAM, owned=OWNED, *, trust=False, volumes=None, fdt=None):
    require(bool(volumes) == bool(fdt), "supply the volume profile with the actual virtual FDT")
    block = (["--virtio-mmio-fdt", fdt, "--root-match-volume-uuid", volumes["root"]["os_volume_uuid"]]
             if volumes else [])
    subprocess.run([sys.executable, UPSTREAM/"scripts/qemu-entry/make-dt.py", "--output", tree, "--armvirt",
                    "--armcpu", "--qemu-accel", "tcg", "--smp", str(cpus),
                    "--qemu-vmm-present", "--nvram-proxy", "--dram-size", str(ram << 20),
                    "--crypto-hash-method", "sha2-384", "--amfi-platform-only", "--osenvironment", "main",
                    *(["--trust-cache"] if trust else []), *block,
                    "--owned-memory-size", hex(owned << 20)], check=True, stdout=subprocess.PIPE)
    raw = virtual_window.armvirt_text_capability(tree.read_bytes())
    tree.write_bytes(raw)
    verify_virt(adt_nodes(raw), cpus, ram, owned, trust=trust, volumes=volumes)
    return raw


def prepare(temp, efi, image, *, cpus=1, ram=RAM, owned=OWNED, span=False, trust=False, volumes=None):
    boot = temp / "esp/EFI/BOOT"
    boot.mkdir(parents=True)
    base = temp / "esp/EFI/UniXNU"
    files = base / "Payloads"
    files.mkdir(parents=True)
    hashes = json.loads((efi / "uefi-test.json").read_bytes())["efi_sha256"]
    for name, dest in (("UniXNU.efi", boot / "BOOTAA64.EFI"), ("DarwinBoot.efi", files / "DarwinBoot.efi")):
        source = (efi / name).read_bytes()
        require(inspect(source, application=name == "UniXNU.efi") == hashes[name], "EFI manifest")
        dest.write_bytes(source)
    (files / "kernel.macho").write_bytes(image.data)
    tree = files / "kernel.macho.adt"
    raw = armvirt_tree(tree, cpus, ram, owned, trust=trust, volumes=volumes, fdt=temp/"virt.dtb" if volumes else None)
    if span:
        require((cpus, ram, owned) == (1, RAM, OWNED), "unexpected virtual span topology")
        raw = virtual_window.qemu_span(raw, owned)
        tree.write_bytes(raw)
    (base / "unixnu.toml").write_bytes(kernel_config())
    return {"adt_sha256": sha256(raw).hexdigest(), "adt_config_sha256": configuration_hash(raw),
            "efi_sha256": {n: hashes[n] for n in ("UniXNU.efi", "DarwinBoot.efi")}}


def kernel_config(*, embedded=False):
    driver = '' if embedded else '[[driver]]\npath = "Payloads/DarwinBoot.efi"\n'
    return f"""version = 1
[boot]
timeout = 1
default = "kernel"
[kits]
autoload = false
{driver}[[entry]]
id = "kernel"
type = "xnu"
title = "Madrid XNU test"
path = "Payloads/kernel.macho"
args = "{COMMAND}"
""".encode("utf8")


class Monitor:
    """QMP on private pipes. Drain events while the CPU runs, with a deadline per reply."""

    def __init__(self, vm):
        self.input = vm.stdin
        self.messages = Queue()

        def read():
            try:
                for line in iter(vm.stdout.readline, b""):
                    self.messages.put(line)
            finally:
                self.messages.put(None)

        Thread(target=read, name="qemu-qmp", daemon=True).start()
        require("QMP" in self.receive("greeting", time.monotonic()+15), "QMP greeting")
        self.command("qmp_capabilities")

    def receive(self, name, deadline):
        try:
            raw = self.messages.get(timeout=max(0, deadline-time.monotonic()))
        except Empty:
            raise RuntimeError(f"QMP timed out during {name}") from None
        if raw is None:
            raise RuntimeError(f"QMP closed during {name}")
        return json.loads(raw)

    def command(self, name, **args):
        packet = {"execute": name, "id": name, "arguments": args}
        self.input.write(json.dumps(packet).encode("ascii")+b"\n")
        self.input.flush()
        deadline = time.monotonic()+10
        while True:
            reply = self.receive(name, deadline)
            if "event" in reply:
                continue
            require(reply.get("id") == name and "return" in reply, f"QMP rejected {name}")
            return reply["return"]

    def stop_pc(self):
        self.command("stop")
        status = self.command("query-status")
        require(status["running"] is False and status["status"] == "paused", "guest still running")
        registers = self.command("human-monitor-command", **{"command-line": "info registers"})
        pc = re.search(r"\bPC=\s*([0-9a-f]+)", registers, re.I)
        require(pc is not None, "missing paused PC")
        return int(pc[1], 16)


def excluded_pages(monitor, image):
    # Only read this single public VM statistic from the stopped open-source guest.
    address, = [a for a, names in image.symbols().items() if "_vm_page_excluded_pages" in names]
    require(address % 4 == 0 and any(s["name"] == "__DATA" and s["va"] <= address <= s["va"]+s["size"]-4
                                     for s in image.segments), "unexpected VM counter layout")
    response = monitor.command("human-monitor-command", **{"command-line": f"x /1wx {address:#x}"})
    row = re.fullmatch(r"\s*(?:0x)?([a-fA-F0-9]+):\s+0x([a-fA-F0-9]{8})\s*", response)
    require(row and int(row[1], 16) == address, "QEMU could not read the VM exclusion counter")
    return int(row[2], 16)


def run_vm(temp, args, symbols, sample=None, *, progress=None, initial=None, disks=()):
    boot = ["-drive", f"if=pflash,format=raw,readonly=on,file={args.firmware.resolve()}"]
    if args.variables:
        shutil.copyfile(args.variables, temp / "variables.fd")
        boot += ["-drive", "if=pflash,format=raw,file=variables.fd"]
    boot += ["-drive", "if=none,id=esp,format=raw,readonly=on,file=fat:esp",
             "-device", "virtio-blk-pci,drive=esp"]
    return observe(temp, args.qemu, [*boot, *disks], symbols, args.timeout, sample, progress=progress, initial=initial)


def observe(temp, qemu, boot, symbols, timeout, sample=None, *, progress=None, initial=None):
    log, trace = temp / "serial.log", temp / "tcg.log"
    filters = ",".join(hex(a) + "+4" for a in symbols)
    cmd = [qemu, "-M", MACHINE, "-accel", "tcg,thread=single", "-icount", ICOUNT, "-cpu", "cortex-a710",
           "-m", str(RAM), "-smp", "1", "-display", "none", "-nic", "none", "-no-reboot",
           *boot, "-serial", "file:serial.log", "-S", "-monitor", "none", "-qmp", "stdio",
           "-d", "exec,int,cpu,nochain", "-dfilter", filters, "-D", "tcg.log"]
    with tempfile.TemporaryFile() as errors, subprocess.Popen(
            cmd, cwd=temp, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors) as vm:
        try:
            monitor = Monitor(vm)
            if initial is not None:
                initial(monitor)
            monitor.command("cont")
            start = time.monotonic()
            deadline, checkpoint = start + timeout, start + 20
            reason = "deadline"
            while time.monotonic() < deadline:
                if vm.poll() is not None:
                    raise RuntimeError("QEMU exited before the observation deadline")
                if (trace.is_file() and trace.stat().st_size > 16 << 20) or (
                        log.is_file() and log.stat().st_size > 2 << 20):
                    raise RuntimeError("QEMU log limit reached")
                if progress is not None and time.monotonic() >= checkpoint:
                    pc = monitor.stop_pc()
                    if progress(monitor, pc):
                        reason = "guest stopped"
                        break
                    monitor.command("cont")
                    checkpoint = time.monotonic() + 15
                time.sleep(0.25)
            else:
                pc = monitor.stop_pc()
                if progress is not None:
                    progress(monitor, pc)
            if sample is not None:
                sample(monitor)
            monitor.command("quit")
            require(vm.wait(timeout=10) == 0 and trace.is_file() and log.is_file(), "incomplete QEMU run")
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait()
            errors.seek(0)
            message = errors.read(600).decode("utf8", errors="replace")
            if message:
                print(message, file=sys.stderr)
    serial = log.read_text("utf8", errors="replace")
    serial = re.sub(r"\x1b\[[0-9;?=]*[A-Za-z]|\x1b[()][A-Za-z0-9]", "", serial)
    return serial, trace.read_text("utf8", errors="replace"), pc, reason


def checkpoints(image, extra=()):
    symbols = {n: a for a, names in image.symbols().items() for n in names}
    watched = {symbols[n]: n for n in (*WATCH, *extra) if n in symbols}
    require(all(n in watched.values() for n in ("_arm_init", "_static_if_init", "_arm_vm_init",
                                                "_kernel_bootstrap", "_panic")), "missing XNU checkpoints")
    return watched


def handoff(image, serial, *, ram=RAM, owned_mib=OWNED, span=False, firmware_option=False):
    entry, = [struct.unpack_from("<Q", image.data, offset + 272)[0]
              for cmd, offset, length in image.commands if cmd == 5 and length == 288]
    pattern = r"DARWINBOOT: ARM64 va=0x(\w+) pa=0x(\w+) args=0x(\w+) entry=0x(\w+) owned=0x(\w+)"
    row, = re.findall(pattern, serial)
    va, pa, args, physical_entry, owned = (int(v, 16) for v in row)
    require(va == image.base and physical_entry == pa + entry - va and owned == owned_mib << 20
            and 0x40000000 <= pa < physical_entry < args < pa+owned <= 0x40000000 + (ram << 20)
            and (va ^ pa) % (32 << 20) == 0 and args % 16384 == 0, "kernel entry")
    words = struct.unpack_from("<4I", image.data, image.offset(entry))
    if firmware_option:
        from fvboot import firmware_start
        require(not span and owned_mib == FV_OWNED and pa+owned <= 0x60000000, "FV memory overlap")
        option, tags = firmware_start(serial, "kernel")
    else:
        tags = ["DARWINBOOT: loader v2 installed EL1", "UNIXNU: xnu: handing off 0 staged kext(s) to loader"]
    tags += ["DARWINBOOT: command line: " + COMMAND + "\n", "DARWINBOOT: inputs validated; exiting boot services",
            "DARWINBOOT: hand-off to the kernel", "entry words " + " ".join(f"{w:08X}" for w in words),
            "CurrentEL 1  SCTLR_EL1 ", "TGran16 1 [supported]"]
    pos = 0
    for tag in tags:
        at = serial.find(tag, pos)
        require(at >= pos and serial.count(tag) == 1, "XNU handoff: " + tag.strip())
        pos = at + len(tag)
    result = {"base": hex(va), "entry": hex(entry), "physical_entry": hex(physical_entry),
              "command": COMMAND, "owned_bytes": owned}
    if firmware_option:
        result["boot_option"] = option
    if span:
        require(pa == virtual_window.PA and owned_mib == OWNED and ram == RAM, "unexpected span base")
        result["pre_exit"] = virtual_window.loader_window(serial, owned)
    else:
        require("DARWINBOOT: window head=" not in serial, "unexpected span allocator")
    return result


def panic_site(image, fragment, address, locate):
    # Use the registers recorded at the first executed _panic entry only.
    # Retain the call site and a literal format from the source build.
    # Never serialize arbitrary register or RAM contents.
    row = fragment[:1500].split("\nTrace ", 1)[0]
    values = {name: int(value, 16) for name, value in
              re.findall(r"\b(PC|X0?0|X30)\s*=\s*([0-9a-fA-F]+)", row)}
    if values.get("PC") != address:
        return None
    return panic_details(image, values.get("X30", 0), values.get("X00", values.get("X0", 0)), locate)


def panic_details(image, lr, arg, locate):
    result = {}
    if lr >= 4 and image.section(lr-4):
        result["caller"] = locate(lr-4)
    sec = image.section(arg)
    if sec and sec["segment"] == "__TEXT" and sec["name"] == "__cstring":
        start = image.offset(arg)
        length = min(512, sec["va"] + sec["size"] - arg)
        value, end, _ = image.data[start:start+length].partition(b"\0")
        if end and value:
            result["format"] = value.decode("utf8", errors="replace")
    return result or None


def symbolizer(image):
    symbols = image.symbols()
    keys = sorted(symbols)

    def locate(address):
        result = {"pc": hex(address)}
        idx = bisect_right(keys, address)-1
        sec = image.section(address)
        if idx >= 0 and sec and image.section(keys[idx]) == sec:
            result.update(symbol=symbols[keys[idx]][0], offset=address-keys[idx])
        return result

    return locate


def analyze(image, trace, pc, *, watch=None, max_faults=8, exception_returns=False):
    if watch is None:
        watch = checkpoints(image)
    locate = symbolizer(image)
    # QEMU also logs translation-block links. Only an execution record counts.
    visits, failures, events = [], [], []
    match = re.compile(r"^Trace \d+: [^\[]+\[[\da-fA-F]+/([\da-fA-F]+)/", re.M)
    first, site = None, None
    for event in match.finditer(trace):
        addr = int(event[1], 16)
        if addr not in watch:
            continue
        if watch[addr] == "_arm_init" and first is None:
            first = event.start()
        if first is None and watch[addr] not in ("_start_first_cpu", "_start_cpu"):
            continue
        if watch[addr] not in visits:
            visits.append(watch[addr])
            events.append((event.start(), {"entry": watch[addr], "pc": hex(addr)}))
            if watch[addr] == "_panic":
                site = panic_site(image, trace[event.start():event.start()+1500], addr, locate)
    if first is not None:
        faults = list(re.compile(r"^Taking exception ([^\r\n]+)", re.M).finditer(trace, first))
        for i, event in enumerate(faults):
            kind = event[1]
            if not re.search(r"Abort|Undefined Instruction|Alignment|Breakpoint|Prefetch", kind, re.I):
                continue
            # Missing ELR is still a fault. Do not borrow an address from
            # the following exception or count an earlier firmware trap.
            end = faults[i+1].start() if i+1 < len(faults) else len(trace)
            block = trace[event.end():end]
            fields = dict(re.findall(r"\.\.\.with (ELR|FAR|ESR) (0x[\da-fA-F]+(?:/0x[\da-fA-F]+)?)", block))
            if exception_returns:
                # The observer runs with one CPU. Never match an unrelated, later exception return.
                ret = re.search(r"^Exception return from AArch64 EL1 to AArch64 EL1 PC (0x[0-9a-fA-F]+)\s*$",
                                block, re.M)
                fields["retried"] = bool(ret and "ELR" in fields and int(ret[1], 16) == int(fields["ELR"], 16))
            position = locate(int(fields["ELR"], 16)) if "ELR" in fields else {"pc": None}
            failures.append({"kind": kind, **fields, **position})
            events.append((event.start(), {"exception": kind, "pc": position["pc"]}))
            if len(failures) == max_faults:
                break
    return {"executed": visits, "first_faults": failures, "stop": locate(pc) if pc else None,
            "chronology": [entry for _, entry in sorted(events)],
            "watched_without_entry": sorted(set(watch.values()) - set(visits)),
            "kernel_bootstrap_observed": first is not None and "_kernel_bootstrap" in visits,
            "panic_observed": "_panic" in visits, "panic_site": site}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--standalone", required=True, type=Path, help="Extracted madrid-standalone")
    parser.add_argument("--source-collection", type=Path, metavar="XNU",
                        help="Build a one-member source-only test from the matching madrid-xnu directory")
    parser.add_argument("--span", action="store_true", help="Test EFI exclusions on the 768 MiB ArmVirt span")
    parser.add_argument("--efi", required=True, type=Path, help="Extracted madrid-darwinboot")
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--firmware", type=Path, required=True, help="64 MiB AArch64 ArmVirtQemu pflash")
    parser.add_argument("--firmware-dtb", type=Path, help="Select the embedded boot option using the measured board fixture")
    parser.add_argument("--compressor-dir", type=Path, help="Directory of the EDK2 TianoCompress tool")
    parser.add_argument("--small-window", action="store_true", help="Use the embedded guest's 256 MiB window with AAVMF")
    parser.add_argument("--variables", type=Path, help="Optional ArmVirtQemu variable store, copied before use")
    parser.add_argument("--output", type=Path, required=True, help="New evidence directory")
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    require(5 <= args.timeout <= 120, "timeout range")
    firmware_option = args.firmware_dtb is not None
    require(firmware_option == bool(args.compressor_dir) and
            not (firmware_option and (args.variables or args.small_window)) and
            not ((firmware_option or args.small_window) and (args.source_collection or args.span)),
            "embedded boot option requires only the source kernel, test FDT and compressor directory")
    for path in (args.firmware, args.variables):
        if path:
            require(path.is_file() and path.stat().st_size == 64 << 20 and "," not in str(path.resolve()),
                    "use a regular ArmVirtQemu firmware file")
    args.qemu = shutil.which(args.qemu)
    require(args.qemu is not None, "qemu-system-aarch64")
    image, kernel_info = verified_input(args.standalone, args.source_collection)
    payload = image
    if args.source_collection:
        from source_collection import source_input
        payload, image = source_input(args.source_collection, kernel_info)
    args.output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="madrid-tcg-") as tmp:
        owned = FV_OWNED if firmware_option or args.small_window else OWNED
        inputs = prepare(Path(tmp), args.efi, payload, owned=owned, span=args.span)
        if firmware_option:
            from fvboot import source_disk, source_tree
            boot, crc = source_disk(Path(tmp), args, inputs)
            probe(Path(tmp), 1, RAM, args.firmware, args.qemu, boot=boot)
            source_tree(Path(tmp), args.firmware_dtb, crc)
            adt = (Path(tmp)/"esp/EFI/UniXNU/Payloads/kernel.macho.adt").read_bytes()
            inputs["virtual_layout"] = virtual_layout((Path(tmp)/"virt.dtb").read_bytes(), adt_nodes(adt), 1)
            boot += ["-dtb", "virt.dtb"]
            serial, trace, pc, reason = observe(Path(tmp), args.qemu, boot, checkpoints(image), args.timeout)
        else:
            inputs["virtual_layout"] = probe(Path(tmp), 1, RAM, args.firmware, args.qemu)
            def sample(monitor):
                inputs["vm_page_excluded_pages"] = excluded_pages(monitor, image)
            serial, trace, pc, reason = run_vm(Path(tmp), args, checkpoints(image), sample if args.span else None)
    raw = serial.encode("utf8")
    (args.output / "serial.log").write_bytes(raw)
    # Do not export HMP registers, host translation addresses, firmware variables or the guest random seed.
    result = {"kernel_sha256": sha256(payload.data).hexdigest(), **inputs, "serial_sha256": sha256(raw).hexdigest(),
              "source_collection": bool(args.source_collection), "collection_members": sorted(payload.entries),
              "production_sha256": kernel_info["fileset_input_sha256"],
              "firmware_sha256": sha256(args.firmware.read_bytes()).hexdigest(),
              "variables_sha256": sha256(args.variables.read_bytes()).hexdigest() if args.variables else None,
              "qemu": subprocess.check_output([args.qemu, "--version"], text=True).splitlines()[0],
              "machine": MACHINE, "cpu": "cortex-a710", "icount": ICOUNT,
              "monitor": "qmp-stdio", "deadline_seconds": args.timeout, "end": reason,
              "handoff": handoff(payload, serial, owned_mib=owned, span=args.span, firmware_option=firmware_option),
              **analyze(image, trace, pc),
              "hardware_tested": False, "root_volume_supplied": False, "runtime_qualified": False}
    if args.span:
        result["exclusions_match"] = (result["vm_page_excluded_pages"] * virtual_window.PAGE ==
                                      result["handoff"]["pre_exit"]["withheld_16k_bytes"])
    stopping = {"_halt_all_cpus", "_panic_spin_forever", "_DebuggerTrapWithState"}
    halted = bool(stopping.intersection(result["executed"]) or (result["stop"] or {}).get("symbol") in stopping)
    result["early_execution_passed"] = bool(result.get("exclusions_match", True)
                                             and result["kernel_bootstrap_observed"] and not result["panic_observed"]
                                             and not result["first_faults"] and reason == "deadline" and pc
                                             and not halted)
    text = json.dumps(result, indent=2) + "\n"
    (args.output / "native.json").write_text(text, encoding="utf8")
    print(text)
    if not result.get("exclusions_match", True):
        sys.exit("VM page count differs from the observed pre-exit EFI map")
    if not result["kernel_bootstrap_observed"]:
        sys.exit("QEMU observation ended before kernel_bootstrap")
    if result["panic_observed"] or result["first_faults"]:
        sys.exit("Source-only XNU faulted. See native.json for the first panic and fault.")
    if not result["early_execution_passed"]:
        sys.exit("Stopped CPU or incomplete observation window")


if __name__ == "__main__":
    main()

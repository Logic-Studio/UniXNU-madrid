"""Measure the blank disk independently of the ESP at stopped guest PCs."""
import json
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import threading

from kernel_platform import TRAP
from official_boot import handoff, require, sha
from platform_init import failure_record

CHECKPOINTS = ("prelaunch", "entry", "_arm_init", "_IOFindBSDRoot", "_panic")
FIELDS = ("rd_operations", "rd_bytes", "failed_rd_operations", "invalid_rd_operations",
          "wr_operations", "wr_bytes", "failed_wr_operations", "invalid_wr_operations")


def sample(devices, stats, disk):
    """Match the two top-level block backends by node and attached frontend."""
    result = {}
    for label in ("offline-block", "esp"):
        if label == "esp":
            matches = [d for d in devices if d["device"] == "esp"]
        else:
            matches = [d for d in devices if d.get("inserted", {}).get("node-name") == label]
        require(len(matches) == 1 and matches[0].get("qdev"), "missing or ambiguous " + label)
        device = matches[0]
        media = device["inserted"]
        require(media["ro"] and media["drv"] == "raw", "expected read-only raw " + label)
        if label == "offline-block":
            require(Path(media["file"]) == disk and media["image"]["virtual-size"] == 16 << 20,
                    "unexpected blank image")
        rows = [r for r in stats if r.get("node-name") == media["node-name"]
                and r.get("qdev") == device["qdev"] and r.get("device") == device["device"]]
        require(len(rows) == 1, "missing or ambiguous counters for " + label)
        values = rows[0]["stats"]
        require(values["account_failed"] and values["account_invalid"], "incomplete error accounting")
        counters = {field: values[field] for field in FIELDS}
        require(all(type(v) is int and v >= 0 for v in counters.values()), "invalid block counters")
        result[label] = dict(node=media["node-name"], frontend=device["qdev"], counters=counters)
    require(result["esp"]["frontend"] != result["offline-block"]["frontend"], "aliased devices")
    return result


def summarize(samples):
    require(tuple(samples) == CHECKPOINTS, "missing or out-of-order disk sample")
    return counter_series(samples)


def counter_series(samples):
    """Validate the same two read-only backends across a variable sequence of guest stops."""
    summary = {}
    for label in ("esp", "offline-block"):
        rows = [row[label] for row in samples.values()]
        require(len({(r["node"], r["frontend"]) for r in rows}) == 1, "device changed during boot")
        measurements = [r["counters"] for r in rows]
        for field in FIELDS:
            counts = [m[field] for m in measurements]
            require(counts[0] == 0 and counts == sorted(counts), "initial or decreasing " + field)
            if field not in ("rd_operations", "rd_bytes"):
                require(counts[-1] == 0, "write or failed/invalid I/O on " + label)
        summary[label] = {key: [m[key] for m in measurements] for key in ("rd_operations", "rd_bytes")}
    require(summary["esp"]["rd_bytes"][1] > 0, "ESP input never read")
    return summary


def virtio_windows(nodes):
    """Translate only the MMIO slots of the recorded QEMU virt control."""
    root = "/device-tree"
    bus = root + "/arm-io"
    require(nodes[root]["compatible"] == b"linux,dummy-virt\0" and nodes[root]["model"] == b"iPhone17,1\0"
            and nodes[bus]["ranges"] == struct.pack("<QQQ", 0, 0x08000000, 0x04000000),
            "unexpected QEMU bus")
    windows = {}
    for path, props in nodes.items():
        if props.get("compatible") != b"virtio,mmio\0":
            continue
        index = len(windows)
        offset, size = struct.unpack("<QQ", props["reg"])
        require(path == f"{bus}/virtio-mmio-{index}" and props.get("dma-coherent") == b""
                and (offset, size) == (0x02000000 + 0x200 * index, 0x200), "unexpected VirtIO resource")
        windows[path] = 0x08000000 + offset
    require(len(windows) == 32, "expected 32 VirtIO slots")
    return windows


def virtio_registers(packet, windows, disk_bytes, raw):
    """Read identification, status and capacity in the paused emulator. Never negotiate a queue."""
    def word(address):
        value = packet(f"m{address:x},4")
        require(len(value) == 8 and not value.startswith("E"), "short VirtIO register read")
        return struct.unpack("<I", bytes.fromhex(value))[0]

    old = packet("qqemu.PhyMemMode")
    require(old in ("0", "1") and packet("Qqemu.PhyMemMode:1") == "OK", "cannot inspect guest physical memory")
    try:
        disks = []
        for path, addr in windows.items():
            magic, version, kind = [word(addr + offset) for offset in (0, 4, 8)]
            raw[path] = dict(address=hex(addr), magic=hex(magic), version=version, device_id=kind)
            require(magic == 0x74726976 and kind in (0, 2), "unexpected VirtIO transport")
            if kind == 2:
                require(version == 2, "expected a modern VirtIO disk")
                status = word(addr + 0x70)
                generation = word(addr + 0xfc)
                sectors = word(addr + 0x100) | word(addr + 0x104) << 32
                require(generation == word(addr + 0xfc) and sectors * 512 == disk_bytes,
                        "unstable or mismatched VirtIO capacity")
                raw[path].update(status=status, generation=generation, sectors=sectors)
                disks.append(dict(path=path, **raw[path]))
        require(len(disks) == 1, "expected a single VirtIO MMIO disk")
        return disks[0]
    finally:
        require(packet("Qqemu.PhyMemMode:" + old) == "OK", "cannot restore debugger address mode")


def capture(out, esp, disk, kernel, symbols, digest, base, entry, physical, catalogue=False,
            page=4096, addresses=None, source_args=None):
    """Use upstream GDB packets for breakpoints and QMP for per-device snapshots."""
    from gdb_packets import Packets
    if catalogue:
        import storage_catalogue
        from check_board import unpack_adt
        storage_catalogue.verify_layout(kernel, symbols)
        windows = virtio_windows(unpack_adt((esp / "EFI/UniXNU/Payloads/kernel.macho.adt").read_bytes()))
        transports = {}
    binary = Path(shutil.which("qemu-system-aarch64")).resolve()
    share = binary.parent.parent / "share/qemu"
    uart, nvram = out / "uart.log", out / "vars.fd"
    shutil.copyfile(share / "edk2-arm-vars.fd", nvram)
    block = {"driver": "raw", "node-name": "offline-block", "read-only": True,
             "file": {"driver": "file", "filename": str(disk), "read-only": True, "locking": "off"}}
    # Mirror scripts/qemu-entry/gdb-stop.py's TCG and storage configuration.
    cmd = [str(binary), "-M", "virt,virtualization=off,secure=off,gic-version=3", "-accel", "tcg",
           "-cpu", "cortex-a710", "-m", "1024", "-smp", "2", "-display", "none", "-monitor", "none",
           "-nic", "none", "-no-reboot", "-serial", f"file:{uart}", "-device", "ramfb",
           "-global", "virtio-mmio.force-legacy=false", "-blockdev", json.dumps(block),
           "-device", "virtio-blk-device,drive=offline-block",
           "-drive", f"if=pflash,format=raw,readonly=on,file={share}/edk2-aarch64-code.fd",
           "-drive", f"if=pflash,format=raw,file={nvram}",
           "-drive", f"if=none,id=esp,format=raw,readonly=on,file=fat:{esp}",
           "-device", "virtio-blk-pci,drive=esp", "-qmp", "stdio", "-gdb", "tcp:127.0.0.1:0", "-S"]
    samples, raw, registry = {}, {}, {}
    stops = {"entry": physical, **{n: symbols[n] for n in CHECKPOINTS[2:]}}
    if source_args is not None:
        import storage_read
        require(catalogue and page in (4096, 16384), "source storage requires a supported catalogue control")
        stops.update({name: symbols[name] for name in storage_read.STAGES})
        require(set(stops.values()) - {physical} <= set(kernel.function_starts()), "missing driver function entry")
    reverse = {pc: label for label, pc in stops.items()}
    require(len(stops) == len(reverse) and symbols[TRAP] not in reverse, "ambiguous storage breakpoints")
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as guest:
        def query(name):
            guest.stdin.write(json.dumps(dict(execute=name)) + "\n")
            guest.stdin.flush()
            while True:
                reply = json.loads(guest.stdout.readline())
                if "event" not in reply:
                    require("return" in reply, "QMP failed at " + name)
                    return reply["return"]

        def snapshot(name, registers=None):
            status = query("query-status")
            require(not status["running"], "expected a stopped guest")
            devices, stats = query("query-block"), query("query-blockstats")
            samples[name] = sample(devices, stats, disk)
            raw[name] = dict(status=status, devices=devices, stats=stats)
            if registers:
                raw[name].update(pc=hex(registers[32]), x0=hex(registers[0]), x30=hex(registers[30]))

        timeout = threading.Timer(125, guest.kill)
        timeout.start()
        try:
            version = json.loads(guest.stdout.readline())["QMP"]["version"]["qemu"]
            query("qmp_capabilities")
            endpoint, = [d["filename"] for d in query("query-chardev") if d["label"] == "gdb"]
            match = re.fullmatch(r"disconnected:tcp:127\.0\.0\.1:(\d+),server=on", endpoint)
            require(match, "expected a private loopback GDB endpoint")
            with socket.create_connection(("127.0.0.1", int(match[1])), timeout=5) as connection:
                packet = Packets(connection).request
                for pc in (*stops.values(), symbols[TRAP]):
                    require(packet(f"Z1,{pc:x},4") == "OK", "cannot observe checkpoint")
                snapshot("prelaunch")
                for _ in stops:
                    connection.settimeout(110)
                    reason = packet("c")
                    connection.settimeout(5)
                    regs = struct.unpack_from("<33Q", bytes.fromhex(packet("g")))
                    pc = regs[32]
                    name = reverse.get(pc)
                    require(reason.startswith("T05") and name and name not in raw, f"unexpected guest stop {pc:x}")
                    expected = kernel.read(entry if name == "entry" else pc, 16)
                    require(bytes.fromhex(packet(f"m{pc:x},10")) == expected, "wrong instruction bytes at " + name)
                    snapshot(name, regs)
                    if source_args is not None:
                        raw[name].update(code=expected.hex(), x1=hex(regs[1]), x2=hex(regs[2]), x3=hex(regs[3]))
                        if name == "entry":
                            command = source_args.encode() + b"\0"
                            value = packet(f"m{regs[0]+108:x},{len(command):x}")
                            require(bytes.fromhex(value) == command, "wrong arguments at physical entry")
                            raw[name]["args"] = source_args
                        elif name != "_arm_init":
                            storage_read.observe(packet, symbols, raw[name])
                    if catalogue and (source_args is not None or name in ("entry", "_IOFindBSDRoot", "_panic")):
                        raw[name]["mmio"] = {}
                        transports[name] = virtio_registers(packet, windows, disk.stat().st_size, raw[name]["mmio"])
                    if catalogue and name in ("_IOFindBSDRoot", "_panic"):
                        memory = {}
                        registry[name] = storage_catalogue.snapshot(
                            packet, symbols, memory, page, addresses, nubs=name == "_IOFindBSDRoot")
                        raw[name].update(catalogue=registry[name], memory=memory)
                    if name == "_panic":
                        break
                    require(packet(f"z1,{pc:x},4") == "OK", "cannot retire checkpoint")
        finally:
            timeout.cancel()
            guest.terminate()
            guest.wait(timeout=5)
    placement = handoff(uart.read_text("utf8", errors="replace"), base, entry)
    require(placement[2] == physical and int(raw["entry"]["x0"], 16) == placement[1]
            and int(raw["_arm_init"]["x0"], 16) == base + placement[1] - placement[0], "wrong boot handoff")
    failure = failure_record(dict(raw["_panic"], kernel_sha256=digest, skipped_target_hits=0), symbols, kernel)
    require(failure and failure["reason"] == "Failed to mount root device", "expected root mount failure")
    path = out / "qmp.json"
    path.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf8")
    counters = summarize(samples) if source_args is None else counter_series(samples)
    result = dict(kernel=digest, qemu=version, checkpoints=list(samples), stops={k: hex(v) for k, v in stops.items()},
                  counters=counters, failure=failure, qmp_sha256=sha(path), uart_sha256=sha(uart))
    if source_args is not None:
        result["source_storage"] = storage_read.qualify(raw, counters, source_args)
        result["boot_args"] = source_args
    if catalogue:
        result["catalogue"] = registry
        result["virtio_mmio"] = transports
    return result

"""Inject QMP events into two display-bound tablets or touchscreens and a keyboard on QEMU virt.

The bare EL1 guest uses Madrid's coordinate transform and HID packet encoder.
This does not require Apple inputs, a disk, an XNU runtime or host input devices.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
if __name__ == "__main__":
    sys.path.insert(0, str(HERE))
from qmp import Monitor, require

DRIVERS = HERE.parents[1] / "drivers"
PANELS = ((1208, 2624), (596, 976))
READY = "INPUT EL1 DSI1 DSI2 keys ready"


def devices(*, gpu=True, multitouch=False):
    """Use the same display ID and scanout indices for input and QMP."""
    kind = "multitouch" if multitouch else "tablet"
    args = ["-device", "virtio-gpu-device,id=madridgpu,max_outputs=2"] if gpu else []
    for head, name in enumerate(("front", "rear")):
        args += ["-device", f"virtio-{kind}-device,id={name},serial=DSI{head+1},display=madridgpu,head={head}"]
    return args + ["-device", "virtio-keyboard-device,id=keys,serial=keys"]


def build(output, tree, qsh, *, scanout=False):
    clang, linker = shutil.which("clang"), shutil.which("ld.lld")
    if not clang or not linker:
        raise FileNotFoundError("Supply clang and ld.lld on PATH or use --elf input.elf")
    includes = [DRIVERS, tree/"drivers/NativeIOA2Audio/include", tree/"drivers/QcomGeniSpi",
                tree/"kits/ArmSmmu4K", qsh]
    flags = ["--target=aarch64-none-elf", "-Oz", "-ffreestanding", "-fno-stack-protector",
             "-ffunction-sections", "-fdata-sections", "-mgeneral-regs-only", "-mstrict-align",
             "-Wall", "-Wextra", "-Werror", "-std=c11"]
    for path in includes:
        flags += ["-I", path]
    elf = output/"input.elf"
    objects = []
    sources = [HERE/"input_el1.c", DRIVERS/"Madrid.c", DRIVERS/"MadridHid.c"]
    if scanout:
        flags.append("-DMADRID_GPU_INPUT=1")
        sources.extend([HERE/"gpu_el1.c", HERE/"chart.c"])
    for source in sources:
        obj = output/(source.stem+".o")
        subprocess.run([clang, *flags, "-c", source, "-o", obj], check=True)
        objects.append(obj)
    subprocess.run([linker, "-flavor", "gnu", "--no-undefined", "--gc-sections",
                    "-Ttext=0x40200000", "-e", "_start", "-o", elf, *objects], check=True)
    return elf


def frame(head, events, previous, active):
    """Check every HID byte including inactive padding and the last position on release."""
    width, height = PANELS[head]
    positions = previous | active
    packet = bytearray(62)
    packet[0], packet[-1] = 1, len(positions)
    for index, slot in enumerate(sorted(positions)):
        x, y = positions[slot]
        struct.pack_into("<BBHH", packet, 1+6*index, slot in active, slot, x*width//32768, y*height//32768)
    return dict(device="madridgpu", head=head, events=events), f"DSI{head+1} {packet.hex()}"


def touch(head, x, y, button=None):
    events = [dict(type="abs", data=dict(axis=axis, value=value))
              for axis, value in (("x", x), ("y", y))]
    if button is not None:
        events.append(dict(type="btn", data=dict(button="left", down=button)))
    point = {0: (x, y)}
    return frame(head, events, point, {} if button is False else point)


def gesture(head):
    """Ten contacts per panel, noncontiguous lifts, movement, and final release."""
    previous = {}
    for step, slots in enumerate((range(10), range(10), (0, 2, 5, 9), (0, 2, 5, 9), (5, 9), ())):
        active = {i: (1024+3000*i, 1200+2400*i+2000*step+head*511) for i in slots}
        events = []
        for slot in sorted(previous.keys() | active.keys(), reverse=True):
            kind = "end" if slot not in active else "update" if slot in previous else "begin"
            data = {"slot": slot, "tracking-id": -1 if kind == "end" else 9-slot}
            events.append(dict(type="mtt", data=dict(data, type=kind, axis="x", value=0)))
            if slot in active:
                for axis, value in zip(("x", "y"), active[slot]):
                    events.append(dict(type="mtt", data=dict(data, type="data", axis=axis, value=value)))
        if bool(active) != bool(previous):
            events.append(dict(type="btn", data=dict(button="touch", down=bool(active))))
        yield frame(head, events, previous, active)
        previous = active


def drag(head):
    yield touch(head, 32767*head, 0, True)
    for x, y in ((4096, 1024), (16384, 16384), (28672, 30457)):
        yield touch(head, 32767-x if head else x, y)
    yield touch(head, 0 if head else 32767, 32767)
    yield touch(head, 0 if head else 32767, 32767, False)


def sequence(multitouch=False):
    # Both heads remain in contact while a different keyboard event arrives.
    motion = gesture if multitouch else drag
    keys = [(key, code, down) for key, code in (("shift", 42), ("a", 30), ("ret", 28))
            for down in (True, False)]
    for front, rear, (key, code, down) in zip(motion(0), motion(1), keys, strict=True):
        yield front
        yield rear
        event = dict(type="key", data=dict(down=down, key=dict(type="qcode", data=key)))
        yield dict(events=[event]), f"KEY {code:04x} {int(down):02x}"


def points(multitouch=False):
    """Expected (connector, x, y) in scanout order, omitting release contacts."""
    for _, line in sequence(multitouch):
        if line.startswith("DSI"):
            panel, payload = line.split()
            packet = bytes.fromhex(payload)
            for i in range(packet[-1]):
                down, _, x, y = struct.unpack_from("<BBHH", packet, 1+6*i)
                if down:
                    yield int(panel[3]), x, y


def machine(qemu, elf, *, multitouch=False):
    return [qemu, "-M", "virt,virtualization=off,secure=off,gic-version=3",
            "-cpu", "cortex-a710", "-m", "256", "-smp", "1", "-nodefaults", "-no-reboot",
            "-nic", "none", "-monitor", "none", "-qmp", "stdio", "-S",
            "-kernel", elf, "-accel", "tcg,thread=single",
            "-global", "virtio-mmio.force-legacy=false", *devices(multitouch=multitouch)]


def run(output, qemu, elf, *, multitouch=False, capture=None, finish=None):
    cmd = machine(qemu, elf, multitouch=multitouch) + ["-display", "none", "-serial", "file:uart.log"]
    serial = output/"uart.log"
    expected = bytearray()
    with subprocess.Popen(cmd, cwd=output, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as vm:
        def expect(line):
            expected.extend((line+"\n").encode("ascii"))
            end = time.monotonic() + 5
            while vm.poll() is None:
                seen = serial.read_bytes() if serial.is_file() else b""
                if seen == expected:
                    return
                require(expected.startswith(seen), f"unexpected input report after {line}: {seen[-150:]!r}")
                if time.monotonic() >= end:
                    raise RuntimeError(f"input timeout waiting for {line}")
                time.sleep(.005)
            raise RuntimeError(f"QEMU stopped before {line}")

        try:
            monitor = Monitor(vm)
            monitor.command("cont")
            expect(READY)
            if capture:
                capture(monitor)
            for args, line in sequence(multitouch):
                monitor.command("input-send-event", **args)
                expect(line)
            if finish:
                finish(monitor)
            monitor.command("quit")
            require(vm.wait(timeout=5) == 0, "input guest did not exit cleanly")
        finally:
            if vm.poll() is None:
                vm.kill()
    require(serial.read_bytes() == expected, "extra input events")
    return dict(front_hid_reports=expected.count(b"\nDSI1 "), rear_hid_reports=expected.count(b"\nDSI2 "),
                key_events=expected.count(b"\nKEY "), serial_sha256=sha256(expected).hexdigest())


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--output", required=True, type=Path, help="New report directory")
    cli.add_argument("--tree", type=Path, default=HERE.parents[2]/"UniXNU")
    cli.add_argument("--qsh", type=Path, default=HERE.parents[2]/"QcomQshSensors")
    cli.add_argument("--qemu", default="qemu-system-aarch64")
    cli.add_argument("--multitouch", action="store_true", help="Two ten-contact touchscreens instead of tablets")
    cli.add_argument("--elf", type=Path, help="Use a previously built input.elf without a compiler")
    args = cli.parse_args()
    qemu = shutil.which(args.qemu)
    require(qemu, "AArch64 QEMU not found")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    elf = args.elf.resolve() if args.elf else build(output, args.tree, args.qsh)
    report = run(output, Path(qemu).resolve(), elf, multitouch=args.multitouch)
    report.update(qemu=subprocess.check_output([qemu, "--version"], text=True).splitlines()[0],
                  elf_sha256=sha256(elf.read_bytes()).hexdigest(), devices=devices(multitouch=args.multitouch),
                  input_passed=True, peak_contacts_per_panel=10 if args.multitouch else 1,
                  hardware_tested=False, xnu_executed=False, boot_passed=False)
    (output/"input.json").write_text(json.dumps(report, indent=2, sort_keys=True)+"\n", encoding="utf8")
    print(report["qemu"], "Madrid dual-panel HID and keyboard verified at EL1",
          report["peak_contacts_per_panel"], "contact(s) per panel")


if __name__ == "__main__":
    main()

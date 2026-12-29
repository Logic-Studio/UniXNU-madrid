"""Run Madrid's XNU VirtIO transport at bare EL1 with all seven endpoints active."""
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import input_virtio
import peripherals
import virtio_guest
from qmp import Monitor, require


def devices():
    return peripherals.devices(network=True)


def build(work):
    obj, elf = work/"endpoint_el1.o", work/"endpoint_el1.elf"
    source = Path(__file__).with_name("endpoint_el1.cpp").resolve()
    subprocess.run(["clang", "--target=aarch64-none-elf", "-Oz", "-ffreestanding", "-fno-stack-protector",
                    "-mgeneral-regs-only", "-mstrict-align", "-Wall", "-Wextra", "-Werror", "-std=c++17",
                    "-fno-rtti", "-fno-exceptions", "-c", source, "-o", obj], check=True)
    subprocess.run([shutil.which("ld.lld") or "ld.lld", "-flavor", "gnu", "--no-undefined",
                    "-Ttext=0x40200000", "-e", "_start", "-o", elf, obj], check=True)
    return elf


def capture(monitor, work, head):
    width, height = input_virtio.PANELS[head]
    path = work/f"panel{head}.ppm"
    monitor.command("screendump", device="madridgpu", head=head, filename=path.name)
    magic, geometry, maximum, pixels = path.read_bytes().split(b"\n", 3)
    require((magic, geometry, maximum) == (b"P6", f"{width} {height}".encode(), b"255"),
            "invalid endpoint screen geometry")
    colors = (bytes.fromhex("0a1522"), bytes.fromhex("ffbb54" if head else "45ecd5"))
    edge = b"\xff"*3
    rows = [edge*width]
    for phase in (0, 1):
        stripe = (colors[phase]*64 + colors[1-phase]*64)*((width+127)//128)
        rows.append(edge + stripe[3:3*(width-1)] + edge)
    expected = b"".join(rows[0 if y in (0, height-1) else 1 + (y//64 % 2)] for y in range(height))
    require(pixels == expected, f"endpoint scanout {head} differs from the registration pattern")
    return dict(width=width, height=height, rgb_sha256=sha256(pixels).hexdigest(),
                segments=(width*height*4 + 16383)//16384)


def run(work, qemu, elf):
    cmd = virtio_guest.command(qemu, elf, devices(), serial="file:endpoint.log") + ["-qmp", "stdio", "-S"]
    serial = work/"endpoint.log"
    expected = bytearray()
    with subprocess.Popen(cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as vm:
        def expect(lines):
            expected.extend(lines)
            until = time.monotonic() + 8
            while vm.poll() is None and time.monotonic() < until:
                raw = serial.read_bytes() if serial.exists() else b""
                if raw == expected:
                    return
                require(expected.startswith(raw), f"unexpected endpoint trace {raw[-200:]!r}")
                time.sleep(.005)
            raise RuntimeError(f"missing endpoint trace {lines!r}")

        try:
            monitor = Monitor(vm)
            hardware = peripherals.inventory(monitor, 1, True)
            monitor.command("cont")
            expect(b"Endpoints ready\n")
            require(peripherals.input_ready(monitor), "VirtIO input queues are unavailable")
            panels = [capture(monitor, work, head) for head in (0, 1)]
            peripherals.exercise_input(monitor)
            expect(b"DSI1 SYN\nDSI2 SYN\nKEY SYN\nMadrid endpoints PASS\n")
            queues = peripherals.queue_status(monitor)
            require(set(queues) == {"madridgpu", "front", "rear", "keys", "snd", "rng", "net"} and
                    all(row["started"] and not row["broken"] for row in queues.values()),
                    f"endpoint queue status {queues}")
            monitor.command("quit")
            require(vm.wait(timeout=5) == 0, "QEMU shutdown failed")
        finally:
            if vm.poll() is None:
                vm.kill()
    return dict(hardware=hardware, queues=sorted(queues), panels=panels, arp_replies=1, rng_bytes=64,
                pcm_48khz_stereo=True, input_syn_reports=3, identity_dma=True)


if __name__ == "__main__":
    virtio_guest.main("endpoint", __doc__, devices, build, run, board=False)

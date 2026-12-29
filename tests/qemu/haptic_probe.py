"""Check Madrid's actuator commands through a file-backed VirtIO console."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import virtio_guest


def devices():
    return ["-chardev", "file,id=sink,path=haptic.bin", "-device", "virtio-serial-device,id=motor,max_ports=1",
            "-device", "virtconsole,id=pulses,bus=motor.0,nr=0,chardev=sink"]


def build(work, tree, qsh):
    drivers = virtio_guest.DRIVERS
    sources = [drivers/"MadridHaptic.c", drivers/"MadridAudio.c", drivers/"Madrid.c",
               tree/"drivers/NativeIOA2Audio/src/NativeIOA2Core.c"]
    return virtio_guest.compile_guest(work, "haptic", tree, qsh, sources)


def verify_commands(raw):
    # Two unpowered fixtures select different Awinic directory entries.
    period = 369
    expected = []
    for i, span in enumerate(((0x135f, 2915, 184, 11), (0xdc7, 1483, 117, 4))):
        # Full scale, half, below floor, quarter, silence and exactly at floor.
        for n, gain in enumerate((64, 32, 0, 16, 0, 1)):
            now = 1 + (i*8 + n)*period
            if gain:
                expected.append((now, now + period, *span, gain))
            else:
                expected.append((now, 0, 0, 0, 0, 0, 0))
        expected.append((now + 1, 0, 0, 0, 0, 0, 0))  # cancel interrupts a pulse
    if len(raw) != 24*len(expected) or list(struct.iter_unpack("<QQHHHBB", raw)) != expected:
        raise ValueError("wrong virtual actuator gain, waveform, deadline or cancellation")
    return dict(synthetic_calibration=True, pulses=8, stops=6, late_requests_dropped=2,
                protection_checks=2, clock_hz=48000, period_frames=period,
                commands_sha256=sha256(raw).hexdigest())


def run(work, qemu, elf):
    cmd = virtio_guest.command(qemu, elf, devices())
    result = subprocess.run(cmd, cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            check=True, timeout=20)
    if result.stdout.splitlines() != [b"Madrid virtual haptics PASS"]:
        raise RuntimeError(f"virtual haptic guest failed {result.stdout[:512]!r}")
    return verify_commands((work/"haptic.bin").read_bytes())


if __name__ == "__main__":
    virtio_guest.main("haptic", __doc__, devices, build, run)

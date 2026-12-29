"""Drive Madrid's QSH sensor manager and HID packetizer over a private VirtIO console."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import virtio_guest


KINDS = (b"accel", b"gyro", b"mag", b"ambient_light", b"proximity")


def devices():
    """Exclusive to this guest. Two private pipes carry samples in and HID packets out."""
    return ["-chardev", "stdio,id=qsh,signal=off", "-device", "virtio-serial-device,id=ssc,max_ports=1",
            "-device", "virtconsole,id=events,bus=ssc.0,nr=0,chardev=qsh"]


def build(work, tree, qsh):
    drivers = virtio_guest.DRIVERS
    sources = [drivers/"Madrid.c", drivers/"MadridSensors.c", drivers/"MadridSensorHid.c"]
    sources += [qsh/f"Sensors{unit}.c" for unit in ("Core", "Ssc", "Pb", "Fixed", "Orient", "Compass", "Hid")]
    return virtio_guest.compile_guest(work, "sensor", tree, qsh, sources)


def fixture():
    """Generate complete, short protobuf indications in the selected SSC QMI envelope."""
    packets, expected = bytearray(), bytearray()

    def blob(field, data):
        if len(data) >= 128:
            raise ValueError("fixture requires a single-byte length")
        return bytes([field*8 + 2, len(data)]) + data

    def suid(index):
        low, high = (0x1000 + index, 0x2000 + index) if index >= 0 else (0xabababababababab,)*2
        return struct.pack("<BQBQ", 9, low, 17, high)

    def report(index, msg, ticks, payload):
        event = struct.pack("<BIBQ", 13, msg, 17, ticks) + blob(3, payload)
        body = blob(1, suid(index)) + blob(2, event)
        size = len(body)
        qmi = struct.pack("<BHHHBHH", 4, 0, 0x21, size + 5, 2, size + 2, size) + body
        # Escape carriage return, which a Win32 QEMU stdio chardev consumes.
        data = qmi.replace(b"\x7d", b"\x7d\x5d").replace(b"\r", b"\x7d\x2d")
        if not 13 < len(data) < 128:
            raise ValueError("invalid VirtIO console frame length")
        packets.extend(bytes([len(data)]) + data)

    def attribute(key, value):
        return blob(1, bytes([8, key]) + blob(2, blob(1, struct.pack("<BQ", 33, value))))

    for k, name in enumerate(KINDS):
        report(-1, 768, 10, blob(1, name) + blob(2, suid(k)))
        report(k, 128, 11, attribute(16, int(k >= 3)) + (attribute(18, 0) if k < 3 else b""))

    for sign in (1, -1):
        # Identity axes, acceleration in m/s². Magnetometer X exercises HID clipping.
        lux, near = (321, 1) if sign > 0 else (0, 0)
        samples = ((9.80665*sign, -9.80665*sign, 0), (.5*sign, 0, -sign),
                   (50*sign, -2*sign, .25*sign), (lux,), (near,))
        hid = (struct.pack("<hhh", -1000*sign, 1000*sign, 0),
               struct.pack("<hhh", 500*sign, 0, -1000*sign),
               struct.pack("<hhh", 32767*sign, -2000*sign, 250*sign),
               struct.pack("<I", lux), bytes([255*near]))
        for k, values in enumerate(samples):
            if k == 4:
                payload = bytes([8, near, 24, 3])
            else:
                payload = b"".join(struct.pack("<Bf", 13, value) for value in values) + b"\x10\x03"
            report(k, 769 if k == 4 else 1025, (2 - sign)*192000 + k, payload)
            expected.extend(bytes([k, int(k == 2), 1 + len(hid[k]), 2]) + hid[k])
    return bytes(packets), bytes(expected)


def run(work, qemu, elf):
    packets, expected = fixture()
    serial = work/"sensor.log"
    cmd = virtio_guest.command(qemu, elf, devices(), serial="file:sensor.log")
    with subprocess.Popen(cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as vm:
        try:
            until = time.monotonic() + 10
            ready = b""
            while packets:
                ready += b"SSC ready\n"
                while time.monotonic() < until and vm.poll() is None:
                    if serial.exists() and serial.read_bytes() == ready:
                        break
                    time.sleep(.005)
                else:
                    log = serial.read_bytes() if serial.exists() else b""
                    raise RuntimeError(f"sensor guest did not post RX buffers {log[-128:]!r}")
                count = 1 + packets[0]
                vm.stdin.write(packets[:count])
                vm.stdin.flush()
                packets = packets[count:]
            # Keep the Win32 stdio chardev connected until PSCI powers off.
            # TX is bounded to ten HID records (at most 100 bytes).
            vm.wait(timeout=5)
            output = vm.stdout.read()
        finally:
            if vm.poll() is None:
                vm.kill()
    log = serial.read_bytes()
    if vm.returncode or log != ready + b"Madrid SSC HID PASS\n" or output != expected:
        raise RuntimeError(f"sensor guest failed {log[:512]!r} HID {output[:128].hex()}")
    (work/"sensor.hid").write_bytes(output)
    return dict(synthetic_ssc=True, hid_sha256=sha256(output).hexdigest(), qmi_indications=20,
                reports={name.decode(): 2 for name in KINDS}, replay_rejections=10)


if __name__ == "__main__":
    virtio_guest.main("sensor", __doc__, devices, build, run)

"""Observe synthetic MPSS service announcements and a restart over private VirtIO pipes."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import virtio_guest


def devices():
    return ["-chardev", "stdio,id=peer,signal=off", "-device", "virtio-serial-device,id=mpss,max_ports=1",
            "-device", "virtconsole,id=events,bus=mpss.0,nr=0,chardev=peer"]


def build(work, tree, qsh):
    sources = [virtio_guest.DRIVERS / f"Madrid{part}.c" for part in ("Remote", "Glink", "Qrtr")]
    return virtio_guest.compile_guest(work, "modem", tree, qsh, sources)


def state(levels, restart=0):
    # SMEM item 435 with one occupied slot. The guest pads the remaining 15.
    return struct.pack("<IIHHHHI16sI", 0x504d5324, 0x101, 1, 0, 16, 1, restart, b"slave-kernel", levels)


def notice(action, port, *, compact=False, node=6):
    # Artificial QRTR service 8, instance 39 on the direct MPSS channel.
    if compact:
        header = struct.pack("<4BI4H", 3, action, 0, 0, 20, node, 0xfffe, 1, 0xfffe)
    else:
        header = struct.pack("<8I", 1, action, node, 0xfffffffe, 0, 20, 1, 0xfffffffe)
    return header + struct.pack("<5I", action, 8, 39, node, port)


def glink(data, left=0, continuation=False):
    command = struct.pack("<HHIII", 12 if continuation else 9, 7, 11, len(data), left) + data
    return command + bytes(-len(command) % 8)


RESULTS = ("invalid", "baseline", "ready", "fragment", "online", "offline", "bad_route",
           "fatal", "disconnected", "stale", "shutdown")


def fixture():
    # Expected state after each record is independent of the guest. Tail 120
    # splits the GLINK header across the end of a 128-byte ring.
    new = notice(4, 82)
    delete = notice(5, 82)
    cases = (
        # Payload, link tag (0 means SMP2P), tail, status, epoch, ready, active port
        (state(0), 0, 0, "baseline", 1, 0, 0),
        (state(2), 0, 0, "ready", 1, 1, 0),
        (glink(new[:24], 28), 1, 120, "fragment", 1, 1, 0),
        (glink(new[24:], continuation=True), 1, 32, "online", 1, 1, 82),
        (glink(notice(4, 91, node=7)), 1, 80, "bad_route", 1, 1, 82),
        (glink(notice(5, 82, compact=True)), 1, 24, "offline", 1, 1, 0),
        (glink(notice(4, 82, compact=True)), 1, 80, "online", 1, 1, 82),
        (glink(delete[:24], 28), 1, 8, "fragment", 1, 1, 82),
        (state(1), 0, 0, "fatal", 1, 0, 0),
        (glink(delete[24:], continuation=True), 1, 48, "disconnected", 1, 0, 0),
        (state(0, 1), 0, 0, "baseline", 2, 0, 0),
        (state(2, 1), 0, 0, "ready", 2, 1, 0),
        (glink(new), 1, 0, "stale", 2, 1, 0),
        (glink(notice(4, 83, compact=True)), 2, 0, "online", 2, 1, 83),
        (glink(notice(5, 83)), 2, 56, "offline", 2, 1, 0),
        (state(128, 1), 0, 0, "shutdown", 2, 0, 0),
    )
    packets, expected = [], bytearray()
    for seq, (body, tag, tail, status, epoch, ready, port) in enumerate(cases, 40):
        if len(body) > 88:
            raise ValueError("Record exceeds the virtual console frame")
        wire = struct.pack("<4BI88s", 2 if tag else 1, seq, tag, tail, len(body), body)
        if b"\r" in wire:  # Win32 stdio chardev consumes carriage returns.
            raise ValueError("Unsupported Win32 console byte")
        packets.append(wire)
        server = (8, 39, 6, port) if port else (0, 0, 0, 0)
        expected.extend(struct.pack("<4B4I", seq, RESULTS.index(status), epoch, ready, *server))
    return packets, expected


def run(work, qemu, elf):
    packets, expected = fixture()
    cmd = virtio_guest.command(qemu, elf, devices(), serial="file:modem.log")
    serial, markers = work / "modem.log", b""
    with subprocess.Popen(cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as vm:
        try:
            end = time.monotonic() + 10
            for packet in packets:
                markers += b"MPSS ready\n"
                while time.monotonic() < end and vm.poll() is None:
                    if serial.exists() and serial.read_bytes() == markers:
                        break
                    time.sleep(.005)
                else:
                    log = serial.read_bytes() if serial.exists() else b""
                    raise RuntimeError(f"MPSS guest failed before record {packet[1]}: {log[-128:]!r}")
                vm.stdin.write(packet)
                vm.stdin.flush()
            # At most 320 bytes of observations. Keep stdin until PSCI shutdown.
            vm.wait(timeout=5)
            output = vm.stdout.read()
        finally:
            if vm.poll() is None:
                vm.kill()
    if vm.returncode or serial.read_bytes() != markers + b"Madrid MPSS PASS\n" or output != expected:
        raise RuntimeError("Unexpected Madrid MPSS service, link state or completion marker")
    events = [dict(sequence=seq, result=RESULTS[status], epoch=epoch, ready=bool(ready),
                   service=service, instance=instance, node=node, port=port)
              for seq, status, epoch, ready, service, instance, node, port in struct.iter_unpack("<4B4I", output)]
    return dict(synthetic_mpss=True, qrtr_versions=[1, 3], transport="virtconsole", events=events,
                observations_sha256=sha256(output).hexdigest(), smp2p_replays_rejected=6,
                restarts=1, interrupted_messages=1, modem_commands_sent=0, cellular_radio=False,
                network=False, passthrough=False)


if __name__ == "__main__":
    virtio_guest.main("modem", __doc__, devices, build, run)

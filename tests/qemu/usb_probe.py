"""Exercise a PCI xHCI controller and two virtual USB HID devices from ARM64 EL1."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import virtio_guest
from qmp import Monitor, require

READY = "USB HID ready"
PASS = "Madrid xHCI PASS"


def devices():
    return ["-device", "qemu-xhci,id=xhci,addr=4.0",
            "-device", "usb-kbd,id=ukbd,bus=xhci.0,port=1,pcap=kbd.pcap",
            "-device", "usb-tablet,id=utab,bus=xhci.0,port=2,pcap=tab.pcap"]


def build(work):
    return virtio_guest.compile_guest(work, "usb")


def sequence():
    # Hold Shift across an A. Check modifier-only reports and key releases.
    keys = (("shift", True, 2, 0), ("a", True, 2, 4), ("a", False, 2, 0),
            ("shift", False, 0, 0), ("ret", True, 0, 40), ("ret", False, 0, 0))
    path = ((0, 0, True), (8192, 16384, True), (32767, 32767, False),
            (32767, 0, True), (25401, 17303, True), (0, 32767, False))
    for (key, down, modifier, usage), (x, y, tip) in zip(keys, path, strict=True):
        key_event = dict(type="key", data=dict(key=dict(type="qcode", data=key), down=down))
        yield [key_event], "KBD", struct.pack("<BxB5x", modifier, usage)
        motion = [dict(type="abs", data=dict(axis=axis, value=value))
                  for axis, value in (("x", x), ("y", y))]
        motion.append(dict(type="btn", data=dict(button="left", down=tip)))
        yield motion, "TAB", struct.pack("<BHHb", tip, x, y, 0)


def verify_capture(data, address, descriptors, reports):
    """Check QEMU's independent USB monitor capture against DMA and QMP."""
    # Win64 QEMU 8.2 writes through a text stream. Its SET_IDLE request
    # (21 0a 00 00 00 00 00 00) exposes the inserted CR even if timestamps
    # have no LF bytes. Keep both unmodified captures alongside the report.
    crlf = sys.platform == "win32" and b"!\r\n" + bytes(6) in data and b"!\n" + bytes(6) not in data
    if crlf:
        raw = data
        data = data.replace(b"\r\n", b"\n")
        require(data.replace(b"\n", b"\r\n") == raw, "inconsistent PCAP line endings")
    endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}.get(data[:4])
    require(endian and len(data) >= 24 and struct.unpack_from(endian+"I", data, 20)[0] == 220,
            "expected USB_LINUX_MMAPPED capture")
    setup, completed, inputs = [], [], []
    offset = 24
    while offset < len(data):
        require(len(data)-offset >= 16, "truncated USB pcap")
        size, original = struct.unpack_from(endian+"II", data, offset+8)
        offset += 16
        require(size == original and 64 <= size <= min(192, len(data)-offset), "USB packet length")
        packet = data[offset:offset+size]
        offset += size
        operation, kind, endpoint, device = packet[8:12]
        require(device == address and operation in (ord("S"), ord("C")), "unexpected USB device or operation")
        if operation == ord("S"):
            if kind == 2:
                setup.append(struct.unpack_from("<BBHHH", packet, 40))
            else:
                # The controller may retry an interrupt IN after a NAK.
                require(kind == 1 and endpoint == 0x81, "unexpected interrupt endpoint")
            continue
        status, length = struct.unpack_from(endian+"iI", packet, 28)
        require(status == 0 and length == size-64, "unsuccessful USB completion")
        if kind == 2 and endpoint in (0, 0x80):
            completed.append(packet[64:])
        else:
            require(kind == 1 and endpoint == 0x81, "unrecognized USB transfer")
            inputs.append(packet[64:])
    device, config, report = descriptors
    require(setup == [(0x80, 6, 0x100, 0, 18), (0x80, 6, 0x200, 0, 34), (0, 9, 1, 0, 0),
                      (0x21, 10, 0, 0, 0), (0x81, 6, 0x2200, 0, len(report))], "USB setup sequence")
    require(completed == [device, config, b"", b"", report], "USB enumeration differs from EL1")
    require(inputs == reports, "USB interrupt data differs from expected HID input")
    return dict(usb_address=address, pcap_crlf=crlf, control_transfers=len(completed), interrupt_reports=len(inputs),
                input_bytes=len(inputs[0]), hid_descriptor_bytes=len(report),
                hid_descriptor_sha256=sha256(report).hexdigest(), input_sha256=sha256(b"".join(inputs)).hexdigest())


def verify_serial(log):
    lines = log.decode("ascii").splitlines()
    require(len(lines) == 21 and lines[0] == "xHCI 1b36:000d EL1 running" and lines[7] == READY and
            lines[-1] == PASS, "incomplete xHCI serial trace")
    descriptors = {}
    for i, (kind, usage, length) in enumerate((("KBD", 6, 63), ("TAB", 2, 74))):
        data = []
        for j, prefix in enumerate(("DEVICE", "CONFIG", "REPORT")):
            label, payload = lines[1+3*i+j].split()
            require(label == prefix, "USB descriptor order")
            data.append(bytes.fromhex(payload))
        device, config, report = data
        require(len(device) == 18 and device[:4] == bytes.fromhex("12010002") and
                device[8:12] == bytes.fromhex("27060100"), "QEMU USB2 device identity")
        require(len(config) == 34 and config[14] == 3 and config[25] == length and
                config[29:33] == bytes.fromhex("81030800"), "USB HID interrupt configuration")
        require(len(report) == length and report[:6] == bytes([5, 1, 9, usage, 0xa1, 1]),
                "unexpected HID application")
        descriptors[kind] = data
    require(lines[8:-1] == [f"{kind} {payload.hex()}" for _, kind, payload in sequence()],
            "guest keyboard/tablet reports differ from QMP")
    return descriptors


def run(work, qemu, elf):
    serial = work/"usb.log"
    cmd = virtio_guest.command(qemu, elf, devices(), serial="file:usb.log")
    # PCI ECAM at 0x3f000000, matching the existing Madrid UFS guest.
    cmd[cmd.index("-M")+1] += ",highmem=off"
    cmd += ["-qmp", "stdio", "-S"]
    with subprocess.Popen(cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as vm:
        def wait_line(index, expected):
            deadline = time.monotonic()+4
            while time.monotonic() < deadline:
                raw = serial.read_bytes() if serial.exists() else b""
                require(b"FAIL" not in raw, f"xHCI guest failed {raw[-180:]!r}")
                if raw.count(b"\n") > index:
                    require(raw.splitlines()[index] == expected.encode("ascii"),
                            f"xHCI expected {expected}, received {raw[-120:]!r}")
                    return
                require(vm.poll() is None, "early xHCI guest shutdown")
                time.sleep(.005)
            raise RuntimeError(f"xHCI guest timed out waiting for {expected}")

        try:
            monitor = Monitor(vm)
            monitor.command("cont")
            wait_line(7, READY)
            for i, (events, kind, payload) in enumerate(sequence()):
                monitor.command("input-send-event", events=events)
                wait_line(8+i, f"{kind} {payload.hex()}")
            require(vm.wait(timeout=5) == 0, "xHCI guest exit")
        finally:
            if vm.poll() is None:
                vm.kill()
    raw = serial.read_bytes()
    descriptors = verify_serial(raw)
    result = dict(pci="00:04.0", vendor_device="1b36:000d", high_speed=True, event_ring_wrapped=True,
                  serial_sha256=sha256(raw).hexdigest())
    for index, (kind, key) in enumerate((("KBD", "keyboard"), ("TAB", "tablet")), 1):
        capture = (work/(kind.lower()+".pcap")).read_bytes()
        reports = [p for _, k, p in sequence() if k == kind]
        result[key] = verify_capture(capture, index, descriptors[kind], reports)
    return result


if __name__ == "__main__":
    virtio_guest.main("usb", __doc__, devices, build, run, board=False)

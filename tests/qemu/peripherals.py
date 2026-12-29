"""QEMU virt peripherals and independent checks of firmware and guest progress."""
from hashlib import sha256
import re

from qmp import require

COUNTERS = ("seen", "ready", "failed", "inputs", "received", "frames")
CPU_COUNTS = (1, 2, 4, 8)
PLATFORM = {
    "madridfb": "ramfb",
    "xhci": "qemu-xhci",
    "ukbd": "usb-kbd",
    "utab": "usb-tablet",
    "madridgpu": "virtio-gpu-device",
    "front": "virtio-tablet-device",
    "rear": "virtio-tablet-device",
    "keys": "virtio-keyboard-device",
    "snd": "virtio-sound-device",
    "rng": "virtio-rng-device",
}


def devices(network=False):
    from input_virtio import devices as input_devices
    from clock_rng_probe import devices as entropy_devices
    # Keep the firmware console first. VirtIO 2D scanouts are separate from GOP.
    args = ["-device", "ramfb,id=madridfb", "-device", "qemu-xhci,id=xhci",
            "-device", "usb-kbd,id=ukbd,bus=xhci.0", "-device", "usb-tablet,id=utab,bus=xhci.0",
            *input_devices(), "-audiodev", "none,id=audio", "-device",
            "virtio-sound-device,id=snd,audiodev=audio,streams=1", *entropy_devices()]
    if network:
        from net_probe import devices as net_devices
        args.extend(net_devices())
    return args


def inventory(monitor, cpus, network):
    """A realized device alone says nothing about whether XNU drives it."""
    actual = {item["name"]: item["type"] for item in
              monitor.command("qom-list", path="/machine/peripheral")}
    expected = dict(PLATFORM)
    if network:
        expected["net"] = "virtio-net-device"
    for name, device in expected.items():
        path = "/machine/peripheral/" + name
        require(actual.get(name) == "child<" + device + ">" and
                monitor.command("qom-get", path=path, property="realized") is True, "missing device " + name)
    require(sorted(v["cpu-index"] for v in monitor.command("query-cpus-fast")) == list(range(cpus)),
            "unexpected virtual CPU count")
    return dict(realized=expected, network="restricted" if network else "off", audio_backend="none",
                cpus=cpus, passthrough=False)


def queue_status(monitor):
    result = {}
    for item in monitor.command("x-query-virtio"):
        row = monitor.command("x-query-virtio-status", path=item["path"])
        result[item["path"].rsplit("/", 1)[-1]] = dict(kind=item["name"], started=row["started"],
                                                        broken=row["broken"], status=row["status"]["statuses"])
    return result


def cpu_fields(image, count):
    """Only read typed ArmCpu diagnostics, including one entry per declared secondary."""
    symbols = {name: pc for pc, names in image.symbols().items() for name in names}
    fields = {}
    for suffix in ("requested", "running", "conduit", "step", "fail", "psci_rc"):
        name = "_armcpu_smp_" + suffix
        address = symbols[name]
        array = suffix in ("step", "fail", "psci_rc")
        section = image.section(address)
        require(address % 4 == 0 and section and section["segment"] == "__DATA" and
                section == image.section(address + (count if array else 1)*4 - 1), "ArmCpu field " + name)
        if array:
            for core in range(1, count):
                fields[f"{name}_{core}"] = (address + core*4, 4)
        else:
            fields[name] = (address, 4)
    for name in ("_armcpu_core_timer", "_armcpu_core_sgi"):
        address = symbols[name]
        section = image.section(address)
        require(address % 4 == 0 and section and section["segment"] == "__DATA" and
                section == image.section(address + count*4 - 1), "ArmCpu counter " + name)
        for core in range(count):
            fields[f"{name}_{core}"] = (address + core*4, 4)
    return fields


def secondary_ready(sample, count):
    return (count > 1 and sample.get("_armcpu_smp_requested") == 1 and
            sample.get("_armcpu_smp_running") == count - 1 and sample.get("_armcpu_smp_conduit") == 2 and
            all(sample.get(f"_armcpu_smp_step_{i}") == 7 and sample.get(f"_armcpu_smp_fail_{i}") == 0 and
                sample.get(f"_armcpu_smp_psci_rc_{i}") == 0 for i in range(1, count)))


def capture(monitor, path):
    monitor.command("screendump", filename=str(path.resolve()), device="madridfb", head=0)
    data = path.read_bytes()
    magic, size, maximum, pixels = data.split(b"\n", 3)
    width, height = map(int, size.split())
    require(magic == b"P6" and maximum == b"255" and 0 < width <= 4096 and 0 < height <= 4096 and
            len(pixels) == width*height*3, "invalid firmware screen")
    return dict(width=width, height=height, non_uniform=pixels != pixels[:3]*(width*height),
                sha256=sha256(data).hexdigest())


def video(serial, frame):
    match = re.search(r"DARWINBOOT: video base=0x([0-9a-fA-F]+) display=(\d+) row=(\d+) "
                      r"width=(\d+) height=(\d+) depth=(\d+)", serial)
    if not match:
        return {"handoff": False}
    display, stride, width, height, depth = map(int, match.groups()[1:])
    ok = bool(int(match[1], 16) and stride >= 4*width and depth == 32 and
              frame["width"] == width and frame["height"] == height and frame["non_uniform"])
    return dict(handoff=ok, display=display, width=width, height=height, stride=stride, depth=depth)


def input_ready(monitor):
    for name in ("front", "rear", "keys"):
        state = monitor.command("x-query-virtio-status", path="/machine/peripheral/" + name)
        if not state["started"] or state["broken"]:
            return False
    return True


def exercise_input(monitor):
    from input_virtio import touch
    for down in (True, False):
        for head in range(2):
            monitor.command("input-send-event", **touch(head, 16384, 16384, down)[0])
        key = dict(type="key", data=dict(down=down, key=dict(type="qcode", data="a")))
        monitor.command("input-send-event", events=[key])


def guest_io(monitor, sample, network, output):
    data = {name: sample.get("_madrid_qemu_io_"+name) for name in COUNTERS}
    expected = sum(1 << kind for kind in (4, 16, 18, 25)) | (2 if network else 0)
    scans = []
    for head, (width, height, color) in enumerate(((1208, 2624, "45ecd5"), (596, 976, "ffbb54"))):
        if (data["frames"] or 0) <= head:
            break
        target = output/f"xnu-dsi-{head+1}.ppm"
        monitor.command("screendump", filename=str(target.resolve()), device="madridgpu", head=head)
        fmt, size, limit, pixels = target.read_bytes().split(b"\n", 3)
        require(fmt == b"P6" and size == f"{width} {height}".encode() and limit == b"255", "XNU panel geometry")
        edge = bytes.fromhex("ffffff")
        colors = bytes.fromhex("0a1522"), bytes.fromhex(color)
        pattern = tuple(edge + b"".join(colors[(k+x//64)%2] for x in range(1, width-1)) + edge for k in (0, 1))
        lines = [edge*width] + [pattern[(y//64)%2] for y in range(1, height-1)] + [edge*width]
        scans.append(dict(width=width, height=height, rgb_sha256=sha256(pixels).hexdigest(),
                          matched=pixels == b"".join(lines)))
    data["scanouts"] = scans
    data["complete"] = (data["seen"] == 6+int(network) and data["ready"] == expected and not data["failed"]
                        and data["inputs"] == data["received"] == 7 and len(scans) == 2 and
                        all(row["matched"] for row in scans))
    return data

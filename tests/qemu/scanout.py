"""Drive both VirtIO GPU scanouts at once, verify every RGB byte before and after touch."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import input_virtio
from qmp import require

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/"tools"))
from verify_efi import CARDS, PANELS


def chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))


def frame(monitor, directory, head, name, phase, expected=None):
    width, height = PANELS[name]
    stem = f"{name.lower()}-{phase}"
    source = directory/(stem+".ppm")
    monitor.command("screendump", filename=source.name, device="madridgpu", head=head)
    header, size, maximum, pixels = source.read_bytes().split(b"\n", 3)
    require(header == b"P6" and size == f"{width} {height}".encode() and maximum == b"255" and
            len(pixels) == width*height*3, f"{name} {phase} geometry mismatch {size!r}")
    rows = b"".join(b"\0"+pixels[i:i+width*3] for i in range(0, len(pixels), width*3))
    digest = sha256(rows).hexdigest()
    if expected is None:
        require(digest == CARDS[name], f"{name} chart mismatch {digest}")
    else:
        require(pixels == expected, f"{name} touch readback mismatch {digest}")
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
    (directory/(stem+".png")).write_bytes(png + chunk(b"IDAT", zlib.compress(rows, 3)) + chunk(b"IEND", b""))
    source.unlink()
    return bytearray(pixels), digest


def run(output, qemu, elf, multitouch):
    panels, expected = {}, {}

    def capture(monitor):
        for head, (name, (width, height)) in enumerate(PANELS.items()):
            expected[name], initial = frame(monitor, output, head, name, "initial")
            panels[name] = dict(width=width, height=height, chart_sha256=initial, touches=0)

    def finish(monitor):
        for connector, x, y in input_virtio.points(multitouch):
            name = f"DSI-{connector}"
            w, h = PANELS[name]
            require(0 <= x < w and 0 <= y < h, f"unexpected {name} coordinates")
            panels[name]["touches"] += 1
            for row in range(max(0, y-5), min(h, y+6)):
                for column in range(max(0, x-5), min(w, x+6)):
                    offset = (row*w+column)*3
                    expected[name][offset:offset+3] = b"\xff\x38\x64"
        for head, name in enumerate(PANELS):
            _, digest = frame(monitor, output, head, name, "touch", expected[name])
            require(panels[name]["touches"] and panels[name]["chart_sha256"] != digest, "unchanged scanout")
            panels[name]["touched_sha256"] = digest

    report = input_virtio.run(output, qemu, elf, multitouch=multitouch, capture=capture, finish=finish)
    report.update(qemu=subprocess.check_output([qemu, "--version"], text=True).splitlines()[0],
                  elf_sha256=sha256(elf.read_bytes()).hexdigest(), panels=panels, multitouch=multitouch,
                  hardware_tested=False, xnu_executed=False, boot_passed=False)
    return report


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--output", type=Path, required=True)
    cli.add_argument("--tree", type=Path, default=HERE.parents[2]/"UniXNU")
    cli.add_argument("--qsh", type=Path, default=HERE.parents[2]/"QcomQshSensors")
    cli.add_argument("--qemu", default="qemu-system-aarch64")
    cli.add_argument("--elf", type=Path)
    cli.add_argument("--multitouch", action="store_true")
    args = cli.parse_args()
    destination = args.output.resolve()
    destination.mkdir(exist_ok=False, parents=True)
    qemu = shutil.which(args.qemu)
    require(qemu, "QEMU not found")
    elf = args.elf.resolve() if args.elf else input_virtio.build(destination, args.tree, args.qsh, scanout=True)
    report = run(destination, Path(qemu).resolve(), elf, args.multitouch)
    (destination/"scanout.json").write_text(json.dumps(report, indent=2, sort_keys=True)+"\n", encoding="utf8")
    print(report["qemu"], "DSI-1 and DSI-2 initial and touched frames match")


if __name__ == "__main__":
    main()

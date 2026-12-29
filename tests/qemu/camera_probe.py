"""Feed synthetic NV12 through Madrid camera probes and inactive VIDC tables at EL1."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import struct
import subprocess


HERE = Path(__file__).resolve().parent
DRIVERS = HERE.parents[1] / "drivers"
WIDTH = HEIGHT = 128
PTS = (0, 1001)
# Synthetic slot fixtures, independent of the linked wiring tables.
# Bus, slave, CSI PHY, lane map, EEPROM, MCLK, reset, select, variant, ID register, ID.
ROUTES = (
    (0x1984000, 0x10, 3, 0x0210, 0x51, 90, 112, 73, 97, 0x3107, 0xbf89),
    (0x0884000, 0x10, 4, 0x3210, 0x51, 93, 7, 65535, 97, 0x300b, 0x5144),
    (0x0880000, 0x36, 2, 0x3210, 0x50, 91, 3, 65535, 97, 0x300b, 0x5144),
    (0x1988000, 0x2d, 1, 0x0210, 0x54, 92, 114, 65535, 97, 0, 0x1b75),
)


def build(work, tree, qsh):
    smmu = tree / "kits/ArmSmmu4K"
    flags = ["--target=aarch64-none-elf", "-Oz", "-ffreestanding", "-fno-stack-protector",
             "-ffunction-sections", "-fdata-sections", "-mgeneral-regs-only", "-mstrict-align",
             "-Wall", "-Wextra", "-Werror", "-std=c11"]
    for include in (DRIVERS, tree / "drivers/NativeIOA2Audio/include", tree / "drivers/QcomGeniSpi", smmu, qsh):
        flags.extend(["-I", include])
    elf, objects = work / "camera_el1.elf", []
    for source in (HERE / "camera_el1.c", DRIVERS / "MadridCamera.c", DRIVERS / "MadridVideo.c",
                   smmu / "ArmSmmu4K.c"):
        obj = work / (source.stem + ".o")
        subprocess.run(["clang", *flags, "-c", source, "-o", obj], check=True)
        objects.append(obj)
    subprocess.run([shutil.which("ld.lld") or "ld.lld", "-flavor", "gnu", "--no-undefined",
                    "--gc-sections", "-Ttext=0x40200000", "-e", "_start", "-o", elf, *objects], check=True)
    return elf


def planes(slot, frame):
    """Move one luma pattern and two independent chroma ramps between frames."""
    luma = bytes((x*3 + y*5 + 23*slot + 17*frame + (x ^ y)) & 255
                 for y in range(HEIGHT) for x in range(WIDTH))
    u = bytes((2*x + y + 11*slot + 31*frame) & 255 for y in range(HEIGHT//2) for x in range(WIDTH//2))
    v = bytes((255 - 3*y + x + 29*slot - 13*frame) & 255 for y in range(HEIGHT//2) for x in range(WIDTH//2))
    return luma, u, v


def nv12(y, u, v):
    chroma = bytearray(len(u) + len(v))
    chroma[0::2], chroma[1::2] = u, v
    return y + chroma


def smaller(plane, width):
    # Planar CPU reference, independent of the guest's NV12 addressing.
    lines = [plane[i:i+width] for i in range(0, len(plane), width)]
    return bytes((sum(top[x:x+2]) + sum(bottom[x:x+2]) + 2) // 4
                 for top, bottom in zip(lines[0::2], lines[1::2]) for x in range(0, width, 2))


def fixture():
    # AVC encode is the job *admission* mode only. No stream is encoded.
    data = bytearray(struct.pack("<4s6I", b"MC01", 5, WIDTH, HEIGHT, 30000, 1001, 1000000))
    expected = []
    for slot, route in enumerate(ROUTES):
        generation = 41 + slot
        data.extend(struct.pack("<3I10H", slot, generation, *route))
        for index, pts in enumerate(PTS):
            y, u, v = planes(slot, index)
            data.extend(struct.pack("<I", pts) + nv12(y, u, v))
            preview = nv12(smaller(y, WIDTH), smaller(u, WIDTH//2), smaller(v, WIDTH//2))
            expected.append((struct.pack("<4I", slot, route[-1], generation, pts), preview))
    return data, expected


def devices():
    return ["-fw_cfg", "name=opt/madrid/camera,file=camera-input.bin"]


def verify(result, expected):
    if result[-8:-4] == b"FAIL":
        raise ValueError(f"Camera guest failed at camera_el1.c line {int.from_bytes(result[-4:], 'little')}")
    received = bytearray()
    offset = 0
    for index, (header, preview) in enumerate(expected):
        if result[offset:offset+len(header)] != header:
            raise ValueError(f"Wrong camera identity or timestamp at frame {index}")
        offset += len(header)
        sample = result[offset:offset+len(preview)]
        if sample != preview:
            raise ValueError(f"Wrong NV12 samples at frame {index}")
        received.extend(sample)
        offset += len(preview)
    if result[offset:] != struct.pack("<4sI", b"PASS", 0):
        raise ValueError("Incomplete camera frame sequence")
    return received


def run(work, qemu, elf):
    data, expected = fixture()
    (work / "camera-input.bin").write_bytes(data)
    cmd = [qemu, "-M", "virt,virtualization=off,secure=off,gic-version=3",
           "-cpu", "cortex-a710", "-smp", "1", "-m", "256", "-accel", "tcg,thread=single",
           "-nodefaults", "-display", "none", "-monitor", "none", "-nic", "none",
           "-serial", "file:camera-return.bin", "-no-reboot", "-kernel", elf.resolve(), *devices()]
    subprocess.run(cmd, cwd=work, stdin=subprocess.DEVNULL, check=True, timeout=20)
    received = verify((work / "camera-return.bin").read_bytes(), expected)
    (work / "camera-preview.nv12").write_bytes(received)
    return dict(synthetic_input=True, input_format="NV12", input_size=[WIDTH, HEIGHT],
                preview_size=[WIDTH//2, HEIGHT//2], frames=len(expected), pts_per_slot=list(PTS),
                pts_timescale=30000, slots=list(range(len(ROUTES))), sensor_ids=[r[-1] for r in ROUTES],
                rejected_sensor_ids=len(ROUTES), rejected_stale_generations=len(ROUTES),
                inactive_vidc_contexts_per_slot=3, software_preview="2x2 component average",
                matched_preview_bytes=len(received), preview_sha256=sha256(received).hexdigest(),
                input_sha256=sha256(data).hexdigest(), sensor_capture=False,
                codec_executed=False, smmu_activated=False)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--tree", type=Path, default=HERE.parents[2] / "UniXNU")
    cli.add_argument("--qsh", type=Path, default=HERE.parents[2] / "QcomQshSensors")
    cli.add_argument("--qemu", default="qemu-system-aarch64")
    cli.add_argument("--elf", type=Path, help="Use a previously built camera_el1.elf")
    cli.add_argument("--output", type=Path, required=True, help="New report directory")
    args = cli.parse_args()
    qemu = shutil.which(args.qemu)
    if not qemu:
        cli.error("AArch64 QEMU not found")
    work = args.output.resolve()
    work.mkdir(parents=True, exist_ok=False)
    elf = args.elf.resolve() if args.elf else build(work, args.tree, args.qsh)
    report = run(work, Path(qemu).resolve(), elf)
    report.update(qemu=subprocess.check_output([qemu, "--version"], text=True).splitlines()[0],
                  elf_sha256=sha256(elf.read_bytes()).hexdigest(), devices=devices(), camera_passed=True,
                  hardware_tested=False, xnu_executed=False, boot_passed=False)
    (work / "camera.json").write_text(json.dumps(report, indent=2, sort_keys=True)+"\n", encoding="utf8")
    print(report["qemu"], "synthetic NV12 preview bytes verified", report["matched_preview_bytes"])


if __name__ == "__main__":
    main()

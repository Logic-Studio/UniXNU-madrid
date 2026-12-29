"""Run the Madrid peripheral guests without host disks or restore media. Each test owns a separate QEMU instance."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
# (name, script, report, ELF output, uses board sources, options)
CASES = (
    ("endpoint", "endpoint_probe", "endpoint", "endpoint_el1.elf", False, ()),
    ("smp", "smp_probe", "smp", "smp_probe.elf", False, ()),
    ("power", "power_probe", "power", "power_el1.elf", False, ()),
    ("usb", "usb_probe", "usb", "usb_el1.elf", False, ()),
    ("clock_rng", "clock_rng_probe", "clock_rng", "clock_rng.elf", False, ()),
    ("touch", "scanout", "scanout", "input.elf", True, ("--multitouch",)),
    ("tablet", "scanout", "scanout", "input.elf", True, ()),
    ("sound", "sound_probe", "sound", "sound_el1.elf", True, ()),
    ("haptic", "haptic_probe", "haptic", "haptic_el1.elf", True, ()),
    ("modem", "modem_probe", "modem", "modem_el1.elf", True, ()),
    ("net", "net_probe", "net", "net_el1.elf", False, ()),
    ("camera", "camera_probe", "camera", "camera_el1.elf", True, ()),
    ("sensor", "sensor_probe", "sensor", "sensor_el1.elf", True, ()),
)
UFS = ("ufs", "ufs_probe", "ufs_probe", "ufs.elf", False, ())
SDL = ("sdl", "input_live", "live", "input.elf", False, ("--smoke",))


def run(args):
    root = args.output.resolve()
    root.mkdir(exist_ok=False, parents=True)
    images = args.prebuilt.resolve(strict=True) if args.prebuilt else root/"guests"
    if not args.prebuilt:
        images.mkdir()
    cases = CASES + ((UFS,) if args.ufs else ()) + ((SDL,) if args.sdl else ())
    version = subprocess.check_output([args.qemu, "--version"], timeout=10, text=True).splitlines()[0]
    result = dict(qemu=version, hardware_tested=False, boot_passed=False, xnu_executed=False,
                  passed=False, guests={}, cases={})
    for label, script, report, name, board, opts in cases:
        output, elf = root/label, images/name
        print(f"[{label}] {script}.py", flush=True)
        cmd = [sys.executable, "-B", HERE/(script+".py"), "--output", output, "--qemu", args.qemu, *opts]
        if args.prebuilt or elf.exists():
            cmd += ["--elf", elf.resolve(strict=True)]
        elif board:
            cmd += ["--tree", args.tree.resolve(), "--qsh", args.qsh.resolve()]
        build = not args.prebuilt and not elf.exists()
        subprocess.run(cmd, check=True, timeout=150)
        if build:
            shutil.copyfile(output/name, elf)
        digest = sha256(elf.read_bytes()).hexdigest()
        data = json.loads((output/(report+".json")).read_bytes())
        if data["elf_sha256"] != digest or data["qemu"] != version or data.get("xnu_executed") is not False:
            raise RuntimeError(f"inconsistent {label} guest report")
        result["guests"][name] = digest
        result["cases"][label] = data
        result["passed"] = len(result["cases"]) == len(cases)
        (root/"hardware.json").write_text(json.dumps(result, indent=2, sort_keys=True)+"\n", encoding="utf8")
    import hardware_report
    hardware_report.write(root, result, cases)
    print(f"{len(cases)} Madrid virtual hardware tests passed in separate ARM64 guests. No iOS boot attempted.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--prebuilt", type=Path, help="Use the guests/ output from a previous build")
    parser.add_argument("--tree", type=Path, default=HERE.parents[2]/"UniXNU")
    parser.add_argument("--qsh", type=Path, default=HERE.parents[2]/"QcomQshSensors")
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--ufs", action="store_true", help="Add synthetic UFS read and GPT checks (8.2 only tests rejection)")
    parser.add_argument("--sdl", action="store_true", help="Also run the interactive SDL path with a dummy driver")
    options = parser.parse_args()
    found = shutil.which(options.qemu)
    if not found:
        parser.error("AArch64 QEMU not found")
    options.qemu = str(Path(found).resolve())
    run(options)

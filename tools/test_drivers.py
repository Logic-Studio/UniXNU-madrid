"""Execute the portable Madrid driver tests on Windows, Linux or macOS."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

from build_drivers import DEVICE, inputs, toolchain


def run(tree, qsh, out):
    toolchain(qsh)
    include, sources = inputs(tree, qsh)
    sources.extend([tree / "drivers/NativeIOA2Audio/src/NativeIOA2Core.c", DEVICE / "tests/drivers.cpp",
                    DEVICE / "tests/sensors.cpp"])
    win = sys.platform == "win32"
    flags = ["--target=x86_64-pc-windows-msvc", "-ffreestanding", "-fno-stack-protector"] if win else [
        "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]
    objects = []
    for source in sources:
        obj = out / (source.stem + ".o")
        dialect = ["-std=c++17", "-fno-exceptions", "-fno-rtti"] if source.suffix == ".cpp" else ["-std=c11"]
        subprocess.run(["clang", "-O2", *flags, *dialect, "-Wall", "-Wextra", "-Werror",
                        *[f"-I{p}" for p in include], "-c", source, "-o", obj], check=True)
        objects.append(obj)
    if win:
        library = out / "drivers.dll"
        subprocess.run(["ld.lld.exe", "-flavor", "link", "/dll", "/noentry", "/nodefaultlib",
                        "/export:madrid_test", f"/out:{library}", *objects], check=True)
        # Load in a child so the DLL is always released before cleaning the test directory.
        result = int(subprocess.check_output([sys.executable, "-c",
                     "import sys,ctypes; print(ctypes.CDLL(sys.argv[1]).madrid_test())", library]))
    else:
        exe = out / "drivers"
        subprocess.run(["clang++", *flags, *objects, "-o", exe], check=True)
        result = subprocess.run([exe]).returncode
    if result:
        raise SystemExit(f"driver test failed (tests/drivers.cpp line or process status {result})")
    print("Madrid host tests passed: IOKit matching, DSI, SPI, Goodix, CCI, IOAudio2, QSH service and 4 KiB SMMU")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tree", type=Path, default=DEVICE.parent / "UniXNU")
    parser.add_argument("--qsh", type=Path, default=DEVICE.parent / "QcomQshSensors")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        run(args.tree.resolve(), args.qsh.resolve(), Path(temp))

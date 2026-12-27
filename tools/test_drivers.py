"""Execute the portable Madrid driver tests on Windows, Linux or macOS."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

from build_drivers import DEVICE, inputs, toolchain


def no_monitor_source(out):
    # Compile the actual error-only implementation. A monitored configuration
    # must be rejected at preprocessing even if NO_MONITOR was left defined.
    patch = (DEVICE / "patches/xnu/madrid-no-monitor.patch").read_text("utf8")
    block = patch.split("+#include <pexpert/arm64/board_config.h>\n", 1)[1]
    code = "\n".join(line[1:] for line in block.splitlines() if line.startswith("+"))
    for monitor in ("", "CONFIG_SPTM", "XNU_MONITOR", "PMAP_CS"):
        options = ["-DNO_MONITOR=1", "-D" + monitor + "=1"] if monitor else []
        result = subprocess.run(["clang", "-x", "c", "-E", *options, "-"], input=code, text=True, capture_output=True)
        if not result.returncode or "Madrid requires a real Image4 V2 provider" not in result.stderr:
            raise ValueError("monitor guard accepted " + (monitor or "unknown configuration"))
    source = out / "unsupported.c"
    source.write_text("#include <stddef.h>\n#define NO_MONITOR 1\n"
                      "#ifndef __unused\n#define __unused __attribute__((unused))\n#endif\n" + code + "\n"
                      + (DEVICE / "tests/no_monitor.c").read_text("utf8"), encoding="utf8")
    return source


def compile_tests(tree, qsh, out, flags):
    toolchain(qsh)
    include, sources = inputs(tree, qsh)
    sources.extend([tree / "drivers/NativeIOA2Audio/src/NativeIOA2Core.c", DEVICE / "tests/drivers.cpp",
                    DEVICE / "tests/sensors.cpp", DEVICE / "tests/touch.cpp",
                    DEVICE / "tests/scanout.cpp", DEVICE / "tests/remote.cpp", no_monitor_source(out)])
    objects = []
    for source in sources:
        obj = out / (source.stem + ".o")
        dialect = ["-std=c++17", "-fno-exceptions", "-fno-rtti"] if source.suffix == ".cpp" else ["-std=c11"]
        subprocess.run(["clang", "-O2", *flags, *dialect, "-Wall", "-Wextra", "-Werror",
                        *[f"-I{p}" for p in include], "-c", source, "-o", obj], check=True)
        objects.append(obj)
    return objects


def run(tree, qsh, out):
    win = sys.platform == "win32"
    flags = ["--target=x86_64-pc-windows-msvc", "-ffreestanding", "-fno-stack-protector"] if win else [
        "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]
    objects = compile_tests(tree, qsh, out, flags)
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
        raise SystemExit(f"Madrid driver test failed with result {result}")
    print("Madrid host tests passed for IOKit, DSI, SPI, Goodix, I2C, IOAudio2, QSH, SMP2P, 4 KiB SMMU and monitor errors")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tree", type=Path, default=DEVICE.parent / "UniXNU")
    parser.add_argument("--qsh", type=Path, default=DEVICE.parent / "QcomQshSensors")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        run(args.tree.resolve(), args.qsh.resolve(), Path(temp))

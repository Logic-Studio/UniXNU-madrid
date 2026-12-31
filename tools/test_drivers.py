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


def pei_test(out, flags):
    from stage_ramdisk import stage
    include = out / "pei"
    stage(include)
    (include / "Library").mkdir()
    # Only this translation unit receives test doubles for PI services.
    for name in ("PiPei.h", "Library/BaseLib.h", "Library/HobLib.h", "Library/BaseMemoryLib.h"):
        (include / name).touch()
    obj = out / "pei.o"
    subprocess.run(["clang", "-O2", *flags, "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{include}",
                    "-c", DEVICE / "tests/pei.c", "-o", obj], check=True)
    return obj


def compile_tests(tree, qsh, out, flags):
    from storage_fixture import root_oracle
    (out / "MadridRootTest.inc").write_text(root_oracle(), encoding="ascii")
    toolchain(qsh)
    include, sources = inputs(tree, qsh)
    sources.extend([tree / "drivers/NativeIOA2Audio/src/NativeIOA2Core.c", DEVICE / "tests/drivers.cpp",
                    DEVICE / "tests/sensors.cpp", DEVICE / "tests/touch.cpp", DEVICE / "tests/pcm.cpp",
                    DEVICE / "tests/haptic.cpp", DEVICE / "tests/adreno.cpp", DEVICE / "tests/camera.cpp",
                    DEVICE / "tests/video.cpp", DEVICE / "tests/glink.cpp",
                    DEVICE / "tests/scanout.cpp", DEVICE / "tests/metal.cpp",
                    DEVICE / "tests/remote.cpp", DEVICE / "tests/storage.cpp", DEVICE / "tests/ufs.cpp",
                    DEVICE / "tests/handoff.c", DEVICE / "tests/overlay.cpp",
                    no_monitor_source(out)])
    objects = []
    for source in sources:
        obj = out / (source.stem + ".o")
        dialect = ["-std=c++17", "-fno-exceptions", "-fno-rtti"] if source.suffix == ".cpp" else ["-std=c11"]
        if "-ffreestanding" in flags and source.name in ("MadridMetal.cpp", "metal.cpp"):
            dialect.append(f"-I{DEVICE / 'drivers/freestanding'}")
        if source.name in ("storage.cpp", "overlay.cpp"):
            stubs = out / "storage-test"
            for name in ("storage/IOBlockStorageDevice.h", "IOLocks.h", "IOLib.h", "IOKitKeys.h"):
                header = stubs / "IOKit" / name
                header.parent.mkdir(exist_ok=True, parents=True)
                header.touch()
            dialect.extend([f"-I{out}", f"-I{stubs}"])
        if source.name == "touch.cpp":
            # Only this test translation unit can see the mock IOKit headers.
            scratch = out / "hid-test"
            for name in ("IOKit/hid/IOHIDDevice.h", "IOKit/IOBufferMemoryDescriptor.h",
                         "libkern/c++/OSNumber.h", "libkern/c++/OSString.h"):
                header = scratch / name
                header.parent.mkdir(exist_ok=True, parents=True)
                header.touch()
            dialect.append(f"-I{scratch}")
        subprocess.run(["clang", "-O2", *flags, *dialect, "-Wall", "-Wextra", "-Werror",
                        *[f"-I{p}" for p in include], "-c", source, "-o", obj], check=True)
        objects.append(obj)
    return objects


def run(tree, qsh, out, *, hid=False):
    win = sys.platform == "win32"
    flags = ["--target=x86_64-pc-windows-msvc", "-ffreestanding", "-fno-stack-protector"] if win else [
        "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]
    objects = compile_tests(tree, qsh, out, flags)
    objects.append(pei_test(out, flags))
    if win:
        library = out / "drivers.dll"
        subprocess.run(["ld.lld.exe", "-flavor", "link", "/dll", "/noentry", "/nodefaultlib",
                        "/export:madrid_test", "/export:madrid_hid_fixture", "/export:madrid_verify_storage",
                        "/export:madrid_test_hid_trace", "/export:madrid_root_decode", "/export:madrid_root_read",
                        "/export:madrid_userdata_page", "/export:madrid_file_open", "/export:madrid_scsi_read",
                        "/export:madrid_root_blocks", "/export:madrid_data_owned",
                        "/export:madrid_sensor_fixture", f"/out:{library}", *objects],
                       check=True)
        # Load in a child so the DLL is always released before cleaning the test directory.
        command = [sys.executable, "-c", """
import ctypes, sys
driver = ctypes.CDLL(sys.argv[1])
rc = driver.madrid_test()
if rc:
    sys.exit(f"Madrid driver test failed at {rc}")
if len(sys.argv) > 2:
    trace = ctypes.c_void_p()
    driver.madrid_test_hid_trace.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
    driver.madrid_test_hid_trace.restype = ctypes.c_size_t
    size = driver.madrid_test_hid_trace(ctypes.byref(trace))
    if not trace.value or not 0 < size <= 512:
        sys.exit("invalid HID trace size")
    sys.stdout.buffer.write(ctypes.string_at(trace.value, size))
    data = ctypes.create_string_buffer(1024)
    for fixture, ids in ((driver.madrid_hid_fixture, (1, 2)), (driver.madrid_sensor_fixture, range(5))):
        fixture.argtypes = [ctypes.c_uint, ctypes.c_void_p, ctypes.c_size_t]
        fixture.restype = ctypes.c_size_t
        for index in ids:
            n = fixture(index, data, len(data))
            if not 0 < n <= len(data):
                sys.exit("invalid fixture size")
            sys.stdout.buffer.write(data.raw[:n])
""", library]
    else:
        exe = out / "drivers"
        subprocess.run(["clang++", *flags, *objects, "-o", exe], check=True)
        command = [exe]
        library = out / "storage.so"
        subprocess.run(["clang", "-std=c11", "-O2", "-fPIC",
                        "-dynamiclib" if sys.platform == "darwin" else "-shared",
                        DEVICE / "drivers/MadridStorage.c", "-o", library], check=True)
    for name in ("verify_storage.py", "verify_ownership.py"):
        subprocess.run([sys.executable, DEVICE / "tools" / name, library], check=True)
    if hid:
        from verify_hid import verify
        verify(subprocess.check_output([*command, "--hid"]))
    else:
        subprocess.run(command, check=True)
    print("Madrid host tests passed for PEI, IOKit, GPT, 16 KiB UFS reads, DSI, SPI, Goodix IRQ, HID lifecycle, I2C, "
          "IOAudio2, Awinic envelopes, three-channel PCM, AudioReach GPR, QSH, QRTR, SMP2P, "
          "GLINK SMEM, Adreno 850 v2, GMU, camera ID reads, shared rails, VIDC, 4 KiB SMMU and monitor errors")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tree", type=Path, default=DEVICE.parent / "UniXNU")
    parser.add_argument("--qsh", type=Path, default=DEVICE.parent / "QcomQshSensors")
    parser.add_argument("--hid", action="store_true", help="Also parse live driver output with hid-tools")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        run(args.tree.resolve(), args.qsh.resolve(), Path(temp), hid=args.hid)

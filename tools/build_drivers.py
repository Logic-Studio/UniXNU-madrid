"""Build the Madrid archive using UniXNU's component checkouts or a standalone cross-compiler."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tomllib

from wiring import DEVICE, require

ABI = "ios27-24A446-v57ap"
TRIPLE = "arm64e-apple-ios27.0"


def inputs(tree, qsh):
    audio = tree / "drivers/NativeIOA2Audio"
    spi = tree / "drivers/QcomGeniSpi"
    smmu = tree / "kits/ArmSmmu4K"
    # Only the portable descriptor ABI. Importing the complete NativeMetal component
    # currently pulls the SM8550/Adreno 740 hardware provider into the target tree.
    metal = DEVICE.parent / "UniXNU/drivers/NativeMetal"
    if not (metal / ".git").exists():
        metal = tree / "drivers/NativeMetal"
    require(identity(metal) == "100be55dc19f8387753a0dee00e3eee9fc9fedf5", "NativeMetal schema")
    include = [DEVICE / "drivers", audio / "include", spi, smmu, tree / "drivers/GopFramebuffer", qsh,
               metal / "schema/include"]
    sources = [DEVICE / "drivers/Madrid.c", DEVICE / "drivers/MadridGoodix.c", DEVICE / "drivers/MadridPlatform.c",
                 DEVICE / "drivers/MadridDisplay.cpp", DEVICE / "drivers/MadridMetal.cpp",
                 DEVICE / "drivers/MadridSensors.c",
               DEVICE / "drivers/MadridStorage.c", DEVICE / "drivers/MadridUfs.c",
               DEVICE / "drivers/MadridAdreno.c", DEVICE / "drivers/MadridCamera.c",
               DEVICE / "drivers/MadridVideo.c",
               DEVICE / "drivers/MadridAudio.c", DEVICE / "drivers/MadridPcm.c", DEVICE / "drivers/MadridHaptic.c",
               DEVICE / "drivers/MadridTouch.c", DEVICE / "drivers/MadridHid.c",
               DEVICE / "drivers/MadridRemote.c", DEVICE / "drivers/MadridGlink.c",
               DEVICE / "drivers/MadridGlinkTx.c", DEVICE / "drivers/MadridQrtr.c",
               DEVICE / "drivers/MadridSensorHid.c",
               spi / "GeniSpi.c", smmu / "ArmSmmu4K.c", qsh / "SensorsPb.c", qsh / "SensorsSsc.c",
               qsh / "SensorsCore.c", qsh / "SensorsFixed.c", qsh / "SensorsOrient.c", qsh / "SensorsCompass.c",
               qsh / "SensorsHid.c"]
    return include, sources


def identity(path):
    return subprocess.check_output(["git", "-C", path, "rev-parse", "HEAD"], text=True).strip()


def toolchain(qsh):
    locked = tomllib.loads((DEVICE / "unixnu.lock").read_text("utf8"))["source"]
    require(identity(qsh) == locked["QcomQshSensors"]["commit"], "QSH version")
    tools = os.environ.get("UNIXNU_KERNEL_TOOLS")
    if tools:
        return Path(tools) / "clang", Path(tools) / "ar"
    if sys.platform == "darwin":
        return tuple(subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--find", name],
                                             text=True).strip() for name in ("clang", "ar"))
    return "clang", "llvm-ar"


def check_object(path):
    return check_object_data(path.name, path.read_bytes())


def check_object_data(name, raw):
    require(len(raw) >= 32, f"{name} Mach-O header")
    magic, cpu, subtype, kind, count, nbytes = struct.unpack_from("<6I", raw)
    require((magic, cpu, subtype & 0xffffff, kind) == (0xfeedfacf, 0x100000c, 2, 1),
            f"{name} arm64e")
    offset, target = 32, None
    require(32 + nbytes <= len(raw), "truncated Mach-O commands")
    for _ in range(count):
        require(offset + 8 <= 32 + nbytes, "truncated Mach-O command header")
        cmd, length = struct.unpack_from("<II", raw, offset)
        require(8 <= length <= 32 + nbytes - offset, "Mach-O command size")
        if cmd == 0x32:
            require(target is None and length >= 24, "ambiguous deployment")
            target = struct.unpack_from("<II", raw, offset + 8)
        offset += length
    require(offset == 32 + nbytes and target == (2, 27 << 16), f"{name} iOS 27 deployment")
    return sha256(raw).hexdigest()


def service_command(record, tree, destination, source=DEVICE / "drivers/MadridBoard.cpp"):
    """Compile IOKit against the same generated headers and target as the XNU platform expert."""
    args = iter(record["arguments"])
    command = []
    sources = outputs = 0
    for arg in args:
        if arg == record["file"]:
            sources += 1
            command.append(str(source))
        elif arg == "-o":
            next(args)
            outputs += 1
            command += ["-o", str(destination)]
        elif arg in ("-MF", "-MT", "-MQ", "-MJ"):
            next(args)
        elif arg in ("-MD", "-MMD", "-MP"):
            continue
        elif arg == "-Xclang":
            option = next(args)
            if not option.startswith("-W"):
                command += [arg, option]
        elif not arg.startswith(("-W", "-O")):
            command.append(arg)
    require(sources == outputs == 1 and "-c" in command, "XNU platform compile recipe")
    return [*command, "-Oz", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-c99-designator",
            "-Wno-reorder-init-list", "-Wno-deprecated-enum-enum-conversion", "-Wno-unnecessary-virtual-specifier",
            "-I", str(tree / ".cache/xnu-work/osfmk")]


def build(tree, qsh, out, standalone):
    if not standalone:
        require(os.environ.get("UNIXNU_XNU_ARCH") == "arm64e" and os.environ.get("UNIXNU_IOS_VERSION") == "27.0"
                and os.environ.get("XNU_ARM64_16K_PAGES") == "1"
                and os.environ.get("XNU_NATIVE_CS_HASH_CACHE") == "0", "XNU environment")
        audio_dir = tree / "build/native-ioa2-audio"
        audio = json.loads((audio_dir / "manifest.json").read_bytes())
        require(audio["abi"] == ABI and audio["triple"] == TRIPLE, "IOAudio2 binding")
        for name in ("libNativeIOA2Audio.a", "NativeIOA2Audio.late.o"):
            require(sha256((audio_dir / name).read_bytes()).hexdigest() == audio["outputs"][name], name)
    compiler, ar = toolchain(qsh)
    out.mkdir(parents=True, exist_ok=True)
    include, sources = inputs(tree, qsh)
    options = ["-target", TRIPLE, "-Oz", "-mkernel", "-DMADRID_KERNEL=1", "-ffreestanding", "-mgeneral-regs-only",
               "-Wall", "-Wextra", "-Werror", "-fno-common", *[f"-I{x}" for x in include]]
    built = []
    summary = {"triple": TRIPLE, "abi": ABI, "standalone": standalone, "objects": {}}
    if standalone:
        # Compile the same portable IOAudio2 objects, without claiming an IOKit build.
        component = tree / "drivers/NativeIOA2Audio"
        sources.extend([component / "src/NativeIOA2Core.c", component / "abi" / ABI / "IOAudio2Bindings.S"])
    for source in sources:
        obj = out / (source.stem + ".o")
        if source.suffix == ".cpp":
            flags = ["-std=c++17", "-fno-exceptions", "-fno-rtti", "-fapple-kext"]
        else:
            flags = ["-std=c11"]
        command = [*options, *flags] if source.suffix != ".S" else ["-target", TRIPLE]
        if source.name == "MadridMetal.cpp":
            command.extend(["-I", str(DEVICE / "drivers/freestanding")])
        subprocess.run([compiler, *command, "-c", source, "-o", obj], check=True)
        summary["objects"][obj.name] = check_object(obj)
        built.append(obj)
    if not standalone:
        recipe = tree / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json"
        record = json.loads(recipe.read_text("utf8").strip().rstrip(","))
        obj = out / "MadridBoard.o"
        subprocess.run(service_command(record, tree, obj), cwd=record["directory"], check=True)
        summary["objects"][obj.name] = check_object(obj)
        built.append(obj)
    library = out / ("libMadridPortable.a" if standalone else "libMadrid.a")
    # Always create a new archive so removed object files cannot survive an incremental build.
    pending = out / (library.name + ".new")
    pending.unlink(missing_ok=True)
    subprocess.run([ar, "rcs", pending, *built], check=True, env={**os.environ, "ZERO_AR_DATE": "1"})
    pending.replace(library)
    summary["sha256"] = sha256(library.read_bytes()).hexdigest()
    (out / "objects.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf8")
    print(f"{library.name}: {len(built)} arm64e objects, {library.stat().st_size} bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--standalone", action="store_true")
    parser.add_argument("--tree", type=Path, default=Path.cwd())
    parser.add_argument("--qsh", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    top = args.tree.resolve()
    sensor_source = DEVICE.parent / "QcomQshSensors" if args.standalone else top / "refer/QcomQshSensors"
    build(top, (args.qsh or sensor_source).resolve(),
          (args.out or top / "build/madrid").resolve(), args.standalone)

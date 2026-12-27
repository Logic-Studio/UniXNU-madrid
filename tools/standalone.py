"""Make a separate DEVELOPMENT link for QEMU using UniXNU's arm64e standalone mode."""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from check_board import DEVICE, PROFILE, UPSTREAM
from verify_kernel import audit
from wiring import require

sys.path.insert(0, str(UPSTREAM / "scripts"))
sys.path.insert(0, str(UPSTREAM / "kits/XnuPrelink"))
from unixnu import cli, feeds, kernel
from unixnu.config import Context


def layout(data, standalone):
    from kc_image import Image
    image = Image(data)
    starts, = [s for s in image.sections if (s["segment"], s["name"]) == ("__TEXT", "__thread_starts")]
    chained = [off for command, off, _ in image.commands if command == 0x80000034]
    require(image.kind == 2 and not image.entries and image.base == 0xfffffff007004000,
            "source-built Madrid executable")
    if standalone:
        require(not chained and starts["size"] >= 8 and starts["size"] % 4 == 0,
                "standalone XNU requires ld-classic thread starts")
        offset = image.offset(starts["va"])
        require(offset + starts["size"] <= len(data), "truncated thread starts")
    else:
        require(len(chained) == 1 and starts["size"] == 0, "fileset input must retain chained fixups")
    return starts["size"]


def verified_input(directory, production=None):
    from kc_image import Image
    path = directory / "madrid.qemu.macho"
    require(path.is_file() and not path.is_symlink(), "standalone XNU required")
    data = path.read_bytes()
    size = layout(data, True)
    info = json.loads((directory / "standalone.json").read_bytes())
    require(info["thread_starts_bytes"] == size and info["kernelcache_kexts_added"] is False and
            info["hardware_tested"] is False and info["runtime_qualified"] is False and
            all(info[k] == v for k, v in audit(path).items()), "standalone XNU evidence")
    require(len(info["fileset_input_sha256"]) == 64, "production digest")
    if production:
        native = (production / "madrid.development.macho").read_bytes()
        layout(native, False)
        require(sha256(native).hexdigest() == info["fileset_input_sha256"] and
                json.loads((production / "standalone.json").read_bytes()) == info,
                "standalone does not match this XNU build")
    return Image(data), info


def main():
    require(sys.platform == "darwin", "standalone link requires Xcode")
    ctx = Context(cli.parser().parse_args(["status", "-D", str(DEVICE)]))
    require(ctx.board["os"]["name"] == PROFILE and ctx.config_name == "madrid_defconfig", "active Madrid config")
    env = {**os.environ, **kernel.xnu_env(ctx), **kernel.version_env(feeds.resolve(ctx), ctx)}
    require(env["XNU_KERNEL_CHAINED_FIXUPS"] == env["XNU_ARM64_16K_PAGES"] == "1"
            and env["XNU_NATIVE_CS_HASH_CACHE"] == "0" and env["UNIXNU_XNU_ARCH"] == "arm64e"
            and env["UNIXNU_IOS_VERSION"] == "27.0", "production link configuration")
    patch_list = ctx.work / "xnu-patches.list"
    obj = ctx.tree / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    require((obj / ".page-size-mode").read_text().strip() == "1" and patch_list.is_file()
            and (obj / "link.filelist").is_file(), "complete 16 KiB development build required")
    linker = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--find", "ld-classic"], text=True).strip()
    require(Path(linker).is_file(), "install an Xcode with ld-classic")
    print("QEMU standalone linker", linker, flush=True)
    out = DEVICE / "out"
    production = out / "madrid.development.macho"
    generated = obj / "mach.development.bcm2837.unstripped"
    original = production.read_bytes()
    require(generated.is_file() and not generated.is_symlink() and generated.read_bytes() == original,
            "expected unchanged generated XNU and staged copy")
    layout(original, False)
    env.update(XNU_KERNEL_CHAINED_FIXUPS="0", ZERO_AR_DATE="1", JOBS=str(ctx.jobs),
               UNIXNU_PATCH_LIST=str(patch_list), UNIXNU_GENERATED_DIR=str(ctx.tree / "build/generated"))
    # The final make target does not track a change of linker flags. Retain it
    # on the same volume, force only this target to relink and always restore it.
    with tempfile.TemporaryDirectory(prefix="madrid-native-", dir=obj) as private:
        saved = Path(private) / generated.name
        generated.rename(saved)
        try:
            with (ctx.logs / "kernel-standalone.log").open("wb") as log:
                subprocess.run(["bash", "scripts/build-xnu-4k-baseline.sh"], cwd=ctx.tree, env=env,
                               check=True, stdout=log, stderr=subprocess.STDOUT)
            info = audit(generated)
            info["thread_starts_bytes"] = layout(generated.read_bytes(), True)
            info["file"] = "madrid.qemu.macho"
            info["fileset_input_sha256"] = sha256(original).hexdigest()
            info["kernelcache_kexts_added"] = False
            info["hardware_tested"] = False
            info["runtime_qualified"] = False
            shutil.copyfile(generated, out / info["file"])
        finally:
            saved.replace(generated)
    require(generated.read_bytes() == production.read_bytes() == original, "production kernel changed")
    (out / "standalone.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf8")
    print("QEMU-only MH_EXECUTE", info["sha256"], info["thread_starts_bytes"], "bytes of thread starts")


if __name__ == "__main__":
    main()

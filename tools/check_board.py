"""Resolve Madrid through the pinned upstream CLI and inspect its actual XNU inputs."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
from types import SimpleNamespace

from wiring import DEVICE, compile_tree, header, read_tree, require

UPSTREAM = DEVICE.parent / "UniXNU"
SOC = DEVICE.parent / "UniXNU-sm8975-common"
PROFILE = "ios-27.0.1-24A446-v57ap"
CONFIG = "madrid_defconfig"


def resolved(upstream, soc, work):
    def call(*args):
        cmd = [sys.executable, upstream / "unixnu", *args, "-D", DEVICE, "--out", work,
               "--local-module", f"soc:sm8975={soc}"]
        result = subprocess.run(cmd, cwd=upstream, capture_output=True, text=True, encoding="utf8")
        if result.returncode:
            raise RuntimeError(result.stdout + result.stderr)
        return result.stdout

    call("defconfig", CONFIG)
    state = json.loads(call("status", "--json"))
    board = state["board"]
    sys.path.insert(0, str(upstream / "scripts"))
    from unixnu.config import active_page_size, parse_config
    from unixnu.kernel import archive_plan, xnu_env
    actual = parse_config(Path(state["config_path"]).read_text("utf8"))
    selected = board["components"]["include"]
    catalog = tomllib.loads((upstream / "components.toml").read_text("utf8"))["component"]
    specs = [component for component in catalog if component["id"] in selected]
    ctx = SimpleNamespace(board=board, config_name=CONFIG, config=actual, need_config=lambda: actual,
                          device=DEVICE, tree=work / "tree", schema_version=state["schema_version"],
                          component_specs=specs)
    env = xnu_env(ctx)
    require(state["configured"] and board["board"]["name"] == "madrid" and board["board"]["soc"] == "SM8975"
            and board["os"]["name"] == PROFILE and board["os"]["arch"] == "arm64e", "selected platform")
    require(active_page_size(ctx) == board["arch"]["page_size"] == 16384
            and env["XNU_ARM64_16K_PAGES"] == "1" and env["XNU_NATIVE_CS_HASH_CACHE"] == "0", "signing pages")
    require(env["XNU_ARMCPU"] == "1" and env["XNU_NATIVE_ARCH_TIMER"] == "1",
            "ArmCpu and native architectural timer")
    require(len(selected) == len(specs) and env["XNU_BUILD_ARCHIVES"] == "1", "kernel archive inputs")
    for key in ("SHENG_PMGR", "NATIVE_ADRENO", "NATIVE_UFS"):
        require(env["XNU_" + key] == "0", "incompatible controller " + key)
    require("build/madrid/libMadrid.a" in env["XNU_EXTRA_LD_ARCHIVES"], "Madrid archive")
    require(archive_plan(ctx)[-2:] == [("script", "build-native-ioa2-audio.py --abi ios27-24A446-v57ap"),
                                      ("script", "device:tools/build_drivers.py")], "board archive order")
    patches = [Path(p) for p in state["patch_order"]]
    require(len(patches) == len(set(patches)) and all(p.is_file() for p in patches), "patch series")
    local = ["madrid-armcpu.patch", "madrid-stack-shift.patch", "madrid-board.patch",
             "madrid-no-monitor.patch", "madrid-platform-function.patch"]
    require([p.name for p in patches[-len(local):]] == local and len(patches) == 107 + len(local),
            "XNU patch baseline")
    consumer = patches[-len(local)-1]
    require(consumer.name == "window-memory-excluded-ranges.patch"
            and hashlib.sha256(consumer.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            == "a53fdc0d23cdac9d8764e81e64a37cbfa8cb46967ea1151ca7eedd20467fb9e0"
            and any(p.name == "memwired-booter-size-accounting.patch" for p in patches),
            "DarwinBoot memory exclusions and wired memory accounting")
    return board, patches


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, default=UPSTREAM)
    parser.add_argument("--soc", type=Path, default=SOC)
    parser.add_argument("--dtb", type=Path)
    parser.add_argument("--emit-header", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        upstream, soc = args.upstream.resolve(), args.soc.resolve()
        board, patches = resolved(upstream, soc, work)
        data = compile_tree(DEVICE / "dts/madrid.dts", soc, work / "madrid.dtb")
        generated = header(read_tree(data, upstream))
        target = DEVICE / "drivers/MadridWiring.inc"
        if args.emit_header:
            target.write_text(generated, encoding="utf8", newline="\n")
        require(target.read_text("utf8") == generated, "stale driver wiring")
        if args.dtb:
            args.dtb.write_bytes(data)
        print(json.dumps({"profile": board["os"]["name"], "page_size": board["arch"]["page_size"],
                          "patches": len(patches), "dtb_bytes": len(data),
                          "dtb_sha256": hashlib.sha256(data).hexdigest()}, indent=2))


if __name__ == "__main__":
    main()

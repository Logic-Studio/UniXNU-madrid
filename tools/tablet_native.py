"""Isolated J820AP 23F84 native build for host prelink checks only."""
import argparse
from pathlib import Path
import shutil
import sys
import tomllib

from check_board import CONFIG, ROOT
from check_variants import selection, temporary_board
from extract import check

PROFILE = "ipados-26.5.2-23F84"
FIXUPS = "CONFIG_XNU_KERNEL_CHAINED_FIXUPS"
BOOTSTRAP = "CONFIG_XNU_CRYPTO_BOOTSTRAP"
DISALLOWED = ("XNU_NATIVE_UFS", "XNU_NATIVE_ADRENO", "XNU_SHENG_PMGR", "XNU_OWNER_ROOT_TRUST",
              "XNU_NATIVE_AES", "XNU_VERIFIED_ROOT_PROBE")


def stage(parent):
    """Keep the real device configuration and upstream OS patches untouched."""
    check(parent.is_dir() and not (parent / "comparison").exists(), "fresh comparison directory required")
    original = (ROOT / "configs" / CONFIG).read_text("utf8")
    check(FIXUPS not in original and BOOTSTRAP not in original, "review the device's native fileset settings")
    device = temporary_board(parent)
    shutil.copyfile(ROOT / "unixnu.lock", device / "unixnu.lock")
    # The upstream build defaults to 0. Its fileset linker requires chained
    # pointers and split-segment records in the source-built MH_EXECUTE.
    # The prelinked bootstrap produced a native Mach-O that the upstream
    # fileset writer rejects. Use its 16 KiB source configuration example.
    settings = f'{FIXUPS}=y\n{BOOTSTRAP}="source"\n'
    (device / "configs" / CONFIG).write_text(original.rstrip() + "\n" + settings, "utf8", newline="\n")
    return device


def profile(upstream):
    return tomllib.loads((upstream / "profiles/os" / PROFILE / "profile.toml").read_text("utf8"))


def verify_status(state, spec):
    board = state["board"]
    identity = selection(board, spec)
    check(identity["build"] == "23F84" and spec["os"]["name"] == PROFILE and state["name"] == "madrid"
          and state["configured"] and state["configuration"] == CONFIG and board["os"] == spec["os"]
          and board["kernel"]["prelink"] == spec["kernel"]["prelink"]
          and board["kernel"]["config_fragments"][-1] == "os:configs/ipados.config"
          and board["components"]["include"] == ["ArmDTPlatform", "ArmCpu", "DarwinBoot", "XnuPrelink"],
          "expected the J820AP 23F84 native profile")
    roots = spec["kernel"]["prelink"]["roots"]
    check(len(roots) == len(set(roots)) == 31 and all(name and not name.startswith("!") for name in roots)
          and not spec["kernel"]["prelink"].get("extra_args"), "review the upstream tablet roots")
    patches = [Path(p).name for p in state["patch_order"]]
    check("d93-platform-rpc.patch" not in patches and "darwin26-syscalls.patch" not in patches
          and {"madrid-qemu-log.patch", "virt-armcpu-optional.patch"} <= set(patches),
          "unexpected device patch list")
    return identity


def verify_config(config):
    check(config.get("XNU_ARM64_16K_PAGES") is True and config.get("XNU_KERNEL_CHAINED_FIXUPS") is True
          and config.get("XNU_CRYPTO_BOOTSTRAP") == "source" and config.get("XNU_SOURCE_CORECRYPTO14") is True
          and not any(config.get(key) for key in DISALLOWED), "unexpected tablet build settings")


def verify_build(upstream, state):
    spec = profile(upstream)
    verify_status(state, spec)
    sys.path.insert(0, str(upstream / "scripts"))
    from unixnu.config import parse_config
    verify_config(parse_config(Path(state["config_path"]).read_text("utf8")))
    return spec


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--stage", type=Path, required=True, help="existing parent of a new comparison directory")
    print(stage(cli.parse_args().stage))

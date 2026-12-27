"""Host-only Madrid OS profile comparisons. Never build a payload or import a restore disk."""
import argparse
from contextlib import redirect_stdout
import hashlib
import json
from pathlib import Path
import plistlib
import re
import shutil
import sys
import tempfile
import tomllib
from types import SimpleNamespace
from urllib.parse import urlsplit
from zipfile import ZipFile

from check_board import CONFIG, PROFILE, ROOT, resolve, run
from extract import check

PHONES = (PROFILE, "ios-26.5-23F77")
TABLETS = ("ipados-27.0.1-24A446", "ipados-26.5.2-23F84")
WINDOWS = ("OS", "Cryptex1,SystemOS")
CACHES = ("StaticTrustCache", "Cryptex1,SystemTrustCache")
BOOT = ("KernelCache", "DeviceTree", *CACHES)
SIDE = ("SystemVolume", "Cryptex1,SystemVolume", "Ap,SystemVolumeCanonicalMetadata")
VARIANTS = {"Customer Erase Install (IPSW)": "Erase", "Customer Upgrade Install (IPSW)": "Update"}


def temporary_board(tmp):
    """Select the OS's own config and patches through upstream's schema-2 loader."""
    folder = tmp / "comparison"
    folder.mkdir()
    shutil.copyfile(ROOT / "feeds.toml", folder / "feeds.toml")
    shutil.copytree(ROOT / "configs", folder / "configs")
    shutil.copytree(ROOT / "dts", folder / "dts")
    patches = folder / "patches/xnu"
    patches.mkdir(parents=True)
    # D93AP's DriverKit RPC is specific to the phone collection.
    common = ("virt-armcpu-optional.patch", "madrid-qemu-log.patch")
    for name in common:
        shutil.copyfile(ROOT / "patches/xnu" / name, patches / name)
    series = ["arch:../../../patches/xnu/sheng-platform-power.patch", *common]
    (patches / "series").write_text("\n".join(series) + "\n", encoding="utf8")

    raw = (ROOT / "board.toml").read_text(encoding="utf8")
    marker = "[package.defconfig]\n"
    overrides = tomllib.loads(raw).get("os_overrides", {})
    check(raw.count(marker) == 1 and set(overrides) <= set(PHONES), "review the Madrid board format")
    before, after = raw.split(marker)
    mappings = "".join(f'"{name}" = "{CONFIG}"\n' for name in TABLETS)
    board = before + marker + mappings + after
    for name in TABLETS:
        board += f'''
[os_overrides."{name}".kernel]
config_fragments = ["arch:configs/common.config", "soc:configs/sm8975.config", "os:configs/ipados.config"]
patch_series = ["arch:patches/xnu/series", "soc:patches/xnu/series", "device:patches/xnu/series", "os:patches/xnu/series"]

[os_overrides."{name}".payload.adt]
chip_id = "8142"
'''
    (folder / "board.toml").write_text(board, encoding="utf8")
    return folder


def selection(board, profile):
    """Reject an inherited phone identity or another release's root match."""
    name, spec = profile["os"]["name"], profile["ipsw"]
    check(name in (*PHONES, *TABLETS) and board["board"]["name"] == "madrid"
          and board["board"]["os_profile"] == board["os"]["name"] == name
          and board["soc"]["name"] == "sm8975" and board["os"]["arch"] == "arm64e", "wrong platform")
    check(board["ipsw"] == spec and board["os"]["xnu_revision"] == profile["os"]["xnu_revision"]
          and board["kernel"]["prelink"]["kernelcache_sha256"] == profile["kernel"]["prelink"]["kernelcache_sha256"],
          "profile and effective build disagree")
    check(board["package"]["defconfig"][name] == CONFIG and board["arch"]["page_size"] == 16384,
          "wrong OS configuration")
    expected = ("iPhone17,1", "d93ap", 0x8140) if name in PHONES else ("iPad17,3", "j820ap", 0x8142)
    check((spec["product"], spec["device_class"], spec["chip_id"]) == expected and spec["board_id"] == 12
          and name.endswith("-" + spec["version"] + "-" + spec["build"]), "unexpected restore target")
    platform = board["adt"]["root"]["string"]
    chip = board["payload"]["adt"]["chip_id"]
    board_id = board["adt"]["chosen"]["u32"].get("board-id")
    check(platform["model"] == spec["product"] and platform["compatible"].lower() == spec["device_class"]
          and platform["target-type"].lower() == spec["device_class"][:-2]
          and re.fullmatch("[0-9a-fA-F]{4}", chip) and int(chip, 16) == spec["chip_id"]
          and board_id == profile["adt"]["chosen"]["u32"].get("board-id") and board_id in (None, spec["board_id"]),
          "wrong ADT identity")
    root = profile["root"]
    slots = board["userdata"]["windows"]
    check(tuple(spec["fetch"]) == BOOT, "incomplete boot inputs")
    check(len(slots) == 2 and board["root"] == root and board["payload"]["adt"]["root_match_volume_uuid"] ==
          profile["payload"]["adt"]["root_match_volume_uuid"] == root["os_volume_uuid"] != root["systemos_volume_uuid"]
          and slots == profile["userdata"]["windows"] and not slots[0].get("optional")
          and [(v["name"], v["component"]) for v in slots] == list(zip(("OS", "SystemOS"), WINDOWS))
          and not {"first_lba", "last_lba"}.intersection(board["userdata"]), "wrong root or disk layout")
    return dict(product=spec["product"], build=spec["build"], version=spec["version"], device=spec["device_class"],
                chip=chip, manifest_board=spec["board_id"], chosen_board=board_id,
                root_uuid=root["os_volume_uuid"], system_uuid=root["systemos_volume_uuid"])


def compare(tmp, stage, device, soc, name):
    from unixnu.config import active_page_size, parse_config
    source = (ROOT / "os-profiles" if name in PHONES else stage / "profiles/os") / name / "profile.toml"
    profile = tomllib.loads(source.read_text(encoding="utf8"))
    args = ["-D", device, "--out", tmp / ("check-" + name), "--local-module", f"soc:sm8975={soc}", "--os", name]
    cli = [sys.executable, stage / "unixnu"]
    run(*cli, "defconfig", CONFIG, *args)
    state = json.loads(run(*cli, "status", "--json", *args))
    board = state["board"]
    check(state["configured"] and state["configuration"] == CONFIG, "profile did not configure")
    record = selection(board, profile)
    path = Path(state["config_path"])
    config = parse_config(path.read_text(encoding="utf8"))
    page = active_page_size(SimpleNamespace(config_path=path, board=board))
    check(page == 16384 and not any(config.get(key) for key in
                                    ("XNU_NATIVE_UFS", "XNU_NATIVE_ADRENO", "XNU_SHENG_PMGR")),
          "incorrect page size or physical driver")
    patches = [Path(p) for p in state["patch_order"]]
    check(all(p.is_file() for p in patches), "missing patch")
    names = [p.name for p in patches]
    check(names.index("sheng-platform-power.patch") < names.index("zzz-boot-progress.patch")
          and ("d93-platform-rpc.patch" in names) == (name == PROFILE)
          and ("darwin26-syscalls.patch" in names) == (profile["ipsw"]["build"] == "24A446"),
          "patch list from another build")
    record.update(page_size=page, patches=len(patches), config_fragment=board["kernel"]["config_fragments"][-1],
                  crypto_bootstrap=config.get("XNU_CRYPTO_BOOTSTRAP"),
                  source_corecrypto=config.get("XNU_SOURCE_CORECRYPTO14"),
                  chained_fixups=config.get("XNU_KERNEL_CHAINED_FIXUPS"))
    return record, profile


def examine(source, spec):
    """Compare customer install identities, without reading any disk or personal data."""
    names = source.namelist()
    check(len(names) == len(set(names)) and source.getinfo("BuildManifest.plist").file_size <= 12 << 20,
          "duplicate member or oversized manifest")
    raw = source.read("BuildManifest.plist")
    manifest = plistlib.loads(raw)
    check(spec["product"] in manifest["SupportedProductTypes"]
          and manifest["ProductVersion"] == spec["version"] and manifest["ProductBuildVersion"] == spec["build"],
          "different product or build")
    rows = [row for row in manifest["BuildIdentities"] if row["Info"]["Variant"] in VARIANTS
            and row["Info"]["DeviceClass"] == spec["device_class"]]
    check(len(rows) == 2 and {r["Info"]["Variant"] for r in rows} == VARIANTS.keys(), "ambiguous install pair")
    for row in rows:
        check(row["Info"]["RestoreBehavior"] == VARIANTS[row["Info"]["Variant"]]
              and int(row["ApChipID"], 16) == spec["chip_id"] and int(row["ApBoardID"], 16) == spec["board_id"],
              "wrong install identity")

    paths, items = {}, {}
    for key in (*WINDOWS, *BOOT, *SIDE):
        first, second = (row["Manifest"][key] for row in rows)
        path = first["Info"]["Path"]
        check(isinstance(first["Digest"], bytes) and len(first["Digest"]) == 48
              and first["Digest"] == second["Digest"] and path == second["Info"]["Path"]
              and all(e["Info"].get("Personalize") is (key not in WINDOWS)
                      and e["Info"].get("HashMethod", "sha2-384") == "sha2-384" for e in (first, second)),
              "install component disagreement: " + key)
        size = source.getinfo(path).file_size
        check(size > 0 and path not in paths.values(), "empty or repeated component")
        paths[key] = path
        # For OS and SystemOS, Digest refers to a logical disk, not the ZIP member.
        items[key] = dict(size=size, manifest_sha384=first["Digest"].hex())
        if key not in WINDOWS:
            check(size <= 48 << 20, "unexpected component size")
            content = source.read(path)
            check(len(content) == size and hashlib.sha384(content).digest() == first["Digest"],
                  "content does not match both identities: " + key)
            digest = items[key]["sha256"] = hashlib.sha256(content).hexdigest()
            if key in BOOT and "sha256" in spec:
                check(digest == spec["sha256"][Path(path).name], "different pinned boot component")
    for disk, cache, sidecar in zip(WINDOWS, CACHES, SIDE[:2], strict=True):
        check(paths[cache] == "Firmware/" + paths[disk] + ".trustcache"
              and paths[sidecar] == "Firmware/" + paths[disk] + ".root_hash", "volume pair mismatch")
    check(paths[SIDE[2]] == "Firmware/" + paths["OS"] + ".mtree", "canonical metadata mismatch")
    return dict(manifest_sha256=hashlib.sha256(raw).hexdigest(), members=items)


def inspect_release(spec):
    from unixnu.ipsw import RangeFile
    uri = urlsplit(spec["url"])
    check(uri.scheme == "https" and uri.netloc == "updates.cdn-apple.com" and uri.path.endswith("_Restore.ipsw")
          and not uri.query and not uri.fragment, "expected public Apple release URL")
    with RangeFile(spec["url"], block=4 << 20, retries=3) as remote, ZipFile(remote) as source:
        return dict(archive_size=remote.size, **examine(source, spec))


def inspect(upstream, soc, *, fetch=False):
    with tempfile.TemporaryDirectory(prefix="madrid-comparison-") as temp:
        tmp = Path(temp)
        stage, _ = resolve(tmp, upstream, soc)
        sys.path.insert(0, str(stage / "scripts"))
        device = temporary_board(tmp)
        results = {}
        for name in (*PHONES, *TABLETS):
            probe, profile = compare(tmp, stage, ROOT if name in PHONES else device, soc, name)
            if fetch:
                probe["release"] = inspect_release(profile["ipsw"])
            results[name] = probe
        return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    parser.add_argument("--soc", type=Path, required=True)
    parser.add_argument("--public-components", action="store_true",
                        help="also read public Apple ZIP metadata and seven non-disk components per profile")
    args = parser.parse_args()
    upstream, soc = args.upstream.resolve(), args.soc.resolve()
    with redirect_stdout(sys.stderr):
        table = inspect(upstream, soc, fetch=args.public_components)
    data = dict(scope="host", upstream=run("git", "-C", upstream, "rev-parse", "HEAD").strip(),
                soc=run("git", "-C", soc, "rev-parse", "HEAD").strip(), profiles=table)
    print(json.dumps(data, indent=2, sort_keys=True))

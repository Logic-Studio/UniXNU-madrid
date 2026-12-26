"""Offline UniXNU Format 2 and ADT checks for the Madrid phone target."""
import argparse
import json
import os
import plistlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import tomllib
import zipfile

from extract import check
from inventory import cells, memory, nodes, strings
import ufs_inventory

ROOT = Path(__file__).resolve().parents[1]
PROFILE = "ios-27.0.1-24A446"
CONFIG = "madrid_defconfig"


def run(*args):
    proc = subprocess.run(args, capture_output=True, encoding="utf-8", errors="replace",
                          env={**os.environ, "PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1"})
    if proc.returncode:
        raise ValueError(f"{args[0]} failed: {proc.stderr or proc.stdout}")
    return proc.stdout


def read(name):
    return tomllib.loads((ROOT / name).read_text(encoding="utf-8"))


def evidence(name):
    return json.loads((ROOT / "evidence" / (name + ".json")).read_bytes())


def resolve(tmp, upstream, soc):
    source, = read("feeds.toml")["source"]
    check(source["name"] == "sm8975" and source["kind"] == "soc" and
          source["git"] == "https://github.com/Logic-Studio/UniXNU-sm8975-common.git", "wrong feed")
    revision = run("git", "-C", upstream, "rev-parse", "HEAD").strip()
    print("UniXNU", revision)
    check(run("git", "-C", soc, "rev-parse", "HEAD").strip() == source["commit"], "wrong SoC")
    check(not run("git", "-C", soc, "status", "--porcelain").strip(), "dirty SoC checkout")
    # The upstream resolver reads the phone profile directly from the device.
    stage = tmp / "upstream"
    archive = tmp / "source.zip"
    run("git", "-C", upstream, "archive", "--format=zip", "-o", archive, revision,
        "unixnu", "scripts", "profiles/arch", "profiles/os", "patches", "components.toml", "feeds.toml",
        ".gitmodules", "package")
    with zipfile.ZipFile(archive) as files:
        files.extractall(stage)
    profile = ROOT / "os-profiles" / PROFILE
    for config, page in [(CONFIG, 16384), ("madrid_4k_defconfig", 4096), ("madrid_virt_defconfig", 16384)]:
        check_config(tmp, stage, soc, config, page)
    return stage, profile


def check_config(tmp, stage, soc, config_name, page):
    args = ["-D", ROOT, "--out", tmp / config_name, "--local-module", f"soc:sm8975={soc}"]
    cli = [sys.executable, stage / "unixnu"]
    run(*cli, "defconfig", config_name, *args)
    state = json.loads(run(*cli, "status", "--json", *args))
    board = state["board"]
    check(state["configured"] and state["configuration"] == config_name, "defconfig")
    check(board["board"]["os_profile"] == PROFILE, "phone profile")
    check(board["os"]["name"] == PROFILE and board["arch"]["name"] == "arm64e", "ABI")
    check(board["soc"]["name"] == "sm8975" and board["board"]["name"] == "madrid", "target")
    check(board["components"]["include"] == ["ArmDTPlatform", "ArmCpu", "DarwinBoot", "XnuPrelink"], "component scope")
    prelink = board["kernel"]["prelink"]
    check(prelink["tool"] == "kits/XnuPrelink/emit_prelink.py" and
          prelink["kernelcache_sha256"] == "fa07057bf34f33af1ec26681ad0c87c13e5aaa548a300740eddb0e92876e5f95",
          "D93AP fileset configuration")
    ipsw = board["ipsw"]
    check((ipsw["product"], ipsw["device_class"], ipsw["chip_id"], ipsw["board_id"],
           ipsw["version"], ipsw["build"]) == ("iPhone17,1", "d93ap", 0x8140, 12, "27.0.1", "24A446")
          and ipsw["url"].endswith("/iPhone17,1_27.0.1_24A446_Restore.ipsw"), "wrong IPSW")
    check(board["device_tree"] == {"source": "device:dts/madrid.dts", "include_dirs": ["soc:dts"]},
          "DTS paths")
    check(state["patch_order"] and all(Path(p).is_file() for p in state["patch_order"]), "patch order")
    standalone = config_name == "madrid_virt_defconfig"
    # Config fragments and the defconfig may both set the same option.
    # Resolve through upstream's actual config parser, including the explicit 4K override.
    check(board["arch"]["page_size"] == 16384, "board default")
    active = run(sys.executable, "-c", """
import json, sys
from types import SimpleNamespace
sys.path.insert(0, sys.argv[1])
from pathlib import Path
from unixnu.config import active_page_size, parse_config
ctx = SimpleNamespace(config_path=sys.argv[2], board=json.loads(sys.argv[3]))
print(json.dumps([active_page_size(ctx), parse_config(Path(sys.argv[2]).read_text())]))
""", stage / "scripts", state["config_path"], json.dumps({"arch": board["arch"]}))
    active, resolved = json.loads(active)
    check(resolved.get("XNU_KERNEL_CHAINED_FIXUPS") is (not standalone), "wrong link format")
    for option in ("BUILD_ARCHIVES", "SOURCE_CORECRYPTO14", "SOURCE_PTHREAD", "ARMCPU",
                   "ARM_DT_PLATFORM", "NATIVE_ARCH_TIMER", "NATIVE_CS_HASH_CACHE"):
        check(resolved.get(f"XNU_{option}") is True, option)
    check(active == page, "wrong effective CPU page size")
    # Geometry only. Never enable a GPU or treat a synthetic range as physical RAM.
    gpu_page = 4096
    check(active % gpu_page == 0 and (1 << 36) % active == 0, "fixture alignment")
    for cpu_offset in range(0, 65536, active):
        chunks = range(cpu_offset, cpu_offset + active, gpu_page)
        check(len(chunks) == page // 4096 and chunks[-1] + gpu_page == cpu_offset + page,
              "incomplete SMMU granule coverage")
    paths = [Path(p).resolve() for p in state["patch_order"]]
    local = [p for p in paths if not p.is_relative_to(stage.resolve())]
    check(local == [(ROOT / "patches/xnu" / name).resolve()
                    for name in ("virt-armcpu-optional.patch", "madrid-qemu-log.patch", "d93-platform-rpc.patch")],
          "unexpected board patch set")
    check(board["os"]["xnu_version"] == "12377.121.6" and board["os"]["ios_version"] == "27.0", "iOS 27 source ABI")
    order = [p.name for p in paths]
    check("arm64e-threaded-starts.patch" in order, "standalone arm64e linker support")
    check(order.index("sheng-platform-power.patch") < order.index("zzz-boot-progress.patch"),
          "boot progress requires the upstream conditional PMGR block")
    check(not resolved.get("XNU_SHENG_PMGR"), "foreign PMGR enabled")
    check("darwin26-syscalls.patch" in {p.name for p in paths}, "missing Darwin 26 system calls")
    check(ipsw["sha256"] == read(f"os-profiles/{PROFILE}/profile.toml")["ipsw"]["sha256"],
          "IPSW pins lost in profile resolution")
    profile = read(f"os-profiles/{PROFILE}/profile.toml")
    check(board["root"] == profile["root"] and board["userdata"]["windows"] == profile["userdata"]["windows"]
          and board["payload"]["adt"]["root_match_volume_uuid"] == profile["root"]["os_volume_uuid"],
          "root selection lost in profile resolution")
    print(PROFILE, config_name, active, "byte pages,", len(paths), "patches resolved")


def compile_tree(tmp, soc, revision=None, fixture=False):
    source = tmp / "test.dts"
    output = tmp / "test.dtb"
    text = '/include/ "madrid.dts"\n'
    if revision:
        text += f'/include/ "{revision}.dtsi"\n'
    if fixture:
        # Artificial 256 MiB bank above the physical controller map for serialization only.
        text += '/ { memory@1000000000 { device_type = "memory"; reg = <16 0 0 0x10000000>; }; };\n'
    source.write_text(text, encoding="ascii")
    proc = subprocess.run(["dtc", "-i", ROOT / "dts", "-i", soc / "dts", "-I", "dts",
                           "-O", "dtb", "-o", output, source], capture_output=True)
    check(not proc.returncode and not proc.stderr, str(proc.stderr))
    return output


def verify_dtb(tree, variant):
    data = evidence("hardware")
    ufs_inventory.check_board(tree, evidence("ufs"))
    controllers = data["controllers"]
    reserved = memory(tree)
    original = evidence("memory-map")
    expected = {k.split("@")[0] + "@" + v["start"][2:]: v for k, v in original["fixed"].items()}
    check(not reserved["memory_reg_pairs"] and not reserved["overlaps"], "DRAM or overlap")
    check(reserved["fixed"] == expected and reserved["dynamic"] == original["dynamic"],
          "reservation mismatch")
    check(cells(tree["/"]["qcom,board-id"]) == [0x10008, 0] and
          cells(tree["/"]["xiaomi,miboard-id"]) == [1, 0], "Madrid board identity")
    for i in range(8):
        cpu = tree[f"/cpus/cpu@{i*256:x}"]
        check(cells(cpu["reg"]) == [0, i*256] and strings(cpu["enable-method"]) == ["psci"], "CPU")
        check(strings(cpu["status"]) == (["disabled"] if i else ["okay"]), "CPU mask")
    check(strings(tree["/psci"]["method"]) == ["smc"], "PSCI")
    check(cells(tree["/cpus"]["timebase-frequency"]) == [19200000], "timebase")
    check(cells(tree["/soc/interrupt-controller@17000000"]["#interrupt-cells"]) == [3], "GIC")
    check(tree["/"]["interrupt-parent"] == tree["/soc/interrupt-controller@17000000"]["phandle"],
          "GIC routing")
    handles = {v["phandle"]: p for p, v in tree.items() if "phandle" in v}
    for p, props in tree.items():
        if p.startswith("/soc/") and p != "/soc/interrupt-controller@17000000":
            check(props.get("status") == b"disabled\0", f"enabled peripheral {p}")
        if "unixnu,adt-name" in props:
            check(p in ("/timer", "/soc/interrupt-controller@17000000"), "unexpected ADT export")

    for path, value in controllers.items():
        if "reg" not in value or len(value["reg"]) < 4:
            continue
        matches = [v for v in tree.values() if v.get("reg") and
                   cells(v["reg"]) == [int(x, 16) for x in value["reg"]] and
                   strings(v.get("compatible", b"")) == value["compatible"]]
        check(len(matches) == 1, path)
        entry = matches[0]
        if "interrupts" in value:
            check(cells(entry["interrupts"]) == [int(x, 16) for x in value["interrupts"]], path)
        if "iommus" in value:
            raw = entry["iommus"]
            check([handles[raw[:4]], *cells(raw[4:])] == ["/soc/iommu@2e00000", *value["iommus"][1:]], path)

    check(cells(tree["/timer"]["interrupts"]) ==
          [int(x, 16) for x in controllers["/soc/timer"]["interrupts"]], "timer IRQs")
    for display, bus, name in (("primary", "1a80000", "goodix_gt9926"),
                               ("secondary", "1a84000", "goodix_gt9615v")):
        panel = tree["/display-" + display]
        dims = cells(panel["xiaomi,panel-size"])
        rates = cells(panel["xiaomi,refresh-rates-hz"])
        modes = [m for k, m in data["panel_timings"].items() if ("_sec_" in k) == (display == "secondary")]
        check(modes and all(sorted({tuple(x) for x in group}) == [(*dims, hz) for hz in rates]
                            for group in modes), "panel modes")
        for key, expected_links in (("qcom,dsi-ctrl", ["dsi@9ac0000", "dsi@9ac3000"]),
                                    ("qcom,dsi-phy", ["phy@9ac1000", "phy@9ac4000"])):
            check([handles[x][5:] for x, in struct.iter_unpack(">4s", panel[key])] == expected_links, key)
        ts = tree[f"/soc/spi@{bus}/touchscreen@0"]
        stock = controllers[f"/soc/geniqup@1ac0000/spi@{bus}/{name}@0"]
        check(strings(ts["compatible"]) == stock["compatible"], "touch model")
        for key in ("reg", "interrupts", "goodix,max-x", "goodix,max-y", "spi-max-frequency"):
            check(cells(ts[key]) == [int(x, 16) for x in stock[key]], key)
        for key in ("goodix,irq-gpio", "goodix,reset-gpio"):
            check([handles[ts[key][:4]], *cells(ts[key][4:])] == stock[key], key)
        check(ts["interrupt-parent"] == ts["goodix,irq-gpio"][:4], "touch interrupt parent")
    gpu = tree["/soc/gpu@3d00000"]
    reference = evidence("firmware")["36"]["bases"][0]
    check(cells(gpu["reg"]) == [int(x, 16) for x in reference["gpu_reg"]] and
          cells(gpu["interrupts"]) == reference["gpu_interrupts"], "GPU resources")
    if variant:
        check(cells(tree["/"]["qcom,msm-id"]) == [int(x, 16) for x in variant["msm_id"]], "SoC ID")
        check(cells(gpu["qcom,chipid"]) == [int(variant["chipid"], 16)] and
              strings(gpu["compatible"])[0] == variant["gpu"], "GPU ID")
    else:
        check("qcom,msm-id" not in tree["/"] and "qcom,chipid" not in gpu, "assumed revision")


def unpack_adt(data):
    """Read the little-endian sidecar independently of the upstream serializer."""
    pos = 0
    result = {}

    def visit(parent):
        nonlocal pos
        nprops, nchildren = struct.unpack_from("<II", data, pos)
        pos += 8
        props = {}
        for _ in range(nprops):
            key, size = struct.unpack_from("<32sI", data, pos)
            pos += 36
            props[key.rstrip(b"\0").decode()] = data[pos:pos+size]
            pos += (size + 3) & ~3
        path = parent + "/" + strings(props["name"])[0]
        check(path not in result, "duplicate ADT path")
        result[path] = props
        for _ in range(nchildren):
            visit(path)

    visit("")
    check(pos == len(data), "ADT trailing bytes")
    return result


def verify(tmp, stage, profile, soc):
    bases = evidence("firmware")["36"]["bases"]
    for revision, variant in zip(("art-v2", "art-v1", "artp-v2", "artp-v1"), bases, strict=True):
        verify_dtb(nodes(compile_tree(tmp, soc, revision).read_bytes()), variant)
    dtb = compile_tree(tmp, soc)
    verify_dtb(nodes(dtb.read_bytes()), None)
    print("5 board DTBs checked against hardware and memory evidence")
    output = tmp / "test.adt"
    command = [sys.executable, stage / "scripts/make-adt.py", "--dtb", dtb,
               "--os-profile", profile / "profile.toml", "--board", ROOT / "board.toml",
               "--output", output, "--unique-chip-id", "1"]
    rejected = subprocess.run(command, capture_output=True)
    check(rejected.returncode != 0 and b"one contiguous DRAM range" in rejected.stderr
          and not output.exists(), "real board must reject ADT without an attested DRAM range")
    compile_tree(tmp, soc, fixture=True)
    run(*command)
    adt = unpack_adt(output.read_bytes())
    root = adt["/device-tree"]
    check(strings(root["model"]) == ["iPhone17,1"] and strings(root["compatible"]) ==
          ["D93AP", "xiaomi,madrid", "qcom,sm8975"], "phone identity")
    chosen = adt["/device-tree/chosen"]
    rule = chosen["root-matching"]
    root_uuid = read(f"os-profiles/{PROFILE}/profile.toml")["root"]["os_volume_uuid"]
    check(rule.endswith(b"\0") and plistlib.loads(b'<?xml version="1.0"?>' + rule[:-1]) ==
          {"IOProviderClass": "IOMedia", "IOPropertyMatch": {"UUID": root_uuid}}, "D93AP OS root match")
    check(chosen["board-id"] == struct.pack("<I", 12) and
          chosen["chip-id"] == struct.pack("<I", 0x8140), "phone board and chip")
    check(chosen["dram-base"] == struct.pack("<Q", 1 << 36), "fixture RAM")
    check([p for p in adt if p.startswith("/device-tree/cpus/")] == ["/device-tree/cpus/cpu0"],
          "boot CPU count")
    check({p.split("/")[-1] for p in adt if p.startswith("/device-tree/arm-io/")} ==
          {"intc", "timer"}, "offline ADT scope")
    base = struct.unpack("<QQQ", adt["/device-tree/arm-io"]["ranges"])[1]
    reg = struct.unpack("<4Q", adt["/device-tree/arm-io/intc"]["reg"])
    check((reg[0]+base, reg[1], reg[2]+base, reg[3]) ==
          (0x17000000, 0x10000, 0x17080000, 0x200000), "GIC translation")
    check(adt["/device-tree/arm-io/timer"]["clock-frequency"] == struct.pack("<I", 19200000),
          "timer frequency")
    print("Missing DRAM rejected. Synthetic ADT verified:", output.stat().st_size, "bytes")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    parser.add_argument("--soc", type=Path, required=True)
    args = parser.parse_args()
    soc = args.soc.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        stage, profile = resolve(Path(tmp), args.upstream.resolve(), soc)
        verify(Path(tmp), stage, profile, soc)


if __name__ == "__main__":
    main()

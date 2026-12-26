"""Replay both local Madrid overlays and compare their UFS resource graphs."""
import argparse
from ctypes.util import find_library
import json
from pathlib import Path
import struct

from extract import check, sha
from inventory import cells, nodes, strings
from trees import load_libfdt, merge

ROOT = Path(__file__).resolve().parents[1]
HOST = "/soc/ufshc@1d84000"
PHY = "/soc/ufsphy_mem@1d80000"
GCC = "/soc/clock-controller@100000"
TLMM = "/soc/pinctrl@f000000"
SMMU = "/soc/apps-smmu@2e00000"


def references(tree):
    pairs = [(p["phandle"], name) for name, p in tree.items() if "phandle" in p]
    index = dict(pairs)
    check(len(pairs) == len(index), "duplicate phandle")
    return index


def link(tree, handles, value, count=None):
    path = handles.get(value[:4])
    check(path and len(value) >= 4, "unresolved UFS provider")
    n = 0 if count is None else struct.unpack(">I", tree[path][count])[0]
    check(len(value) == 4 * (n + 1), "wrong provider argument count")
    return [path, *cells(value[4:])]


def region(tree, handles, host):
    path, = link(tree, handles, host["memory-region"])
    area = tree[path]
    check("reg" not in area and "size" not in area, "review physical DMA reservation")
    provider, address, size = struct.unpack(">4sQQ", area["iommu-addresses"])
    check(handles.get(provider) == HOST and size > 0 and address + size <= 1 << 64,
          "wrong UFS IOVA target or range")
    return dict(source=path, iova_start=address, bytes=size, physical_address=None)


def projection(tree):
    handles = references(tree)
    host, phy = tree[HOST], tree[PHY]
    check(host["status"] == phy["status"] == b"ok\0", "stock UFS status")
    check(link(tree, handles, host["phys"], "#phy-cells") == [PHY], "wrong PHY")
    check(link(tree, handles, host["depends-on-supply"]) == [SMMU], "wrong SMMU dependency")
    routes = {}
    for name, raw in (("resets", "#reset-cells"), ("reset-gpios", "#gpio-cells")):
        routes[name] = link(tree, handles, host[name], raw)
    check(routes["resets"][0] == GCC and routes["reset-gpios"][0] == TLMM, "reset provider")
    rails = {}
    for side, props in (("host", host), ("phy", phy)):
        for key, value in props.items():
            if key == "depends-on-supply" or not key.endswith("-supply"):
                continue
            stem = key.removesuffix("-supply")
            path, = link(tree, handles, value)
            regulator = tree[path]
            rail = dict(path=path, regulator=strings(regulator["regulator-name"])[0],
                        range_uv=[cells(regulator[f"regulator-{end}-microvolt"])[0]
                                  for end in ("min", "max")],
                        maximum_ua=cells(props[stem + "-max-microamp"])[0])
            if stem + "-min-microvolt" in props:
                rail["consumer_min_uv"], = cells(props[stem + "-min-microvolt"])
            rails[f"{side}/{stem}"] = rail
    opp, = link(tree, handles, host["operating-points-v2"])
    names = strings(host["clock-names"])
    rates = {}
    for path, props in tree.items():
        if path.startswith(opp + "/"):
            hz = [v for v, in struct.iter_unpack(">Q", props["opp-hz"])]
            level, = cells(props["opp-level"])
            check(len(hz) == len(names) and str(level) not in rates, "UFS OPP")
            rates[str(level)] = dict(zip(names, hz, strict=True))
    buses = {}
    pairs = list(struct.iter_unpack(">8s8s", host["interconnects"]))
    for name, pair in zip(strings(host["interconnect-names"]), pairs, strict=True):
        buses[name] = [link(tree, handles, value, "#interconnect-cells") for value in pair]
    return dict(phy_compatible=strings(phy["compatible"]), stock_status=strings(host["status"])[0],
                reset_names=strings(host["reset-names"]), **routes, supplies=rails,
                smmu_dependency=SMMU, iommus=link(tree, handles, host["iommus"], "#iommu-cells"),
                iommu_dma=strings(host["qcom,iommu-dma"])[0], dma_region=region(tree, handles, host),
                msi_parent=link(tree, handles, host["msi-parent"], "#msi-cells"),
                opp_hz_by_level=rates, dev_ref_clk_freq_raw=cells(host["dev-ref-clk-freq"]),
                interconnects=buses, txeq_sha256={k: sha(v) for k, v in host.items()
                                                  if k.startswith("qcom,txeq-settings-")})


def collect(root, lib):
    reports = json.loads((ROOT / "evidence/firmware.json").read_bytes())
    result, matches = None, {}
    for version in ("31", "36"):
        report = reports[version]

        def read(name):
            data = (root / version / (name + ".dtb")).read_bytes()
            check(sha(data) == report["fdt_sha256"][name], "wrong UFS source " + name)
            return data

        overlay = read("dtbo-0")
        matches[version] = []
        for i in range(4):
            base = read(f"vendor_boot-{i}")
            tree = nodes(merge(lib, base, overlay))
            identity = [hex(v) for v in cells(tree["/"]["qcom,msm-id"])]
            check(identity == report["bases"][i]["msm_id"], "wrong SoC or revision")
            current = projection(tree)
            if result is None:
                result = current
            check(current == result, f"UFS mismatch {version}/{i}")
            matches[version].append(identity)
    return dict(base_and_overlay_hashes="firmware.json", matched_msm_ids=matches, resources=result)


def check_board(tree, evidence):
    ref = evidence["resources"]
    handles = references(tree)
    host, phy = tree[HOST], tree["/soc/phy@1d80000"]
    check(host["status"] == phy["status"] == b"disabled\0" and
          all("unixnu,adt-name" not in p for p in (host, phy)), "UFS activation")
    check(strings(phy["compatible"]) == ref["phy_compatible"] and
          strings(host["reset-names"]) == ref["reset_names"], "PHY or reset name")
    check(link(tree, handles, host["resets"], "#reset-cells") == ref["resets"] and
          link(tree, handles, host["reset-gpios"], "#gpio-cells") == ref["reset-gpios"],
          "UFS reset routing")
    check(link(tree, handles, host["iommus"], "#iommu-cells") ==
          ["/soc/iommu@2e00000", *ref["iommus"][1:]] and
          link(tree, handles, host["msi-parent"], "#msi-cells") == ref["msi_parent"],
          "UFS SMMU or MSI routing")
    check("memory-region" not in host and not any(k.endswith("-supply") for p in (host, phy) for k in p),
          "unexpected UFS reservation or supply")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="local parent of the 31 and 36 DTB directories")
    parser.add_argument("--libfdt", default=find_library("fdt") or find_library("libfdt-1.dll"))
    args = parser.parse_args()
    if not args.libfdt:
        parser.error("specify the path to libfdt with --libfdt")
    record = collect(args.root, load_libfdt(args.libfdt))
    print(json.dumps(record, indent=2, sort_keys=True))

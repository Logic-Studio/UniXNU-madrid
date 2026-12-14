"""Derive a reviewable hardware inventory from known offline Madrid images."""
import argparse
import json
from pathlib import Path
import re
import struct

from extract import PARTS, check, sha


def nodes(data):
    """Read the v17 structure block and preserve property bytes, including empty flags."""
    magic, size, start, names, _, version, _, _, nstrings, length = struct.unpack_from(">10I", data)
    check(magic == 0xd00dfeed and size == len(data) and version == 17, "bad FDT")
    strings = data[names:names + nstrings]
    block = data[start:start + length]
    pos, stack, tree = 0, [], {}
    while pos < len(block):
        token, = struct.unpack_from(">I", block, pos)
        pos += 4
        if token == 1:
            end = block.index(0, pos)
            stack.append(block[pos:end].decode())
            pos = (end + 4) & ~3
            tree["/".join(stack) or "/"] = {}
        elif token == 2:
            stack.pop()
        elif token == 3:
            n, key = struct.unpack_from(">II", block, pos)
            pos += 8
            name = strings[key:strings.index(0, key)].decode()
            check(pos + n <= len(block), "short property")
            tree["/".join(stack) or "/"][name] = block[pos:pos + n]
            pos = (pos + n + 3) & ~3
        elif token == 9 and not stack:
            return tree
        elif token != 4:
            raise ValueError("bad structure token")
    raise ValueError("missing FDT end")


def cells(value):
    return [x for x, in struct.iter_unpack(">I", value)]


def strings(value):
    return value.rstrip(b"\0").decode().split("\0")


def memory(tree):
    res = tree["/reserved-memory"]
    check(cells(res["#address-cells"]) == cells(res["#size-cells"]) == [2], "cell width")
    fixed, dynamic, other = {}, {}, []
    for path, d in sorted(tree.items()):
        if not path.startswith("/reserved-memory/") or path.count("/") != 2:
            continue
        name = path.rsplit("/", 1)[1]
        if "reg" in d:
            start, size = struct.unpack(">QQ", d["reg"])
            check(start and size and start + size <= 2**64, "invalid reservation")
            fixed[name] = dict(start=hex(start), end_exclusive=hex(start + size),
                               size=hex(size), no_map="no-map" in d)
        elif "size" in d:
            dynamic[name] = {k: [hex(v) for v, in struct.iter_unpack(">Q", d[k])]
                             for k in ("size", "alignment", "alloc-ranges") if k in d}
        else:
            other.append(name)
    regions = sorted((int(v["start"], 16), int(v["end_exclusive"], 16), k)
                     for k, v in fixed.items())
    overlaps = [[name, key] for i, (_, end, name) in enumerate(regions)
                for start, _, key in regions[i + 1:] if start < end]
    dram = {p: [hex(a) for a, in struct.iter_unpack(">Q", d["reg"])]
            for p, d in tree.items() if d.get("device_type") == b"memory\0"}
    return dict(usable_ram=None, memory_reg_pairs=dram, fixed=fixed,
                overlaps=overlaps, dynamic=dynamic, other=other)


def hardware(tree):
    handles = {d["phandle"]: p for p, d in tree.items() if "phandle" in d}
    records = {}
    for path, d in sorted(tree.items()):
        name = path.rsplit("/", 1)[1]
        if not re.fullmatch(
                r"cpu@[0-7]00|cpu@0|psci|timer|interrupt-controller@17000000|"
                r"ufshc@1d84000|apps-smmu@2e00000|kgsl-smmu@3da0000|"
                r"serial@a9c000|qcom,mdss_mdp@0|qcom,mdss_dsi_(ctrl|phy).@.|"
                r"qcom,dsi-display-(primary|secondary)|spi@1a8[04]000|goodix_gt.*@0|"
                r"bq27z561.*@55|dwc3@a600000|qcom,cnss-fig@b0000000|bt_fig|"
                r"pinctrl@f000000|pmk8850@0|arbiter@c400000|tfa98xx_[123]@3[456]|"
                r"lpass-cdc|pcie@1c00000|pcie@1c18000", name):
            continue
        row = {}
        for key in ("compatible", "reg-names", "status", "method", "enable-method"):
            if key in d:
                row[key] = strings(d[key])
        for key in ("reg", "clock-frequency", "#interrupt-cells", "redistributor-stride",
                    "spi-max-frequency", "goodix,max-x", "goodix,max-y"):
            if key in d:
                row[key] = [hex(c) for c in cells(d[key])]
        if "interrupts" in d:
            row["interrupt_cells_total"] = len(cells(d["interrupts"]))
        if "interrupts" in d and len(d["interrupts"]) <= 48:
            row["interrupts"] = [hex(c) for c in cells(d["interrupts"])]
        for key in ("iommus", "goodix,irq-gpio", "goodix,reset-gpio"):
            if key in d:
                row[key] = [handles[d[key][:4]], *cells(d[key][4:])]
        for key in ("qcom,dsi-ctrl", "qcom,dsi-phy"):
            if key in d:
                row[key] = [handles[x] for x, in struct.iter_unpack(">4s", d[key])]
        records[path] = row

    panels = {}
    for p, d in tree.items():
        if "mdss_dsi_madrid_" in p and "qcom,mdss-dsi-panel-width" in d:
            mode = [cells(d["qcom,mdss-dsi-panel-" + key])[0]
                    for key in ("width", "height", "framerate")]
            panels.setdefault(p.split("/")[3], []).append(mode)
    return dict(controllers=records, panel_timings={k: sorted(v) for k, v in panels.items()})


def partition(path):
    data = path.read_bytes()
    result = dict(bytes=len(data), sha256=sha(data))
    if path.stem in ("boot", "init_boot"):
        kernel, ramdisk, _, header = struct.unpack_from("<4I", data, 8)
        check(data[:8] == b"ANDROID!" and struct.unpack_from("<I", data, 40)[0] == 4,
              "expected Android v4")
        result.update(header_version=4, header_bytes=header, kernel=kernel, ramdisk=ramdisk)
        if kernel:
            body = data[4096:4096 + kernel]
            check(body[56:60] == b"ARMd", "ARM64 Image header")
            result.update(kernel_sha256=sha(body), image_flags=hex(struct.unpack_from("<Q", body, 24)[0]),
                          banner=re.search(rb"Linux version [^ ]+", body).group().decode())
    if path.stem == "vendor_boot":
        size, = struct.unpack_from("<I", data, 24)
        header, dtb, _, table, count, stride, config = struct.unpack_from("<IIQ4I", data, 2096)
        check((header, count, stride, table) == (2128, 3, 108, 324), "ramdisk table")
        offset = 4096 + ((size + 4095) & ~4095)
        start = offset + ((dtb + 4095) & ~4095)
        fragments = []
        for i in range(count):
            length, pos, kind, name = struct.unpack_from("<III32s", data, start + stride * i)
            fragments.append(dict(name=name.rstrip(b"\0").decode(), type=kind, size=length, offset=pos))
        result.update(dtb_offset=offset, dtb_bytes=dtb, bootconfig_bytes=config, fragments=fragments)
    if path.stem == "vendor_dlkm":
        check(data[1024:1028] == bytes.fromhex("e2e1f5e0"), "EROFS magic")
        result.update(vermagic_hits=sorted({m.decode() for m in re.findall(rb"vermagic=([A-Za-z0-9._-]+) SMP", data)}),
                      module_name_hits=[n for n in ("xiaomi_touch", "goodix_core", "goodix_core_9926",
                                                   "msm_kgsl", "msm_drm", "bq27z561", "qca_cld3_fig")
                                        if (n + ".ko").encode() in data])
    return result


def describe(root):
    meta = {p: partition(root / (p + ".img")) for p in sorted(PARTS)}
    dtbo = nodes((root / "dtbo-0.dtb").read_bytes())["/"]
    pairs = list(struct.iter_unpack(">II", dtbo["qcom,msm-id"]))
    ids = {k: [hex(n) for n in cells(dtbo[k])] for k in ("qcom,board-id", "xiaomi,miboard-id")}
    bases, resources, maps = [], [], []
    for i in range(4):
        base = nodes((root / f"vendor_boot-{i}.dtb").read_bytes())["/"]
        pair = struct.unpack(">II", base["qcom,msm-id"])
        check(pair in pairs, "base missing from DTBO")
        tree = nodes((root / f"merged-{i}.dtb").read_bytes())
        gpu = tree["/soc/qcom,kgsl-3d0@3d00000"]
        bases.append(dict(index=i, model=strings(base["model"])[0], msm_id=list(map(hex, pair)),
                          chipid=hex(cells(gpu["qcom,chipid"])[0]), gpu=strings(gpu["compatible"])[0],
                          gpu_reg=[hex(c) for c in cells(gpu["reg"])],
                          gpu_interrupts=cells(gpu["interrupts"])))
        resources.append(hardware(tree))
        maps.append(memory(tree))
    counts = {prefix: len(list(root.glob(prefix + "-*.dtb")))
              for prefix in ("uefi_dtb", "xbl_config", "cpucp_dtb")}
    check(counts == {"uefi_dtb": 12, "xbl_config": 10, "cpucp_dtb": 1}, "unexpected FDT count")
    blobs = {p.stem: sha(p.read_bytes()) for p in root.glob("*.dtb") if not p.stem.startswith("merged")}
    return dict(partitions=meta, fdt_sha256=blobs, overlay_id=ids, bases=bases), resources, maps


def inventory(folder, out):
    reports, resources, maps = {}, [], []
    for version in ("31", "36"):
        reports[version], hw, mem = describe(folder / version)
        resources.extend(hw)
        maps.extend(mem)
    check(all(m == maps[0] for m in maps), "memory differs across candidates")
    check(all(h == resources[0] for h in resources), "controller details differ across candidates")
    out.mkdir(exist_ok=False, parents=True)
    for filename, data in [("firmware", reports), ("hardware", resources[0]), ("memory-map", maps[0])]:
        (out / (filename + ".json")).write_bytes((json.dumps(data, indent=2, sort_keys=True) + "\n").encode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, help="parent of 31/ and 36/ created by trees.py")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    inventory(args.folder, args.out)

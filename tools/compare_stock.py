"""Compare a new board DTB with the same revision of the original Madrid full OTA."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from check_board import UPSTREAM
from reservations import render
from stock import merge
from wiring import DEVICE, header, index, read_tree, require


def one(nodes, compatible, **cells):
    matches = [n for n in nodes if compatible in n.strings("compatible")
               and all(n.cells(k) == v for k, v in cells.items())]
    require(len(matches) == 1, f"ambiguous {compatible} {cells}")
    return matches[0]


def compare(board, stock, overlay):
    nodes, local = index(board)
    raw, original = index(stock)
    counts = {}

    def match(group, left, right, keys):
        for key in keys.split():
            require(key in left.properties and left.properties[key] == right.properties.get(key),
                    group + " " + left.name + "/" + key)
            counts[group] = counts.get(group, 0) + 1

    def pins(group, dst, src, key):
        l, r = dst.cells(key), src.cells(key)
        require(l[1:] == r[1:] and local[l[0]].cells("reg") == original[r[0]].cells("reg")
                and "qcom,art-tlmm" in original[r[0]].strings("compatible"), key)
        counts[group] += 1

    def links(group, dst, src, key, width):
        a, b = dst.cells(key), src.cells(key)
        require(a and len(a) == len(b) and not len(a) % width, group + " group width")
        for i in range(0, len(a), width):
            l, r = local[a[i]], original[b[i]]
            require(l.strings("compatible")[0] == r.strings("compatible")[0]
                    and l.cells("reg") == r.cells("reg") and a[i+1:i+width] == b[i+1:i+width], key)
            counts[group] += 1

    require(header(board) == (DEVICE / "drivers/MadridWiring.inc").read_text("utf8"), "stale header")
    require(render(stock) == (DEVICE / "dts/madrid-reserved.dtsi").read_text("utf8"), "stock reservations")
    match("board", board, stock, "qcom,msm-id")
    match("board", board, overlay, "qcom,board-id xiaomi,miboard-id")
    group = "display"
    for side, chip, count in (("primary", 9926, 5), ("secondary", 9615, 1)):
        ds = nodes["/display-" + side]
        vendor = raw["/soc/qcom,dsi-display-" + side]
        match(group, ds, vendor, "qcom,panel-te-source")
        pins(group, ds, vendor, "qcom,platform-te-gpio")
        for key in ("qcom,dsi-ctrl", "qcom,dsi-phy"):
            require([local[h].cells("reg")[:2] for h in ds.cells(key)] ==
                    [original[h].cells("reg")[:2] for h in vendor.cells(key)], key)
        target, source = [one(m.values(), f"goodix,gt{chip}") for m in (nodes, raw)]
        match("touch", target.parent, source.parent, "reg interrupts")
        match("touch", target, source, "reg interrupts spi-max-frequency goodix,config-name goodix,firmware-name "
              "goodix,max-x goodix,max-y goodix,panel-max-p goodix,panel-max-w goodix,support-super-resolution "
              "goodix,default-thp-config-name goodix,irq-flags")
        for prop in ("goodix,irq-gpio", "goodix,reset-gpio", "goodix,tpsync-gpio"):
            if prop in source.properties:
                pins("touch", target, source, prop)
        panels = [original[v] for v in source.cells("panel") if "dsi_madrid_" in original[v].name]
        require(len(panels) == count, "panel alternatives")
        for panel in panels:
            match(group, ds, panel, "mi,panel-id qcom,mdss-dsi-bpp")
            require(ds.properties.get("qcom,mdss-dsi-lane-map") ==
                    panel.properties.get("qcom,mdss-dsi-lane-map"), "DSI lane order")
            require({p for p in ds.properties if p.startswith("qcom,mdss-dsi-lane-")} ==
                    {p for p in panel.properties if p.startswith("qcom,mdss-dsi-lane-")}, "DSI lane mask")
            modes = [n for n in panel.walk() if "qcom,mdss-dsi-panel-framerate" in n.properties]
            require(sorted({m.scalar("qcom,mdss-dsi-panel-framerate") for m in modes}) ==
                    ds.cells("xiaomi,refresh-rates-hz"), "display refresh rates")
            for mode in modes:
                require([mode.scalar("qcom,mdss-dsi-panel-" + k) for k in ("width", "height")] ==
                        ds.cells("xiaomi,panel-size"), "panel geometry")
                keys = [k for k in ds.properties if k.startswith("qcom,mdss-")
                        and "dsi-lane-" not in k and k != "qcom,mdss-dsi-bpp"]
                match(group, ds, mode, " ".join(keys))
                counts["timing_records"] = counts.get("timing_records", 0) + 1
    for addr in (0x34, 0x35, 0x36, 0x5a):
        motor = addr == 0x5a
        binding = "awinic,haptic_hv" if motor else "tfa,tfa98xx"
        dst, src = [one(m.values(), binding, reg=[addr]) for m in (nodes, raw)]
        match("audio", dst.parent, src.parent, "reg interrupts")
        match("audio", dst, src, "f0_pre mode aw8693xs_f0_cali_percent" if motor else "reset-polarity")
        for prop in ("reset-gpio", "spk-sw-gpio", "irq-gpio"):
            if prop in src.properties:
                pins("audio", dst, src, prop)
    shared = set()
    for number in range(4):
        dst, src = [one(m.values(), "qcom,cam-i2c-sensor", **{"cell-index": [number]}) for m in (nodes, raw)]
        match("camera", dst.parent, src.parent, "reg interrupts")
        match("camera", dst, src, "reg csiphy-sd-index sensor-position-roll")
        require(len(dst.cells("led-flash-src")) == len(src.cells("led-flash-src")), "flash presence")
        if src.cells("led-flash-src"):
            lamp, reference = local[dst.scalar("led-flash-src")], original[src.scalar("led-flash-src")]
            match("camera", lamp, reference, "cell-index")
            led, ref = local[lamp.scalar("leds")], original[reference.scalar("leds")]
            shared.add((lamp.scalar("leds"), reference.scalar("leds")))
            match("camera", led, ref, "led-sources flash-max-microamp led-max-microamp flash-max-timeout-us")
            match("camera", led.parent, ref.parent, "reg compatible")
            match("camera", led.parent.parent, ref.parent.parent, "reg")
    require(len(shared) == 1, "single shared LED")
    for kind in ("vidc-v2", "adsp-pas", "modem-pas"):
        dst, src = [one(m.values(), "qcom,art-" + kind) for m in (nodes, raw)]
        match(kind, dst, src, "reg clock-names")
        links(kind, dst, src, "clocks", 2)
        require([local[v].name for v in dst.cells("memory-region")] ==
                [original[v].name.replace("_", "-") for v in src.cells("memory-region")], "memory banks")
        if kind == "vidc-v2":
            match(kind, dst, src, "interrupts reset-names power-domain-names")
            for prop in ("resets", "power-domains"):
                links(kind, dst, src, prop, 2)
            for cb in [n for n in dst.children if "iommus" in n.properties]:
                other = one(src.children, cb.strings("compatible")[0])
                links(kind, cb, other, "iommus", 3)
                match(kind, cb, other, "qcom,iova-max-align-shift dma-coherent")
                def ranges(node, handles):
                    values = handles[node.scalar("memory-region")].cells("iommu-addresses")
                    return [values[i+1:i+5] for i in range(0, len(values), 5) if handles[values[i]] is node]
                require(ranges(cb, local) == ranges(other, original), "VIDC IOVA exclusions")
        else:
            match(kind, dst, src, "firmware-name interrupt-names qcom,smem-state-names")
            remote = kind.split("-")[0]
            target, source = nodes["/smp2p-" + remote], raw["/soc/qcom,smp2p-" + remote]
            match(kind, target, source, "qcom,smem qcom,local-pid qcom,remote-pid interrupts")
            links(kind, target, source, "mboxes", 3)
            for proc, handles, pair in ((dst, local, target), (src, original, source)):
                irqs = proc.cells("interrupts-extended")
                offset = 1 + handles[irqs[0]].scalar("#interrupt-cells")
                require(all(handles[h].parent is pair for h in irqs[offset::3])
                        and handles[proc.cells("qcom,smem-states")[0]].parent is pair, "SMP2P domain")
            a, b = dst.cells("interrupts-extended"), src.cells("interrupts-extended")
            require(local[a[0]].cells("reg") == original[b[0]].cells("reg") and len(a) == len(b)
                    and a[1:offset] == b[1:offset] and a[offset+1::3] == b[offset+1::3]
                    and a[offset+2::3] == b[offset+2::3], "PAS notifications")
    dst, src = nodes["/soc/ufshc@1d84000"], raw["/soc/ufshc@1d84000"]
    match("ufs", dst, src, "reg interrupts")
    pins("ufs", dst, src, "reset-gpios")
    links("ufs", dst, src, "resets", 2)
    links("ufs", dst, src, "iommus", 3)
    dst, src = [one(m.values(), "qcom,adreno-gpu-gen8-11-1") for m in (nodes, raw)]
    match("gpu", dst, src, "reg interrupts interrupt-names qcom,chipid qcom,gpu-model qcom,ubwc-mode "
          "qcom,min-access-length")
    match("gpu", nodes["/soc/iommu@3da0000"], raw["/soc/kgsl-smmu@3da0000"],
          "reg compatible #iommu-cells qcom,use-3-lvl-tables dma-coherent")
    for context in ("user", "lpac"):
        target = nodes["/gpu-contexts/gfx3d-" + context]
        source = raw["/soc/qcom,kgsl-iommu@3da0000/gfx3d_" + context]
        match("gpu", target, source, "compatible qcom,iommu-dma")
        links("gpu", target, source, "iommus", 3)
    return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dtb", type=Path)
    parser.add_argument("stock", type=Path, help="directory created by stock.py")
    args = parser.parse_args()
    paths = [args.dtb, args.stock / "merged-0.dtb", args.stock / "madrid.dtbo"]
    blobs = [path.read_bytes() for path in paths]
    pins = json.loads((DEVICE / "evidence/stock.json").read_bytes())
    require(sha256(blobs[-1]).hexdigest() == pins["overlay_sha256"], "stock overlay")
    base = (args.stock / "base-0.dtb").read_bytes()
    require(sha256(base).hexdigest() == pins["bases"][0], "stock FDT")
    require(merge(base, blobs[-1]) == blobs[1], "stale or modified merged FDT")
    counts = compare(*(read_tree(data, UPSTREAM) for data in blobs))
    print(json.dumps(counts, indent=2))

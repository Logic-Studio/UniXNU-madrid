"""Compare a new board DTB with the same revision of the original Madrid full OTA."""
import argparse
import json
from pathlib import Path

from check_board import UPSTREAM
from reservations import render
import power
import speaker
import wireless
import adreno
import camera_bus
from stock import checked_merge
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

    def ranges(node, handles):
        values = handles[node.scalar("memory-region")].cells("iommu-addresses")
        require(values and len(values) % 5 == 0, "IOVA exclusions")
        return [values[i+1:i+5] for i in range(0, len(values), 5) if handles[values[i]] is node]

    require(header(board) == (DEVICE / "drivers/MadridWiring.inc").read_text("utf8"), "stale header")
    audio = speaker.graph(board)
    require(audio == speaker.graph(stock, stock=True), "stock sound card, GPR, TDM, DMA or haptic metadata")
    counts["audio_transport"] = len(audio)
    require(render(stock) == (DEVICE / "dts/madrid-reserved.dtsi").read_text("utf8"), "stock reservations")
    supplies = power.graph(board)
    require(supplies == power.graph(stock, stock=True), "regulators or supply links")
    counts["regulators"] = len(supplies[0])
    radio = wireless.graph(board)
    require(radio == wireless.graph(stock, stock=True), "FIG provider, range or regulator configuration drift")
    counts["wireless"] = len(radio[0])
    match("board", board, stock, "qcom,msm-id")
    match("board", board, overlay, "qcom,board-id xiaomi,miboard-id")
    mdp, vendor_mdp = nodes["/soc/display-controller@9800000"], raw["/soc/qcom,mdss_mdp@0"]
    sde, vendor_sde = nodes["/display-iommu"], raw["/soc/qcom,smmu_sde_unsec_cb"]
    match("sde", mdp, vendor_mdp, "reg reg-names compatible qcom,sde-hw-version "
          "qcom,hw-fence-sw-version qti,smmu-proxy-cb-id")
    match("sde", sde, vendor_sde, "compatible dma-coherent")
    links("sde", sde, vendor_sde, "iommus", 3)
    require(ranges(sde, local) == ranges(vendor_sde, original), "nonsecure SDE IOVA exclusions")
    require([original[v] for v in vendor_mdp.cells("connectors")[:3]] == [
        raw["/soc/qcom,dsi-display-primary"], raw["/soc/qcom,dsi-display-secondary"], vendor_sde],
        "SDE connector order")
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
        primary = side == "primary"
        panel_keys = ("mi,panel-id", "qcom,mdss-dsi-bpp", "qcom,mdss-pan-physical-width-dimension",
                      "qcom,mdss-pan-physical-height-dimension", "qcom,mdss-dsi-panel-type",
                      "qcom,dsi-phy-num" if primary else "qcom,dsi-sec-phy-num")
        pps = "qcom,mdss-dsi-panel-skip-pps-update"
        expected = list(zip(ds.cells("xiaomi,refresh-rates-hz"), ds.cells("xiaomi,mode-indices"), strict=True))
        for panel in panels:
            match(group, ds, panel, " ".join(panel_keys))
            require(ds.properties.get(pps) == panel.properties.get(pps), "DSI PPS policy")
            require(ds.properties.get("qcom,mdss-dsi-lane-map") ==
                    panel.properties.get("qcom,mdss-dsi-lane-map"), "DSI lane order")
            require({p for p in ds.properties if p.startswith("qcom,mdss-dsi-lane-")} ==
                    {p for p in panel.properties if p.startswith("qcom,mdss-dsi-lane-")}, "DSI lane mask")
            modes = [n for n in panel.walk() if "qcom,mdss-dsi-panel-framerate" in n.properties]
            normal, qsync = [], []
            for mode in modes:
                identity = (mode.scalar("qcom,mdss-dsi-panel-framerate"), mode.scalar("cell-index"))
                if "mi,mdss-dsi-ddic-mode" in mode.properties:
                    require(mode.strings("mi,mdss-dsi-ddic-mode") == ["qsync"] and
                            mode.scalar("qcom,mdss-dsi-h-sync-skew") == 0xfc01, "DSI QSync mode")
                    qsync.append(identity)
                else:
                    require(mode.scalar("qcom,mdss-dsi-h-sync-skew") == 0, "DSI nominal skew")
                    normal.append(identity)
                require([mode.scalar("qcom,mdss-dsi-panel-" + k) for k in ("width", "height")] ==
                        ds.cells("xiaomi,panel-size"), "panel geometry")
                keys = [k for k in ds.properties if k.startswith("qcom,mdss-")
                        and "dsi-lane-" not in k and k not in panel_keys and k != pps]
                keys.extend(("qcom,display-topology", "qcom,compression-mode"))
                for key in ("qcom,panel-roi-alignment", "qcom,partial-update-enabled", "qcom,mdss-dsc-rc-override_v1"):
                    require(ds.properties.get(key) == mode.properties.get(key), "DSI " + key)
                match(group, ds, mode, " ".join(keys))
                counts["timing_records"] = counts.get("timing_records", 0) + 1
            require(sorted(normal) == expected and qsync == ([(120, 5)] if primary else []),
                    "nominal and QSync refresh identities")
            counts["nominal_modes"] = counts.get("nominal_modes", 0) + len(normal)
            counts["qsync_modes"] = counts.get("qsync_modes", 0) + len(qsync)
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
            match(kind, dst, src, "interrupts reset-names power-domain-names interconnect-names")
            links(kind, dst, src, "interconnects", 2)
            vcc = "/soc/clock-controller@20f0000"
            match(kind, nodes[vcc], raw[vcc], "compatible reg reg-name clock-names")
            links(kind, nodes[vcc], raw[vcc], "clocks", 2)
            for prop in ("resets", "power-domains"):
                links(kind, dst, src, prop, 2)
            for cb in [n for n in dst.children if "iommus" in n.properties]:
                other = one(src.children, cb.strings("compatible")[0])
                links(kind, cb, other, "iommus", 3)
                match(kind, cb, other, "qcom,iova-max-align-shift dma-coherent")
                require(ranges(cb, local) == ranges(other, original), "VIDC IOVA exclusions")
        else:
            match(kind, dst, src, "firmware-name interrupt-names qcom,smem-state-names")
            remote = kind.split("-")[0]
            target, source = nodes["/smp2p-" + remote], raw["/soc/qcom,smp2p-" + remote]
            match(kind, target, source, "qcom,smem qcom,local-pid qcom,remote-pid interrupts")
            for name in ("master-kernel", "slave-kernel"):
                match(kind, nodes["/smp2p-" + remote + "/" + name],
                      raw["/soc/qcom,smp2p-" + remote + "/" + name], "qcom,entry-name")
            links(kind, target, source, "mboxes", 3)
            left, right = [[n for n in proc.children if n.name == "glink-edge"] for proc in (dst, src)]
            require(len(left) == len(right) == 1, "GLINK edge")
            a, b = left[0], right[0]
            match(kind, a, b, "qcom,remote-pid label qcom,glink-label transport mbox-names interrupts")
            links(kind, a, b, "mboxes", 3)
            links(kind, a, b, "interrupt-parent", 1)
            channel = f"qcom,{remote}_qrtr"
            endpoint, reference = ([n for n in edge.children if n.name == channel] for edge in (a, b))
            require(len(endpoint) == len(reference) == 1, "QRTR endpoint")
            keys = ("qcom,ch-sched-rt qcom,net-id qcom,no-wake-svc" if remote == "adsp"
                    else "qcom,low-latency")
            match(kind, endpoint[0], reference[0], "qcom,glink-channels qcom,intents " + keys)
            for key in ("qcom,ch-sched-rt", "qcom,net-id", "qcom,no-wake-svc", "qcom,low-latency"):
                require(endpoint[0].properties.get(key) == reference[0].properties.get(key), "QRTR flags")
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
    match("ufs", dst, src, "reg reg-names interrupts phy-names dma-coherent dev-ref-clk-freq "
          "qcom,iommu-dma qcom,iommu-msi-size reset-names interconnect-names")
    pins("ufs", dst, src, "reset-gpios")
    links("ufs", dst, src, "iommus", 3)
    links("ufs", dst, src, "interconnects", 2)
    links("ufs", dst, src, "phys", 1)
    links("ufs", dst, src, "depends-on-supply", 1)
    links("ufs", local[dst.cells("interconnects")[0]], original[src.cells("interconnects")[0]], "clocks", 2)
    for bus, handles in ((dst, local), (src, original)):
        reserve = handles[bus.scalar("memory-region")].cells("iommu-addresses")
        require(handles[reserve[0]] is bus and reserve[1:] == [0, 0, 0, 4096], "UFS null IOVA reservation")
    dev_opp, ref_opp = local[dst.scalar("operating-points-v2")], original[src.scalar("operating-points-v2")]
    require(len(dev_opp.children) == len(ref_opp.children) == 2, "UFS operating point count")
    for opp in dev_opp.children:
        other, = [n for n in ref_opp.children if n.name == opp.name]
        match("ufs", opp, other, "opp-hz opp-level")

    def ufs_clocks(bus, handles):
        cells, entries = bus.cells("clocks"), []
        while cells:
            provider = handles[cells.pop(0)]
            width = provider.scalar("#clock-cells")
            require(width in (0, 1) and width <= len(cells), "UFS clock specifier")
            fixed = provider.strings("clock-output-names") if not width else []
            entries.append((provider.strings("compatible")[0], provider.cells("reg"), fixed, cells[:width]))
            cells = cells[width:]
        require(len(entries) == len(bus.strings("clock-names")) == 9, "UFS clock count")
        return entries

    for left, right in ((dst, src), (local[dst.scalar("phys")], original[src.scalar("phys")])):
        match("ufs", left, right, "clock-names lanes-per-direction")
        links("ufs", left, right, "power-domains", 2)
        links("ufs", left, right, "resets", 2)
        require(ufs_clocks(left, local) == ufs_clocks(right, original), "UFS clock routing")
        counts["ufs"] += 9
    gpu, tables = adreno.graph(board)
    require((gpu, tables) == adreno.graph(stock, stock=True), "Adreno resources, pools or bins")
    counts["gpu"] = len(gpu)
    counts["gpu_pools"] = len(tables[1])
    counts["gpu_levels"] = sum(len(b[-1]) for b in tables[2])
    require(camera_bus.render(board) == camera_bus.render(stock, True), "camera bus or attachment drift")
    votes = camera_bus.power_votes(index(board))
    require(votes == camera_bus.power_votes(index(stock), True), "camera power requests")
    counts["camera_clients"] = len(camera_bus.consumers())
    counts["camera_supplies"] = sum(len(items) for items in votes.values())
    return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dtb", type=Path)
    parser.add_argument("stock", type=Path, help="directory created by stock.py")
    args = parser.parse_args()
    blobs = [args.dtb.read_bytes(), *checked_merge(args.stock)]
    counts = compare(*(read_tree(data, UPSTREAM) for data in blobs))
    print(json.dumps(counts, indent=2))

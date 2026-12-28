"""Compile the board, validate its provider links, then generate the kernel's endpoint table."""
from pathlib import Path
import json
import subprocess
import sys
import tomllib

DEVICE = Path(__file__).resolve().parents[1]


def require(ok, field):
    if not ok:
        raise ValueError(f"Madrid hardware mismatch: {field}")


def compile_tree(source, soc, output):
    args = ["dtc", "-I", "dts", "-O", "dtb", "-i", DEVICE / "dts", "-i", soc / "dts",
            "-o", output, source]
    result = subprocess.run(args, capture_output=True)
    if result.returncode or result.stderr:
        raise ValueError(result.stderr.decode(errors="replace"))
    return output.read_bytes()


def read_tree(data, upstream):
    sys.path.insert(0, str(upstream.resolve() / "scripts"))
    from unixnu.devicetree import read_fdt
    return read_fdt(data)


def index(tree):
    def path(node):
        return path(node.parent).rstrip("/") + "/" + node.name if node.parent else "/"
    nodes, ids = {}, {}
    for n in tree.walk():
        p = path(n)
        require(p not in nodes, p)
        nodes[p] = n
        if "phandle" in n.properties:
            h = n.scalar("phandle")
            require(0 < h < 0xffffffff and h not in ids, "duplicate/invalid phandle")
            ids[h] = n
    return nodes, ids


def endpoints(tree):
    from speaker import graph as audio_graph
    from wireless import graph as wireless_graph
    wireless_graph(tree)
    audio_graph(tree)
    nodes, ids = index(tree)

    def node(p, compatible):
        n = nodes[p]
        require(compatible in n.strings("compatible"), p + " compatible")
        return n

    def props(n, **expected):
        for name, value in expected.items():
            require(n.cells(name) == value, n.name + "/" + name)

    def links(n, key, *paths):
        values = n.cells(key)
        require(len(values) == len(paths) and all(ids.get(v) is nodes[p] for v, p in zip(values, paths)),
                n.name + "/" + key)

    def gpio(n, key, line, flags):
        h, pin, mode = n.cells(key)
        require(ids[h] is tlmm and (line, flags) == (pin, mode), n.name + "/" + key)

    def providers(n, key, *groups):
        expected = []
        for provider, *args in groups:
            expected.extend([provider.scalar("phandle"), *args])
        require(n.cells(key) == expected, n.name + "/" + key)

    require(tree.strings("compatible")[0] == "xiaomi,madrid", "root device")
    props(tree, **{"qcom,board-id": [0x10008, 0], "xiaomi,miboard-id": [1, 0],
                   "qcom,msm-id": [707, 0x20000]})
    cpus = nodes["/cpus"]
    require([n.cells("reg") for n in cpus.children] == [[0, i << 8] for i in range(8)], "CPU addresses")
    require([n.name for n in cpus.children if n.enabled()] == ["cpu@0"], "unverified secondary CPU")
    require(cpus.scalar("timebase-frequency") == nodes["/timer"].scalar("clock-frequency") == 19200000,
            "architected timer")
    require(nodes["/psci"].strings("method") == ["smc"], "PSCI conduit")
    gic = node("/soc/interrupt-controller@17000000", "arm,gic-v3")
    props(gic, reg=[0, 0x17000000, 0, 0x10000, 0, 0x17080000, 0, 0x200000])
    tlmm = node("/soc/pinctrl@f000000", "qcom,art-tlmm")
    for p, n in nodes.items():
        require(n.strings("device_type") != ["memory"], "unverified physical RAM")
        if n.enabled() and "unixnu,adt-name" in n.properties:
            require(n is gic or n is nodes["/timer"], "unexpected hardware export " + p)
        if (p.startswith("/soc/") or p.startswith("/smp2p-")) and n is not gic:
            require(n.strings("status") == ["disabled"], "unqualified controller " + p)

    ufs = node("/soc/ufshc@1d84000", "qcom,ufshc")
    links(ufs, "phys", "/soc/phy@1d80000")
    phy = node("/soc/phy@1d80000", "qcom,ufs-phy-qmp-v5-art")
    gpio(ufs, "reset-gpios", 226, 1)
    links(ufs, "depends-on-supply", "/soc/iommu@2e00000")
    links(ufs, "memory-region", "/ufshc-dma-resv-region")
    providers(nodes["/ufshc-dma-resv-region"], "iommu-addresses", (ufs, 0, 0, 0, 4096))
    providers(ufs, "interconnects", (nodes["/soc/interconnect@f00000"], 65), (nodes["/interconnect-ufs-mc"], 514),
              (nodes["/soc/interconnect@31100000"], 3), (nodes["/interconnect-ufs-cfg"], 545))
    links(ufs, "operating-points-v2", "/ufshc-opp-table")
    opp = node("/ufshc-opp-table", "operating-points-v2")
    require(len(opp.children) == 2 and not opp.enabled(), "UFS passive OPPs")
    for level, hz, unipro in ((2, 100000000, 100000000), (6, 450000000, 403000000)):
        point = nodes[f"/ufshc-opp-table/opp-{hz}"]
        rates = [hz, 0, 0, unipro, unipro, 0, 0, 0, 0]
        require(not point.enabled() and point.scalar("opp-level") == level and
                point.cells("opp-hz") == [v for rate in rates for v in (0, rate)], "UFS clock table")
    gcc = nodes["/soc/clock-controller@100000"]
    rpmh = nodes["/soc/rsc@18900000/drv-2/clock-controller"]
    providers(ufs, "clocks", (gcc, 168), (gcc, 2), (gcc, 167), (gcc, 183), (gcc, 171), (rpmh, 4),
              (gcc, 181), (gcc, 177), (gcc, 179))
    providers(phy, "clocks", (rpmh, 0), (gcc, 174), (nodes["/soc/clock-controller@3b13040"], 2),
              (gcc, 178), (gcc, 180), (gcc, 182), (nodes["/clock-ufs-rx0"],),
              (nodes["/clock-ufs-rx1"],), (nodes["/clock-ufs-tx0"],))
    providers(phy, "resets", (ufs, 0))
    providers(phy, "power-domains", (gcc, 4))
    providers(ufs, "power-domains", (gcc, 5))
    for key, target, args in [("resets", "/soc/clock-controller@100000", [31]),
                              ("iommus", "/soc/iommu@2e00000", [0x60, 0]),
                              ("msi-parent", "/soc/interrupt-controller@17000000/msi-controller@17040000", [0x60])]:
        h, *values = ufs.cells(key)
        require(ids[h] is nodes[target] and values == args, "UFS " + key)

    mdp = node("/soc/display-controller@9800000", "qcom,sde-kms-hfi")
    sde = node("/display-iommu", "qcom,smmu_sde_unsec")
    limits = nodes["/display-iommu-reservations"]
    links(mdp, "connectors", "/display-primary", "/display-secondary", "/display-iommu")
    props(mdp, **{"qcom,sde-hw-version": [0xe0000000], "qcom,hw-fence-sw-version": [1],
                  "qti,smmu-proxy-cb-id": [1]})
    providers(sde, "iommus", (nodes["/soc/iommu@2e00000"], 0x400, 2))
    links(sde, "memory-region", "/display-iommu-reservations")
    require(not (mdp.enabled() or sde.enabled() or limits.enabled())
            and sde.properties.get("dma-coherent") == b"", "SDE DMA")
    providers(limits, "iommu-addresses", (sde, 0, 0, 0, 0x20000), (sde, 0, 0xf8c94000, 0, 0x2ac8000))
    entries = limits.cells("iommu-addresses")
    sde_holes = [[start, start + length] for start, length in zip(entries[2::5], entries[4::5])]

    panels, timings, dsi_modes, dsi_phy = [], [], [], []
    for i, (side, width, height, spi, chip, irq, reset) in enumerate((
            ("primary", 1208, 2624, 0x1a80000, 9926, 158, 66),
            ("secondary", 596, 976, 0x1a84000, 9615, 174, 221))):
        p = "/display-" + side
        display = node(p, "qcom,dsi-display")
        require(not display.enabled() and display.strings("xiaomi,connector") == [f"DSI-{i + 1}"], side)
        props(display, **{"xiaomi,panel-size": [width, height], "qcom,panel-te-source": [i],
                          "xiaomi,refresh-rates-hz": [24, 30, 60, 90, 120]})
        links(display, "qcom,dsi-ctrl", "/soc/dsi@9ac0000", "/soc/dsi@9ac3000")
        links(display, "qcom,dsi-phy", "/soc/phy@9ac1000", "/soc/phy@9ac4000")
        gpio(display, "qcom,platform-te-gpio", 86 + i, 0)
        identity = [0x5132, (0x5042020a, 0x5342060a)[i]]
        require(display.cells("mi,panel-id") == identity, "DSI panel ID")
        physical = [display.scalar("qcom,mdss-pan-physical-" + axis + "-dimension")
                    for axis in ("width", "height")]
        require(physical == ([732, 1590], [378, 619])[i], "MDSS physical dimensions")
        lanes = [j for j in range(4) if f"qcom,mdss-dsi-lane-{j}-state" in display.properties]
        require(lanes == list(range((4, 2)[i])), "DSI lanes")
        timing = [display.scalar("qcom,mdss-" + suffix) for suffix in (
            "dsi-panel-clockrate", "mdp-transfer-time-us", "dsc-slice-width", "dsc-slice-height",
            "dsc-slice-per-pkt", "dsc-bit-per-component", "dsc-bit-per-pixel", "dsi-bpp",
            "dsi-h-front-porch", "dsi-h-back-porch", "dsi-h-pulse-width",
            "dsi-v-front-porch", "dsi-v-back-porch", "dsi-v-pulse-width")]
        blank = 32 if i else 64
        require(timing == [(1198000000, 640000000)[i], 7300, (604, 596)[i], 16, (2, 1)[i],
                           10, 8, 30, 64, blank, 32, blank, blank, 32], "DSC timing")
        indices = display.cells("xiaomi,mode-indices")
        require(indices == [4, 3, 2, 1, 0], "DSI mode identity")
        for hz, cell in zip(display.cells("xiaomi,refresh-rates-hz"), indices, strict=True):
            dsi_modes.append([i + 1, hz, cell])
        phy = ("qcom,dsi-phy-num", "qcom,dsi-sec-phy-num")
        version = display.scalar("qcom,mdss-dsc-version")
        raw = display.properties.get("qcom,mdss-dsi-panel-phy-timings")
        require(display.scalar(phy[i]) == i and phy[1-i] not in display.properties and
                raw == bytes.fromhex(("00270a0a1b190a0b0a020400200f", "001606051413060606020400140b")[i]),
                "DSI PHY selection and timing")
        dsi_phy.append(list(raw))
        require(display.strings("qcom,mdss-dsi-panel-type") == ["dsi_cmd_mode"] and
                display.strings("qcom,compression-mode") == ["dsc"] and
                display.cells("qcom,display-topology") == [2-i, 2-i, 1] and
                version == 0x11+i and display.cells("qcom,mdss-dsc-scr-version") == [0] and
                display.properties.get("qcom,mdss-dsc-block-prediction-enable") == b"",
                "DSI command compression")
        rc, skip = "qcom,mdss-dsc-rc-override_v1", "qcom,mdss-dsi-panel-skip-pps-update"
        require(display.properties.get(rc) == (b"", None)[i] and
                display.properties.get(skip) == (None, b"")[i], "DSC override and PPS policy")
        roi, partial = "qcom,panel-roi-alignment", "qcom,partial-update-enabled"
        if i == 0:
            require(display.strings(partial) == ["single_roi"] and
                    display.cells(roi) == [width, 16] * 3, "primary DSI region")
            rows = display.cells(roi)[1]
        else:
            require(roi not in display.properties and partial not in display.properties, "rear full frame")
            rows = height
        timings.append([*identity, len(lanes), 86 + i, *timing, rows, i, version,
                        int(rc in display.properties), int(skip in display.properties)])
        ts = node(f"/soc/spi@{spi:x}/touchscreen@0", f"goodix,gt{chip}")
        props(ts.parent, reg=[0, spi, 0, 0x4000])
        props(ts, reg=[0], interrupts=[irq, 0x2008], **{"spi-max-frequency": [15000000]})
        gpio(ts, "goodix,irq-gpio", irq, 0x2008)
        gpio(ts, "goodix,reset-gpio", reset, 0)
        if not i:
            gpio(ts, "goodix,tpsync-gpio", 223, 0)
        else:
            require("goodix,tpsync-gpio" not in ts.properties, "rear panel sync")
        props(ts, **{"goodix,panel-max-p": [4096], "goodix,panel-max-w": [255],
                     "goodix,irq-flags": [2], "goodix,support-super-resolution": [100]})
        links(ts, "interrupt-parent", "/soc/pinctrl@f000000")
        links(ts, "panel", p)
        firmware = ("goodix9926_firmware_madrid", "goodix_firmware_madrid_csot")[i]
        require(ts.strings("goodix,firmware-name") == [firmware], "Goodix firmware")
        axes = [ts.scalar("goodix,max-x"), ts.scalar("goodix,max-y")]
        require(axes == ([height, width] if i else [width, height]), "Goodix axes")
        panels.append([spi, ts.scalar("spi-max-frequency"), chip, width, height, *axes, irq, reset, *physical])

    audio = []
    for address, pin in ((0x34, 142), (0x35, 107), (0x36, 171)):
        amp = node(f"/soc/i2c@a8c000/amplifier@{address:x}", "tfa,tfa98xx")
        props(amp.parent, reg=[0, 0xa8c000, 0, 0x4000])
        props(amp, reg=[address])
        gpio(amp, "reset-gpio", pin, 0)
        switch = {0x34: 151, 0x35: 184}.get(address)
        if switch is None:
            require("spk-sw-gpio" not in amp.properties, "unexpected speaker switch")
        else:
            gpio(amp, "spk-sw-gpio", switch, 0)
        require(amp.scalar("reset-polarity") == 0, "amplifier polarity")
        audio.append([0xa8c000, address, pin, 0, switch or 0])
    motor = node("/soc/i2c@890000/haptics@5a", "awinic,haptic_hv")
    props(motor.parent, reg=[0, 0x890000, 0, 0x4000])
    props(motor, reg=[0x5a])
    gpio(motor, "irq-gpio", 97, 0)
    gpio(motor, "reset-gpio", 222, 0)
    require(motor.scalar("f0_pre") == 1300 and motor.properties["mode"] == b"\x05"
            and motor.properties["aw8693xs_f0_cali_percent"] == b"\x0a", "Awinic motor profile")
    audio.append([0x890000, 0x5a, 222, 97, 0])
    led_path = "/soc/arbiter@c400000/spmi@c426000/pmh0101@1/led-controller@ee00"
    led = node(led_path, "qcom,pmh0101-flash-led")
    props(led, reg=[0xee00])
    props(led.parent, reg=[1, 0])
    emitter = nodes[led_path + "/led-0"]
    props(emitter, **{"led-sources": [1], "flash-max-timeout-us": [300000],
                      "flash-max-microamp": [500000], "led-max-microamp": [500000]})
    import camera_bus
    cameras = []
    for i, (bus, address, csi, flash, roll) in enumerate(((0x1984000, 0x10, 3, 1, 90),
                                                         (0x884000, 0x10, 4, 0, 270),
                                                         (0x880000, 0x36, 2, 3, 90),
                                                         (0x1988000, 0x2d, 1, 2, 90))):
        cam = node(camera_bus.endpoint(i, "camera"), "qcom,cam-i2c-sensor")
        props(cam.parent, reg=[0, bus, 0, 0x4000])
        props(cam, reg=[address], **{"cell-index": [i], "csiphy-sd-index": [csi], "sensor-position-roll": [roll]})
        if flash:
            lamp = node(f"/camera-flash-{flash}", "qcom,camera-flash")
            links(cam, "led-flash-src", f"/camera-flash-{flash}")
            links(lamp, "leds", led_path + "/led-0")
            require(not lamp.enabled() and lamp.scalar("cell-index") == flash, "flash index")
        else:
            require("led-flash-src" not in cam.properties, "unexpected flash")
        cameras.append([bus, address, csi, flash, roll])
    require(camera_bus.render(tree) == camera_bus.TARGET.read_text("utf8"), "camera buses and attachments")
    gpu = node("/soc/gpu@3d00000", "qcom,adreno-gpu-gen8-11-1")
    props(gpu, **{"qcom,chipid": [0x44051401], "qcom,ubwc-mode": [6], "qcom,min-access-length": [32]})
    require(gpu.strings("qcom,gpu-model") == ["Adreno850v2"], "Adreno 850 v2")
    gmmu = node("/soc/iommu@3da0000", "qcom,adreno-smmu")
    require("qcom,use-3-lvl-tables" in gmmu.properties and "dma-coherent" in gmmu.properties, "GPU SMMU")
    contexts = node("/gpu-contexts", "qcom,kgsl-smmu-v2")
    require(not contexts.enabled() and len(contexts.children) == 2, "GPU context count")
    for sid, name in enumerate(("user", "lpac")):
        ctx = node("/gpu-contexts/gfx3d-" + name, "qcom,smmu-kgsl-cb")
        require(not ctx.enabled() and ctx.strings("qcom,iommu-dma") == ["disabled"], "unqualified GPU DMA")
        providers(ctx, "iommus", (gmmu, sid, 0))
    from adreno import graph as gpu_graph
    gpu_graph(tree)
    vidc = node("/soc/video-codec@2000000", "qcom,art-vidc-v2")
    props(vidc, reg=[0, 0x2000000, 0, 0xf0000], interrupts=[2, 0xee, 4])
    links(vidc, "memory-region", "/reserved-memory/video-region@9a600000")
    vcc = node("/soc/clock-controller@20f0000", "qcom,art-videocc-v2")
    providers(vcc, "clocks", (nodes["/soc/rsc@18900000/drv-2/clock-controller"], 0), (gcc, 196))
    gem, mc = nodes["/soc/interconnect@31100000"], nodes["/interconnect-ufs-mc"]
    providers(vidc, "interconnects", (gem, 3), (nodes["/interconnect-ufs-cfg"], 529),
              (mc, 6), (mc, 514), (nodes["/soc/interconnect@1780000"], 39), (gem, 553))
    require(vidc.strings("interconnect-names") == ["venus-cnoc", "venus-ddr", "venus-llcc"], "VIDC paths")
    providers(vidc, "clocks", (gcc, 198), (gcc, 197),
              *((vcc, k) for k in (15, 19, 17, 18, 2, 9, 5, 13, 8, 10, 11, 16, 6, 14, 12)))
    providers(vidc, "resets", (gcc, 40), (vcc, 9))
    providers(vidc, "power-domains", *((vcc, k) for k in (6, 2, 3, 4, 5, 1, 0)))
    smmu = nodes["/soc/iommu@2e00000"]
    codec = "/soc/video-codec@2000000/"
    exclusions, video = [], []
    for name, binding, streams, first in (("ns", "cb-ns", [5440, 5664], 0x32000000),
                                           ("stream", "cb-ns-bitstream", [5444], 0x100000),
                                           ("pixel", "cb-ns-pxl", [5443], 0x100000)):
        cb = node(codec + "context-" + name, "qcom,vidc," + binding)
        providers(cb, "iommus", *((smmu, sid, 0) for sid in streams))
        links(cb, "memory-region", codec + "iommu-region-partition")
        require("dma-coherent" in cb.properties and cb.scalar("qcom,iova-max-align-shift") == 8,
                "VIDC DMA parameters")
        exclusions.extend([(cb, 0, 0, 0, first), (cb, 0, 0xffc00000, 0, 0x400000)])
        video.append([streams[0], streams[-1], first, 0xffc00000])
    providers(nodes[codec + "iommu-region-partition"], "iommu-addresses", *exclusions)
    pdc = node("/soc/interrupt-controller@b220000", "qcom,art-pdc")
    ipcc = node("/soc/mailbox@1106000", "qcom,ipcc")
    props(ipcc, interrupts=[2, 310, 4])
    props(pdc, **{"qcom,pdc-ranges": [0, 256, 196]})
    smp2p, qrtr, glink = [], [], []
    for addr, subsystem, banks in [(0x4000000, "modem", ["mpss-region@89e00000", "q6-mpss-dtb-region@98400000",
                                                        "linux,cma", "dsm-partition-1-region@83500000",
                                                        "dsm-partition-2-region@88680000"]),
                                   (0x7000000, "adsp", ["adspslpi-region@a1400000", "q6-adsp-dtb-region@a1380000"])]:
        proc = node(f"/soc/remoteproc@{addr:x}", f"qcom,art-{subsystem}-pas")
        props(proc, reg=[0, addr, 0, 0x10000])
        links(proc, "memory-region", *("/reserved-memory/" + b for b in banks))
        require(proc.strings("firmware-name") == [subsystem + ".mdt", subsystem + "_dtb.mdt"], subsystem)
        path = "/smp2p-" + subsystem
        smp = node(path, "qcom,smp2p")
        client, shared, watchdog = ((2, [435, 428], (gic, 2, 328, 1)) if subsystem == "modem"
                                    else (3, [443, 429], (pdc, 6, 1)))
        props(smp, interrupts=[client, 2, 1], **{"qcom,smem": shared, "qcom,local-pid": [0],
                                                "qcom,remote-pid": [client-1]})
        providers(smp, "mboxes", (ipcc, client, 2))
        providers(smp, "interrupt-parent", (ipcc,))
        edge_path = f"/soc/remoteproc@{addr:x}/glink-edge"
        edge = nodes[edge_path]
        endpoint = nodes[edge_path + f"/qcom,{subsystem}_qrtr"]
        adsp = subsystem == "adsp"
        require(not proc.enabled() and not edge.enabled() and not endpoint.enabled(), "inactive GLINK")
        props(edge, interrupts=[client, 0, 1], **{"qcom,remote-pid": [client-1]})
        providers(edge, "mboxes", (ipcc, client, 0))
        providers(edge, "interrupt-parent", (ipcc,))
        require(edge.strings("transport") == ["smem"] and edge.strings("label") == [subsystem] and
                edge.strings("qcom,glink-label") == [("lpass" if adsp else "mpss")] and
                edge.strings("mbox-names") == [("adsp_smem" if adsp else "mpss_smem")] and
                endpoint.strings("qcom,glink-channels") == ["IPCRTR"], "GLINK transport")
        pool = endpoint.cells("qcom,intents")
        require(pool == [2048, 5, 8192, 3, 17408, 2] and
                endpoint.properties.get("qcom,ch-sched-rt") == (b"" if adsp else None) and
                endpoint.properties.get("qcom,low-latency") == (None if adsp else b""), "IPCRTR intents")
        net, svc = "qcom,net-id", "qcom,no-wake-svc"
        if adsp:
            props(endpoint, **{net: [2], svc: [400]})
        else:
            require(net not in endpoint.properties and svc not in endpoint.properties, "modem QRTR routing")
        qrtr.append([edge.scalar("qcom,remote-pid"), *edge.cells("interrupts")[:2], pool[0],
                     endpoint.scalar(net) if adsp else 0, endpoint.scalar(svc) if adsp else 0])
        services = [(1, pool)]  # IPCRTR
        if adsp:
            gpr = nodes[edge_path + "/gpr@2"]
            require(gpr.strings("qcom,glink-channels") == ["adsp_apps"] and not gpr.enabled(),
                    "inactive GLINK audio")
            services.append((2, gpr.cells("qcom,intents")))
        for service, intents in services:
            for capacity, slots in zip(intents[::2], intents[1::2], strict=True):
                glink.append([*qrtr[-1][:3], service, capacity, slots])
        providers(proc, "clocks", (rpmh, 0))
        providers(proc, "qcom,smem-states", (nodes[path + "/master-kernel"], 0))
        incoming = nodes[path + "/slave-kernel"]
        for name in ("master-kernel", "slave-kernel"):
            entry = nodes[path + "/" + name]
            require(not entry.enabled() and entry.strings("qcom,entry-name") == [name],
                    subsystem + " SMP2P entry")
        require(not smp.enabled() and "interrupt-controller" in incoming.properties and
                incoming.scalar("#interrupt-cells") == 2, "SMP2P input")
        smp2p.append([smp.scalar("qcom,remote-pid"), *smp.cells("interrupts")[:2], smp.cells("qcom,smem")[0]])
        providers(proc, "interrupts-extended", watchdog, *((incoming, bit, 0) for bit in (0, 2, 1, 3, 7)))
        require(proc.strings("interrupt-names") == ["wdog", "fatal", "handover", "ready",
                                                   "stop-ack", "shutdown-ack"], "PAS interrupts")
    return {"panels": panels, "timings": timings, "dsi_modes": dsi_modes, "dsi_phy": dsi_phy,
            "sde_holes": sde_holes,
            "audio": audio, "cameras": cameras, "video": video, "smp2p": smp2p, "qrtr": qrtr, "glink": glink}


def file_record(record):
    digest = bytes.fromhex(record["sha256"])
    require(len(digest) == 32 and 0 < record["bytes"] <= 1 << 20, "firmware file digest")
    return "{ " + str(record["bytes"]) + ", { " + ", ".join(map(str, digest)) + " } }"


def camera_modules(inventory, endpoints):
    rows = []
    labels = ("wide", "front", "ultra", "tele")
    catalog = inventory["camera_modules"]
    for slot, suffixes in enumerate(("abcd", "ab", "a", "ab")):
        _, address, _, lamp, _ = endpoints[slot]
        for variant in suffixes:
            name = "madrid_" + labels[slot] + "_" + variant
            item = catalog["odm/lib64/camera/com.qti.sensormodule." + name + ".bin"]
            require(item["name"] == name and item["slot"] == slot and item["i2c_7bit"] == address
                    and item["eeprom"] == name + "_eeprom", "sensor module endpoint")
            require(0 <= item["id_register"] < 65536 and 0 < item["sensor_id"] < 65536 and
                    item["id_mask"] in (0xffff, 0xffffffff) and 0 < item["lane_assign"] < 65536,
                    "sensor ID and CSI data")
            flash = item["flash_name"]
            if flash is not None:
                expected = "madrid_uw_pmic_flash" if slot == 2 else "madrid_back_pmic_flash"
                require(lamp != 0 and flash == expected, "unexpected camera flash")
            rows.append([slot, ord(variant), item["id_register"], item["sensor_id"],
                         item["lane_assign"], lamp if flash else 0])
    require(len(rows) == len(catalog), "camera module count")
    return rows


def video_limits(profiles):
    order = ("avc.decoder", "hevc.decoder", "av1.decoder", "vp9.decoder", "apv.decoder",
             "avc.encoder", "hevc.encoder", "apv.encoder")
    require(set(profiles) == set(order), "common video modes")
    rows = []
    for name in order:
        profile = profiles[name]
        width, height, max_w, max_h = profile["size"]
        align = profile["alignment"]
        require(0 < width <= max_w <= 8192 and 0 < height <= max_h <= 8192 and
                align in (1, 2), "video geometry")
        row = [width, height, max_w, max_h, align]
        for field in ("block-count", "blocks-per-second", "bitrate", "frame-rate"):
            lo, hi = profile[field]
            require(0 < lo <= hi <= 0xffffffff, "video " + field)
            row.extend([lo, hi])
        rows.append(row)
    return rows


def gen8_header(tree, firmware, table):
    from adreno import GMU, GPU, SMMU, levels
    from gen8 import CANDIDATES
    # Rows at the same frequency can have different bus votes. Intern only
    # complete identical tuples. Preserve each selector and the per-bin order.
    nodes, _ = index(tree)
    buses, _, groups = levels(nodes[GPU])
    rows, order, bins = [], [], []
    for kind, selectors, start, points in groups:
        for key in selectors:
            bins.append([1 if kind == "speed-bin" else 2, key, len(order), start, len(points)])
        for hz, level, votes, acd in points:
            row = [hz, acd or 0, level, *votes]
            if row not in rows:
                rows.append(row)
            order.append(rows.index(row))
    require((len(bins), len(order), len(rows)) == (5, 98, 29), "GPU compressed table dimensions")
    data = firmware["adreno"]
    files = firmware["files"]["gpu_candidates"]
    require(set(files) == set(CANDIDATES) and files[CANDIDATES[2]] == files[CANDIDATES[4]]
            and data["gmu_files_equal"] and not data["selected"] and not data["runtime_verified"]
            and data["module_references"] == [Path(f).name for f in CANDIDATES], "GPU file roles")
    gmu = data["gmu"]
    require(gmu["records"] == 23 and len(gmu["versions"]) == 5 and len(gmu["requests"]) == 12
            and [item["persistent"] for item in gmu["requests"]] == [False]*9 + [True]*3
            and [b["allocation"] for b in gmu["data"]] == [0, 1, None, 8]
            and gmu["data_bytes"] == sum(b["bytes"] for b in gmu["data"]) == 148908,
            "GPU GMU layout")
    spans = [[x["address"], x["bytes"]] for x in gmu["requests"] + gmu["data"]]
    qtb = nodes[SMMU + "/gpu-qtb@3de8000"]
    topology = [nodes[GPU].scalar("qcom,chipid"), qtb.scalar("qcom,iova-width"),
                qtb.scalar("qcom,num-qtb-ports"), 3 if "qcom,use-3-lvl-tables" in nodes[SMMU].properties else 0]
    for key in ("/gpu-contexts/gfx3d-user", "/gpu-contexts/gfx3d-lpac", GMU):
        topology.append(nodes[key].cells("iommus")[1])
    result = "#define MADRID_GPU_TOPOLOGY { " + ", ".join(map(str, topology)) + " }\n"
    for name, values in (("BUSES", buses[:2]), ("SELECTORS", bins), ("POINTS", rows),
                         ("SPANS", spans)):
        result += f"#define MADRID_GPU_{name} {table(values)}\n"
    for name, values in (("ORDER", order), ("VERSIONS", gmu["versions"])):
        result += f"#define MADRID_GPU_{name} {{ " + ", ".join(map(str, values)) + " }\n"
    return result + "#define MADRID_GPU_FILES { " + ", ".join(file_record(files[f]) for f in CANDIDATES[:4]) + " }\n"


def header(tree):
    def table(rows):
        return "{ " + ", ".join("{ " + ", ".join(map(str, row)) + " }" for row in rows) + " }"
    resolved = endpoints(tree)
    wiring = "".join(f"#define MADRID_{name.upper()} {table(rows)}\n" for name, rows in resolved.items())
    firmware = json.loads((DEVICE / "evidence/firmware.json").read_bytes())
    inventory = firmware["files"]
    wiring += gen8_header(tree, firmware, table)
    modules = camera_modules(inventory, resolved["cameras"])
    wiring += f"#define MADRID_CAMERA_MODULES {table(modules)}\n"
    from camera_bus import kernel_tables
    routes, clients = kernel_tables(tree)
    wiring += f"#define MADRID_CAMERA_ROUTES {table(routes)}\n"
    wiring += f"#define MADRID_CAMERA_RAILS {table(clients)}\n"
    wiring += f"#define MADRID_VIDEO_LIMITS {table(video_limits(firmware['video']))}\n"
    spec = tomllib.loads((DEVICE / "firmware.toml").read_text("utf8"))
    touch = {item["node"]: item for item in spec["endpoint"] if "configuration" in item}
    records = []
    versions = []
    for spi, family in (("1a80000", "BERLIN"), ("1a84000", "MARSEI")):
        node = f"/soc/spi@{spi}/touchscreen@0"
        files, group = inventory[node], touch[node]
        fw, = group["firmware"]
        for i, key in enumerate((fw+".bin", group["configuration"]+".bin", group["thp"]+".cfg")):
            record = files["odm/firmware/" + key]
            if not i:
                require(record["family"] == group["family"] == family, "firmware family")
                pid = "9926N" if family == "BERLIN" else "9615V"
                vid = bytes.fromhex(record["vid"])
                require(record["pid"] == pid and len(vid) == 4, "Goodix firmware identity")
                versions.append(pid.encode("ascii").ljust(8, b"\0") + vid)
            records.append(file_record(record))
    wiring += f"#define MADRID_GOODIX_VERSIONS {table(versions)}\n"
    # The PM3 devices are in container order. Route by address, never by DT order.
    amp = inventory["audio"]["odm/firmware/tfa98xx.cnt"]
    devices = amp["devices"]
    require(amp["format"] == "PM3_01" and amp["unique_profiles"] == 14
            and amp["shared_profiles"] == {"stereo": 0, "stereo-f": 8}, "TFA playback profiles")
    require([d["slot"] for d in devices] == [0, 1, 2] and sorted(d["address"] for d in devices) ==
            [row[1] for row in resolved["audio"][:3]], "TFA container to I2C address map")
    roles = ["left", "right", "bottom"]
    rows = []
    for d in devices:
        require(d["profile_count"] == 10 and d["diagnostic"] in roles and
                d["diagnostic_index"] in (2, 3, 5), "TFA diagnostic profile")
        rows.append([d["address"], d["slot"], roles.index(d["diagnostic"]), d["diagnostic_index"]])
    wiring += f"#define MADRID_TFA_ROUTES {table(rows)}\n"
    speaker = firmware["speaker"]
    specific = speaker["odm"]
    require(speaker["playback"] == "stereo" and specific["backend"] == "QAIF-QAIF_AUD-RX-4"
            and specific["format"] == "PAL_AUDIO_FMT_PCM_S32_LE" and specific["rate"] == 48000
            and specific["channels"] == len(devices) and specific["protection_required"] is True
            and not speaker["calibration_confirmed"] and not speaker["tdm_channel_order_confirmed"],
            "ODM speaker route")
    require([(x["path"], x["address"], x["diagnostic"], x["slot"]) for x in speaker["factory"]] ==
            [("speaker-" + role, d["address"], d["diagnostic"], d["slot"])
             for role, d in zip(("top", "bot", "back"), devices, strict=True)], "factory speaker positions")
    wiring += f'#define MADRID_AUDIO_BACKEND "{specific["backend"]}"\n'
    wiring += f'#define MADRID_AUDIO_RX {int(specific["backend"].rsplit("-", 1)[1])}u\n'
    wiring += f'#define MADRID_AUDIO_CHANNELS {specific["channels"]}u\n'
    wiring += f'#define MADRID_AUDIO_RATE {specific["rate"]}u\n'
    from speaker import graph as audio_graph
    audio = audio_graph(tree)
    wiring += f'#define MADRID_AUDIO_IOVA_MIN {audio["ion/excluded"][3]:#x}u\n'
    audio_files, waves = [amp], []
    for file in ("haptic_ram.bin", "haptic_ram_0832_205.bin"):
        ram = inventory["haptic_candidates"]["odm/firmware/" + file]
        count = len(ram["waveform_bytes"])
        require(ram["selected"] is False and ram["base"] == 0x800 and 0 < count <= 127
                and ram["base"] + ram["bytes"] - 4 <= 65536
                and all(v > 0 for v in ram["waveform_bytes"])
                and sum(ram["waveform_bytes"]) + 5 + 4*count == ram["bytes"], "Awinic RAM index")
        offset = 5 + 4*count
        for length in ram["waveform_bytes"]:
            waves.append([ram["base"] + offset - 4, offset, length])
            offset += length
        audio_files.append(ram)
    wiring += "#define MADRID_AUDIO_FILES { " + ", ".join(file_record(r) for r in audio_files) + " }\n"
    wiring += f'#define MADRID_AW_COUNT {len(audio_files[1]["waveform_bytes"])}u\n'
    wiring += f"#define MADRID_AW_WAVES {table(waves)}\n"
    types = ["accel", "gyro", "mag", "ambient_light", "proximity"]
    expected = dict(zip(types, [[19, 0]]*3 + [[16, 1]]*2, strict=True))
    require(firmware["ssc"]["default_attributes"] == expected, "Madrid SUID attributes")
    wiring += "#define MADRID_SSC_TYPES { " + ", ".join(map(json.dumps, types)) + " }\n"
    devices = firmware["ssc"]["devices"]
    def hub_source(label):
        d = devices[label]
        return [d["bus_instance"], d["bus_type"], d["slave_config"], d.get("i3c_address", 0), d["dri_irq_num"]]
    motion = hub_source("icm4x6xx_0")
    compass = hub_source("qmc630x_0")
    front = hub_source("tcs3760_0")
    rear = hub_source("tcs3760_sec_back_0")
    require(motion == [1, 3, 0x68, 10, 80] and compass == [6, 0, 0x0c, 0, 226] and
            front == [5, 0, 0x39, 0, 11] and rear == [3, 0, 0x39, 0, 224], "SSC source inventory")
    wiring += f"#define MADRID_SSC_SOURCES {table([motion, motion, compass, front, front])}\n"
    layout = tomllib.loads((DEVICE / "package/layout.toml").read_text("utf8"))
    variant, ref, slots = (layout[name] for name in ("variant", "reference", "slots"))
    require(variant == dict(device="madrid", ram_gb=16, storage_tb=1, lba_bytes=4096) and
            ref == dict(lun=0, node="sda36", name="userdata", index=36, first_lba=4870151, last_lba=257824761)
            and slots == dict(lun=4, boot=96 << 20, init_boot=8 << 20, vendor_boot=128 << 20),
            "16 GB / 1 TB reference only")
    for key in ("index", "first_lba", "last_lba"):
        wiring += f"#define MADRID_REFERENCE_{key.upper()} {ref[key]}u\n"
    for key in ("boot", "init_boot", "vendor_boot"):
        wiring += f"#define MADRID_{key.upper()}_BYTES {slots[key]}u\n"
    profile = DEVICE / "os-profiles/ios-27.0.1-24A446-v57ap/profile.toml"
    root = tomllib.loads(profile.read_text("utf8"))["root"]
    pins = [bytes.fromhex(root[name+"_image_sha256"]) for name in ("os", "systemos")]
    require(all(len(p) == 32 and any(p) for p in pins) and pins[0] != pins[1], "raw boot disk identities")
    wiring += f"#define MADRID_ROOT_HASHES {table(pins)}\n"
    return wiring + "#define MADRID_GOODIX_FILES { " + ", ".join(records) + " }\n"

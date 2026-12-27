"""Compile the board, validate its provider links, then generate the kernel's endpoint table."""
from pathlib import Path
import subprocess
import sys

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
        if p.startswith("/soc/") and n is not gic:
            require(n.strings("status") == ["disabled"], "unqualified controller " + p)

    ufs = node("/soc/ufshc@1d84000", "qcom,ufshc")
    links(ufs, "phys", "/soc/phy@1d80000")
    node("/soc/phy@1d80000", "qcom,ufs-phy-qmp-v5-art")
    gpio(ufs, "reset-gpios", 226, 1)
    for key, target, args in [("resets", "/soc/clock-controller@100000", [31]),
                              ("iommus", "/soc/iommu@2e00000", [0x60, 0]),
                              ("msi-parent", "/soc/interrupt-controller@17000000/msi-controller@17040000", [0x60])]:
        h, *values = ufs.cells(key)
        require(ids[h] is nodes[target] and values == args, "UFS " + key)

    panels = []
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
        ts = node(f"/soc/spi@{spi:x}/touchscreen@0", f"goodix,gt{chip}")
        props(ts.parent, reg=[0, spi, 0, 0x4000])
        props(ts, reg=[0], interrupts=[irq, 0x2008], **{"spi-max-frequency": [15000000]})
        gpio(ts, "goodix,irq-gpio", irq, 0x2008)
        gpio(ts, "goodix,reset-gpio", reset, 0)
        links(ts, "interrupt-parent", "/soc/pinctrl@f000000")
        links(ts, "panel", p)
        firmware = ("goodix9926_firmware_madrid", "goodix_firmware_madrid_csot")[i]
        require(ts.strings("goodix,firmware-name") == [firmware], "Goodix firmware")
        axes = [ts.scalar("goodix,max-x"), ts.scalar("goodix,max-y")]
        require(axes == ([height, width] if i else [width, height]), "Goodix axes")
        panels.append([spi, ts.scalar("spi-max-frequency"), chip, width, height, *axes, irq, reset])

    audio = []
    for address, pin in ((0x34, 142), (0x35, 107), (0x36, 171)):
        amp = node(f"/soc/i2c@a8c000/amplifier@{address:x}", "tfa,tfa98xx")
        props(amp.parent, reg=[0, 0xa8c000, 0, 0x4000])
        props(amp, reg=[address])
        gpio(amp, "reset-gpio", pin, 0)
        audio.append([0xa8c000, address, pin, 0])
    motor = node("/soc/i2c@890000/haptics@5a", "awinic,haptic_hv")
    props(motor.parent, reg=[0, 0x890000, 0, 0x4000])
    props(motor, reg=[0x5a])
    gpio(motor, "irq-gpio", 97, 0)
    gpio(motor, "reset-gpio", 222, 0)
    audio.append([0x890000, 0x5a, 222, 97])
    cameras = []
    for i, (bus, address, csi, flash, roll) in enumerate(((0x1984000, 0x10, 3, 1, 90),
                                                         (0x884000, 0x10, 4, 0, 270),
                                                         (0x880000, 0x36, 2, 3, 90),
                                                         (0x1988000, 0x2d, 1, 2, 90))):
        cam = node(f"/soc/i2c@{bus:x}/camera@{address:x}", "qcom,cam-i2c-sensor")
        props(cam.parent, reg=[0, bus, 0, 0x4000])
        props(cam, reg=[address], **{"cell-index": [i], "csiphy-sd-index": [csi], "sensor-position-roll": [roll]})
        if flash:
            lamp = node(f"/camera-flash-{flash}", "qcom,camera-flash")
            links(cam, "led-flash-src", f"/camera-flash-{flash}")
            require(not lamp.enabled() and lamp.scalar("cell-index") == flash, "flash index")
        else:
            require("led-flash-src" not in cam.properties, "unexpected flash")
        cameras.append([bus, address, csi, flash, roll])
    gpu = node("/soc/gpu@3d00000", "qcom,adreno-gpu-gen8-11-1")
    require(gpu.scalar("qcom,chipid") == 0x44051401, "Adreno 850 v2")
    vidc = node("/soc/video-codec@2000000", "qcom,art-vidc-v2")
    props(vidc, reg=[0, 0x2000000, 0, 0xf0000], interrupts=[2, 0xee, 4])
    links(vidc, "memory-region", "/reserved-memory/video-region@9a600000")
    for addr, subsystem, banks in [(0x4000000, "modem", ["mpss-region@89e00000", "q6-mpss-dtb-region@98400000",
                                                        "linux,cma", "dsm-partition-1-region@83500000",
                                                        "dsm-partition-2-region@88680000"]),
                                   (0x7000000, "adsp", ["adspslpi-region@a1400000", "q6-adsp-dtb-region@a1380000"])]:
        proc = node(f"/soc/remoteproc@{addr:x}", f"qcom,art-{subsystem}-pas")
        props(proc, reg=[0, addr, 0, 0x10000])
        links(proc, "memory-region", *("/reserved-memory/" + b for b in banks))
        require(proc.strings("firmware-name") == [subsystem + ".mdt", subsystem + "_dtb.mdt"], subsystem)
    return {"panels": panels, "audio": audio, "cameras": cameras}


def header(tree):
    def table(rows):
        return "{ " + ", ".join("{ " + ", ".join(map(str, row)) + " }" for row in rows) + " }"
    return "".join(f"#define MADRID_{name.upper()} {table(rows)}\n" for name, rows in endpoints(tree).items())

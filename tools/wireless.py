"""Reconcile passive FIG and WCN8850 links, including shared supplies and reserved IOVAs."""
from wiring import index, require

RC = "/soc/pcie@1c00000"
ARB = "/soc/arbiter@c400000/spmi@c437000"
PMIC = ARB + "/pmh0104@9"
REG = PMIC + "/pinctrl@8800"
WLAN = "/soc/wlan@b0000000"
BT = "/bluetooth"


def graph(tree, stock=False):
    nodes, ids = index(tree)
    bus = "/soc/geniqup@19c0000" if stock else "/soc"
    root = RC + ("/pcie0_rp" if stock else "/bridge@0,0")
    endpoint = root + ("/cnss_pci0" if stock else "/wifi@0,0")
    direct = "/soc/qcom,cnss-direct-link" if stock else "/cnss-direct-link"
    roles = {
        "rc": RC, "bridge": root, "pci": endpoint, "direct": direct,
        "pci-holes": endpoint + ("/cnss_pci0_iommu_region_partition" if stock else "/cnss-iommu-partition"),
        "direct-holes": direct + ("/direct_link_iommu_region_partition" if stock else "/direct-link-iommu-partition"),
        "group": "/soc/cnss_iommu_fig" if stock else "/cnss-iommu",
        "wlan": "/soc/qcom,cnss-fig@b0000000" if stock else WLAN,
        "bt": "/soc/bt_fig" if stock else BT,
        "mhi": "/soc/qcom,qrtr-mhi-cnss" if stock else "/qrtr-mhi-cnss",
        "wspi": bus + "/spi@1990000", "bspi": bus + "/spi@1994000",
        "wdev": bus + "/spi@1990000/" + ("spi_cnss" if stock else "wlan@0"),
        "bdev": bus + "/spi@1994000/" + ("btspi_cnss" if stock else "bluetooth@0"),
        "arb": ARB, "pmic": PMIC, "gpio": REG,
        "qmp": "/soc/power-controller@c300000", "anoc": "/soc/interconnect@16c0000",
    }
    providers = {
        **roles, "smmu": "/soc/" + ("apps-smmu" if stock else "iommu") + "@2e00000",
        "its": "/soc/interrupt-controller@17000000/msi-controller@17040000",
        "rpmh": "/soc/rsc@18900000/" + ("drv@2" if stock else "drv-2") + "/clock-controller",
        "gcc": "/soc/clock-controller@100000", "tlmm": "/soc/pinctrl@f000000",
        "gem": "/soc/interconnect@31100000", "mc": "/soc/interconnect@1" if stock else "/interconnect-ufs-mc",
        "pool": "/reserved-memory/" + ("cnss_wlan_region" if stock else "cnss-wlan-region"),
    }
    active = {name: nodes[path] for name, path in providers.items()}
    require(all(active[k].enabled() == stock for k in roles), "FIG radio activation")
    fields = {}

    def take(role, keys):
        for key in keys.split():
            fields[role, key] = active[role].properties[key]

    def expect(role, prop, *values):
        actual = active[role].cells(prop)
        target = [active[v].scalar("phandle") if isinstance(v, str) else v for v in values]
        require(actual == target, f"FIG {role}/{prop}")
        fields[role, prop] = values

    take("rc", "reg reg-names compatible cell-index linux,pci-domain ranges bus-range interrupts interrupt-names "
               "qcom,pcie-clkreq-pin reset-names power-domain-names interconnect-names dma-coherent")
    require(active["rc"].scalar("cell-index") == active["rc"].scalar("linux,pci-domain") ==
            active["wlan"].scalar("qcom,wlan-rc-num") == 0, "FIG root port")
    expect("rc", "qcom,smmu-sid-base", 0x1000)
    for prop, target in (("iommu-map", "smmu"), ("msi-map", "its")):
        expect("rc", prop, 0, target, 0x1000, 1, 0x100, target, 0x1001, 1)
    expect("rc", "perst-gpio", "tlmm", 102, 0)
    expect("rc", "wake-gpio", "tlmm", 104, 0)
    expect("rc", "interconnects", "anoc", 4003, "mc", 4512)
    expect("rc", "power-domains", "gcc", 1)
    expect("rc", "resets", "gcc", 6, "gcc", 9)
    take("bridge", "reg")
    take("pci", "reg")
    take("group", "qcom,iommu-dma qcom,iommu-pagetable")
    expect("group", "qcom,iommu-msi-size", 4096)
    expect("group", "qcom,iommu-geometry", 0, 0x88000000, 0, 0x28010000)
    expect("pool", "size", 0, 32 << 20)
    expect("pool", "alignment", 0, 4 << 20)
    expect("pci", "memory-region", "pool", "pci-holes")
    expect("direct", "memory-region", "direct-holes")
    take("direct", "compatible dma-coherent")
    expect("direct", "iommus", "smmu", 0xc0f, 0)
    for role in ("pci", "direct"):
        expect(role, "qcom,iommu-group", "group")
        prefix = (role, 0, 0) if role == "pci" else (role, 0)
        expect(role+"-holes", "iommu-addresses", *prefix, 0, 0, 0x88000000, *prefix, 0xb0000000, 0, 0x50000000)
    for key, pin in (("wlan-en-gpio", 8), ("qcom,bt-en-gpio", 5)):
        expect("wlan", key, "gpio", pin, 0)
    for key, pin in (("qcom,wl-reset-gpio", 8), ("qcom,bt-reset-gpio", 5), ("qcom,bt-fmd-clk-gpio", 6)):
        expect("bt", key, "gpio", pin, 0)
    for key, line in (("sw-ctrl", 18), ("wlan-sw-ctrl", 19), ("sw-ctrl-data-0", 155), ("sw-ctrl-data-1", 156)):
        expect("wlan", "qcom,"+key+"-gpio", "tlmm", line, 0)
    expect("wlan", "cnss-direct-cx-host-sol-init-gpio", "tlmm", 204, 0)
    expect("bt", "qcom,bt-sw-ctrl-gpio", "tlmm", 18, 0)
    take("arb", "reg reg-names")
    for role in ("pmic", "gpio", "qmp", "anoc"):
        take(role, "compatible reg")
    take("wlan", "compatible reg-names qcom,wlan qcom,wlan-rc-num interconnect-names")
    require(active["wlan"].strings("reg-names") == ["smmu_iova_ipa"] and
            active["wlan"].strings("compatible") == ["qcom,cnss-fig"] and
            active["bt"].strings("compatible") == ["qcom,wcn8850-bt"], "wireless identity")
    expect("wlan", "reg", 0, 0xb0000000, 0, 0x10000)
    expect("wlan", "interconnects", "anoc", 59, "anoc", 561, "gem", 33, "mc", 514)
    expect("wlan", "supported-ids", 0x1111)
    take("bt", "compatible qcom,wcn8850-bt qcom,bt-spi")
    take("mhi", "compatible qcom,low-latency")
    expect("mhi", "qcom,dev-id", 0x1111)
    expect("mhi", "qcom,net-id", 1)
    for i, (role, dev, irq) in enumerate((("wspi", "wdev", 84), ("bspi", "bdev", 16))):
        take(role, "compatible reg interrupts clock-names")
        expect(role, "clocks", "gcc", 137 + 2*i)
        take(dev, "compatible reg")
        expect(dev, "spi-max-freq", 32000000)
        expect(dev, "interrupt-parent", "tlmm")
        expect(dev, "qcom,irq-gpio", "tlmm", irq, 0)

    # Intersect vendor request limits with provider ranges. Keep the full
    # configuration cells for comparison but issue no vote or mode change.
    rails, owners = {}, {}
    for role, count in (("wlan", 7), ("bt", 9)):
        take(role, "clock-names")
        expect(role, "clocks", "rpmh", 6)
        expect(role, "qcom,qmp", "qmp")
        n = active[role]
        configs = [k for k in n.properties if k.endswith("-config")]
        require(len(configs) == count, "wireless configuration count")
        for key in configs:
            prop = key.removesuffix("-config") + "-supply"
            supply = ids[n.scalar(prop.removeprefix("qcom,") if role == "wlan" else prop)]
            name, = supply.strings("regulator-name")
            lower, upper, _, _, _ = n.cells(key)
            low, high = rails.get(name, (supply.scalar("regulator-min-microvolt"),
                                        supply.scalar("regulator-max-microvolt")))
            low, high = max(lower, low), min(upper, high)
            require(0 < low <= high, "incompatible wireless rail " + name)
            rails[name] = (low, high)
            owners.setdefault(name, set()).add(role)
            fields[role, key] = (name, n.properties[key])
    require(len(rails) == 8 and sum(len(x) > 1 for x in owners.values()) == 6 and
            rails.get("pmh0104_c_s3") == (1328000, 1372000), "FIG shared supplies")
    return fields, rails

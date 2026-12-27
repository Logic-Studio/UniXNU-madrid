"""Reproduce the passive Madrid supply graph from the pinned merged vendor FDT."""
import argparse
from pathlib import Path
import re

from check_board import DEVICE, UPSTREAM
from stock import checked_merge
from wiring import index, read_tree, require
import camera_bus

TARGET = DEVICE / "dts/madrid-power.dtsi"
SPMI = "/soc/arbiter@c400000/spmi@c426000"
RPMH = "/soc/rsc@18900000"
TLMM = "/soc/pinctrl@f000000"
PINS = {TLMM: "tlmm", **{f"{SPMI}/pmh0110@{sid}/pinctrl@8800": f"pmh{sid}_pins" for sid in (3, 5, 6)}}
# Local paths are stable regardless of the vendor phandle allocation.
CONSUMERS = {
    camera_bus.CAMCC: camera_bus.CAMCC,
    camera_bus.MCLK: camera_bus.MCLK,
    **camera_bus.consumers(),
    "/soc/clock-controller@20f0000": "/soc/clock-controller@20f0000",
    "/soc/clock-controller@3d90000": "/soc/clock-controller@3d90000",
    "/soc/clock-controller@3d68024": "/soc/clock-controller@3d68024",
    "/display-primary": "/soc/qcom,dsi-display-primary",
    "/display-secondary": "/soc/qcom,dsi-display-secondary",
    "/soc/display-controller@9800000": "/soc/qcom,mdss_mdp@0",
    "/soc/phy@1d80000": "/soc/ufsphy_mem@1d80000",
    "/soc/ufshc@1d84000": "/soc/ufshc@1d84000",
    "/soc/remoteproc@4000000": "/soc/remoteproc-mss@04000000",
    "/soc/remoteproc@7000000": "/soc/remoteproc-adsp@07000000",
    "/soc/wlan@b0000000": "/soc/qcom,cnss-fig@b0000000",
    "/bluetooth": "/soc/bt_fig",
    "/soc/spi@1a80000/touchscreen@0": "/soc/geniqup@1ac0000/spi@1a80000/goodix_gt9926@0",
    "/soc/spi@1a84000/touchscreen@0": "/soc/geniqup@1ac0000/spi@1a84000/goodix_gt9615v@0",
}
for i in range(3):
    CONSUMERS[f"/soc/i2c@a8c000/amplifier@{34+i}"] = f"/soc/geniqup@ac0000/i2c@a8c000/tfa98xx_{i+1}@{34+i}"


def label(node, key):
    name, = node.strings(key)
    require(re.fullmatch(r"[A-Za-z0-9_.,-]+", name), key)
    return name


def graph(tree, stock=False):
    nodes, ids = index(tree)
    rails, destinations, visiting = {}, {}, set()
    pin_names = {nodes[path].scalar("phandle"): name for path, name in PINS.items()}
    for path, name in PINS.items():
        pin = nodes[path]
        require(pin.scalar("#gpio-cells") == 2 and "gpio-controller" in pin.properties, "pin provider")
        if name != "tlmm":
            require(pin.cells("reg") == [0x8800] and pin.parent.cells("reg") == [int(name[3]), 0]
                    and pin.strings("compatible") == ["qcom,pmh0110-gpio"], "PMH0110 pin bank")

    def add(node):
        name = label(node, "regulator-name")
        require(re.fullmatch(r"[a-z0-9_]+", name) and name not in visiting, "rail name or cycle")
        if name in rails:
            require(destinations[name] is node, "duplicate regulator name")
            return name
        visiting.add(name)
        destinations[name] = node
        props = {}
        for key in ("regulator-min-microvolt", "regulator-max-microvolt", "regulator-enable-ramp-delay",
                    "qcom,set", "qcom,init-mode", "qcom,init-voltage", "qcom,init-voltage-level"):
            if key in node.properties:
                props[key] = node.scalar(key)
        if "vin-supply" in node.properties:
            props["vin-supply"] = add(ids[node.scalar("vin-supply")])
        parents = {"pmh0110_f_s10_gfx_voter_level": "pmh0110_f_s1_level",
                   "pmh0110_d_s10_cx_voter_level": "pmh0110_g_s5_mxc_sup_level",
                   "pmh0110_d_s10_mmcx_voter_level": "pmh0110_d_s8_level"}
        if name in parents:
            key = name + "-parent-supply"
            require(key in node.properties, "missing voter parent")
            props[key] = add(ids[node.scalar(key)])
            require(props[key] == parents[name], "voter parent rail")
        if "gpio" in node.properties:
            provider, number, flags = node.cells("gpio")
            require("enable-active-high" in node.properties and not flags, "GPIO polarity")
            binding = label(node, "compatible")
            require(binding in ("regulator-fixed", "qti-regulator-fixed"), "fixed regulator")
            props.update(compatible=binding, gpio=(pin_names[provider], number, flags))
        else:
            parent = node.parent
            driver = "drv@2" if stock else "drv-2"
            require(parent.parent is nodes[f"{RPMH}/{driver}"], "RPMh driver")
            binding = label(parent, "compatible")
            require(binding in ("qcom,rpmh-vrm-regulator", "qcom,rpmh-arc-regulator")
                    or (binding == "qcom,rpmh-pbs-regulator" and name == "pmk8850_wcal_pbs"
                        and label(parent, "qcom,resource-name") == "vrm.wcal"), "RPMh binding")
            props.update(controller=binding, resource=label(parent, "qcom,resource-name"), group=parent.name)
            if "qcom,regulator-type" in parent.properties:
                props["type"] = label(parent, "qcom,regulator-type")
            if not stock:
                require(not parent.enabled(), "active RPMh regulator")
        if not stock:
            require(not node.enabled() and not ({"regulator-boot-on", "regulator-always-on",
                    "qcom,proxy-consumer-enable"} & node.properties.keys()), "rail must stay passive")
        # ARC uses abstract performance levels even though its binding reuses voltage property names.
        if "regulator-min-microvolt" in props:
            low, high = props["regulator-min-microvolt"], props["regulator-max-microvolt"]
            initial = props.get("qcom,init-voltage-level", props.get("qcom,init-voltage", low))
            require(0 < low <= initial <= high, "regulator range")
        else:
            require((name == "pmk8850_wcal_pbs" and props.get("controller") == "qcom,rpmh-pbs-regulator")
                    or name in ("touch_avdd_vreg", "touch_avdd_vreg_second", "touch_iovdd_vreg_second"),
                    "missing supply range")
        rails[name] = props
        visiting.remove(name)
        return name

    users = {}
    for path, original in CONSUMERS.items():
        node = nodes[original if stock else path]
        supplies = {}
        for key in sorted(node.properties):
            if key.endswith("-supply") and key != "depends-on-supply":
                supplies[key] = add(ids[node.scalar(key)])
            elif key.endswith(("-max-microamp", "-min-microvolt")):
                supplies[key] = node.scalar(key)
        users[path] = supplies
    require(len(rails) == 64 and sum(k.endswith("-supply") for u in users.values() for k in u) == 126,
            "Madrid regulator coverage")
    require(users["/soc/clock-controller@3d68024"] == {"vdd_gfx-supply": "pmh0110_f_s10_gfx_voter_level"}
            and users["/soc/clock-controller@3d90000"] == {
                "vdd_cx-supply": "pmh0110_g_s5_level", "vdd_mx-supply": "pmh0110_i_s9_level",
                "vdd_gmxc-supply": "pmh0110_f_s10_level"}, "GPU clock supplies")
    return rails, users


def render(tree, stock=False):
    rails, users = graph(tree, stock)
    lines = ["// Generated by tools/power.py. Describes wiring only. No boot, proxy or always-on votes.",
             "// ARC ranges encode levels, not physical voltages. Touch GPIOs have no inferred voltage.",
             "&spmi {"]
    for sid in (3, 5, 6):
        lines.extend([f"    pmh0110@{sid} {{", '        compatible = "qcom,spmi-pmic";',
                      f"        reg = <{sid} 0>;", "        #address-cells = <1>;", "        #size-cells = <0>;",
                      '        status = "disabled";', f"        pmh{sid}_pins: pinctrl@8800 {{",
                      '            compatible = "qcom,pmh0110-gpio";', "            reg = <0x8800>;",
                      "            gpio-controller;", "            #gpio-cells = <2>;",
                      '            status = "disabled";', "        };", "    };"])
    lines.append("};")

    def values(props, indent):
        for key, val in props.items():
            if isinstance(val, int):
                lines.append(f"{indent}{key} = <{val}>;")
            elif key.endswith("-supply"):
                lines.append(f"{indent}{key} = <&rail_{val}>;")

    for fixed, parent in ((False, "&{" + RPMH + "/drv-2}"), (True, "/")):
        lines.extend(["", parent + " {"])
        grouped = {}
        for name, props in sorted(rails.items()):
            if ("gpio" in props) != fixed:
                continue
            grouped.setdefault(props.get("group", name), []).append((name, props))
        for members in grouped.values():
            props = members[0][1]
            if not fixed:
                require(all(r.get(k) == props.get(k) for _, r in members for k in ("controller", "resource", "type")),
                        "inconsistent RPMh group")
                lines.extend([f'    {props["group"]} {{', f'        compatible = "{props["controller"]}";',
                              f'        qcom,resource-name = "{props["resource"]}";', '        status = "disabled";'])
                if "type" in props:
                    lines.append(f'        qcom,regulator-type = "{props["type"]}";')
            pad = "    " if fixed else "        "
            for name, props in members:
                lines.extend([f"{pad}rail_{name}: regulator-{name.replace('_', '-')} {{",
                              f'{pad}    regulator-name = "{name}";', f'{pad}    status = "disabled";'])
                if fixed:
                    provider, number, flags = props["gpio"]
                    lines.extend([f'{pad}    compatible = "{props["compatible"]}";',
                                  f"{pad}    gpio = <&{provider} {number} {flags}>;", f"{pad}    enable-active-high;"])
                values(props, pad + "    ")
                lines.append(pad + "};")
            if not fixed:
                lines.append("    };")
        lines.append("};")
    for path, props in sorted(users.items()):
        lines.extend(["", "&{" + path + "} {"])
        values(props, "    ")
        lines.append("};")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path, help="directory created by stock.py")
    parser.add_argument("--emit", action="store_true")
    args = parser.parse_args()
    data, _ = checked_merge(args.stock)
    generated = render(read_tree(data, UPSTREAM), stock=True)
    if args.emit:
        TARGET.write_text(generated, encoding="utf8", newline="\n")
    require(TARGET.read_text("utf8") == generated, "supply graph drift")
    print("33 consumers, 126 direct supply references, 64 regulator resources including one PBS service")

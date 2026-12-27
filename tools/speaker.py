"""Madrid's ODM audio policy, TFA factory positions and ADSP links."""
import re
import xml.etree.ElementTree as ET

from wiring import index, require

ROOT = "etc/audio/sku_art/"
RESOURCE = ROOT + "resourcemanager_art_mtp.xml"
MIXER = ROOT + "mixer_paths_art_mtp.xml"
FACTORY = "odm/etc/audio-test-config"


def policy(inputs, amp):
    def xml(key, expected):
        blob = inputs[key]
        require(len(blob) <= 256 << 10 and b"<!DOCTYPE" not in blob and b"<!ENTITY" not in blob,
                "audio XML limits")
        doc = ET.fromstring(blob)
        require(doc.tag == expected, "audio configuration type")
        return doc

    def scalar(node, key):
        rows = node.findall(key)
        require(len(rows) == 1 and not len(rows[0]) and rows[0].text, "audio policy field " + key)
        return rows[0].text.strip()

    def route(partition):
        doc = xml(partition + "/" + RESOURCE, "resource_manager_info")
        speakers = [d for d in doc.iter("out-device") if d.findtext("id", "").strip() == "PAL_DEVICE_OUT_SPEAKER"]
        require(len(speakers) == 1, "unique speaker device")
        spk = speakers[0]
        require(scalar(spk, "id") == "PAL_DEVICE_OUT_SPEAKER" and scalar(spk, "snd_device_name") == "speaker"
                and scalar(spk, "channels") == scalar(spk, "max_channels")
                and scalar(spk, "speaker_protection_enabled") == "1", "speaker protection and channel count")
        if partition == "odm":
            require(scalar(spk, "bit_width") == "32", "speaker link width")
        return {"backend": scalar(spk, "back_end_name"), "channels": int(scalar(spk, "channels")),
                "rate": int(scalar(spk, "samplerate")), "format": scalar(spk, "supported_bit_format"),
                "protection_required": True}

    specific, generic = route("odm"), route("vendor")
    require(specific == {"backend": "QAIF-QAIF_AUD-RX-4", "channels": 3, "rate": 48000,
                         "format": "PAL_AUDIO_FMT_PCM_S32_LE", "protection_required": True} and
            generic == {"backend": "QAIF-QAIF_AUD-RX-1", "channels": 2, "rate": 48000,
                        "format": "PAL_AUDIO_FMT_PCM_S24_LE", "protection_required": True}, "Art audio routes")

    mixer = xml("odm/" + MIXER, "mixer")
    require([v.get("value") for v in mixer.findall("./ctl[@name='TFA Profile']")] == ["Powerdown"],
            "default TFA profile")
    test = inputs[FACTORY].decode("utf8").replace("\r\n", "\n")
    expected = {"speaker": ("spk", "stereo"), "speaker-top": ("top-spk", "left"),
                "speaker-bot": ("bot-spk", "right"), "speaker-back": ("back-spk", "bottom")}
    positions = []
    for label, (action, value) in expected.items():
        path = mixer.findall(f"./path[@name='{label}']")
        require(len(path) == 1 and [v.get("value") for v in path[0].findall("./ctl[@name='TFA Profile']")]
                == [value], "TFA mixer " + label)
        block = rf"^#playback_{action}\n#playback_{action}_hp\nenable\nTFA Profile:(\S+)\n\ndisable\nTFA Profile:Powerdown$"
        require(re.findall(block, test, flags=re.M) == [value], "TFA factory profile " + action)
        if label == "speaker":
            require(amp["shared_profiles"][value] == 0, "TFA default playback index")
        else:
            devices = [d for d in amp["devices"] if d["diagnostic"] == value]
            require(len(devices) == 1, "TFA diagnostic address")
            d = devices[0]
            positions.append({"path": label, "diagnostic": value, "address": d["address"], "slot": d["slot"]})
    require([p["address"] for p in positions] == [0x34, 0x36, 0x35], "TFA factory speaker wiring")
    return {"odm": specific, "vendor": generic, "playback": "stereo", "factory": positions,
            "tdm_channel_order_confirmed": False, "calibration_confirmed": False}


def graph(tree, *, stock=False):
    nodes, handles = index(tree)
    records = {}

    def one(compat):
        choices = [n for n in nodes.values() if compat in n.strings("compatible")]
        require(len(choices) == 1, "audio endpoint " + compat)
        return choices[0]

    def record(name, source, keys):
        if not stock:
            require(source.strings("status") == ["disabled"], "unqualified audio endpoint " + name)
        for key in keys.split():
            require(key in source.properties, "missing audio property " + key)
            records[name + "/" + key] = source.properties[key]

    spf = one("qcom,spf-core-platform")
    card = one("qcom,art-asoc-snd")
    require(card.parent is spf and card.strings("qcom,model") == ["art-mtp-snd-card"] and
            card.cells("qcom,mi2s-audio-intf") == [0] and card.cells("qcom,tdm-audio-intf") == [1] and
            card.cells("qcom,tdm-max-slots") == [4], "Madrid TDM mode")
    record("spf", spf, "compatible")
    record("card", card, "compatible qcom,model qcom,mi2s-audio-intf qcom,tdm-audio-intf qcom,tdm-max-slots "
           "qcom,mi2s-tdm-is-hw-vote-needed qcom,tdm-clk-attribute qcom,audio-core-list qcom,wcd-disabled "
           "qcom,wsa-max-devs swr-haptics-unsupported clock-names")
    clock, source = card.cells("clocks")
    require(not source and handles[clock].cells("qcom,codec-ext-clk-src") == [11], "LPASS clock vote")
    record("vote", handles[clock], "compatible #clock-cells qcom,codec-ext-clk-src")
    tlmm = one("qcom,art-tlmm")
    lpi = one("qcom,lpi-pinctrl")
    record("lpi", lpi, "compatible gpio-controller #gpio-cells qcom,gpios-count")
    for prefix, pins, controller in (("pri", [122, 125, 123, 124], tlmm), ("quat", [0, 1, 3], lpi)):
        bank = handles[card.scalar(f"qcom,{prefix}-mi2s-gpios")]
        record(prefix, bank, "compatible pinctrl-names #gpio-cells")
        require(bank.parent is spf and bank.strings("pinctrl-names") == ["aud_active", "aud_sleep"]
                and ("qcom,lpi-gpios" in bank.properties) == (controller is lpi), "TDM pin bank")
        if controller is lpi:
            record(prefix, bank, "qcom,lpi-gpios")
        for i in (0, 1):
            for line, pin in zip(bank.cells(f"pinctrl-{i}"), pins, strict=True):
                group = handles[line]
                require(group.parent is controller, "TDM controller")
                name = f"{prefix}/{pin}/{i}"
                record(name, group, "")
                pair = {x.name: x for x in group.children}
                require(len(group.children) == 2 and set(pair) == {"config", "mux"}, "TDM state")
                cfg, mux = pair["config"], pair["mux"]
                require(cfg.strings("pins") == mux.strings("pins") == [f"gpio{pin}"] and
                        cfg.cells("drive-strength") == [2 if i else 8], "TDM GPIO")
                record(name + "/mux", mux, "pins function")
                record(name + "/config", cfg, "pins drive-strength")
                for key in set(cfg.properties) - {"pins", "status", "drive-strength", "phandle"}:
                    record(name + "/config", cfg, key)
    gpr, pkt = one("qcom,gpr"), one("qcom,audio-pkt")
    require(gpr.parent.parent is one("qcom,art-adsp-pas") and pkt.parent is gpr and
            gpr.cells("reg") == [2] and gpr.strings("qcom,glink-channels") == ["adsp_apps"]
            and gpr.cells("qcom,intents") == [512, 20] and pkt.cells("reg") == [0x17]
            and pkt.strings("qcom,audiopkt-ch-name") == ["apr_audio_svc"], "ADSP audio packet channel")
    record("gpr", gpr, "compatible reg qcom,glink-channels qcom,ch-sched-rt qcom,intents")
    record("packet", pkt, "compatible reg qcom,audiopkt-ch-name")
    ion = one("qcom,msm-audio-ion")
    record("ion", ion, "compatible dma-coherent qcom,smmu-enabled qcom,smmu-version qcom,smmu-sid-mask")
    mmu, stream0, mask0, other, stream1, mask1 = ion.cells("iommus")
    require(ion.parent is spf and mmu == other and handles[mmu].cells("reg")[1] == 0x02e00000 and
            (stream0, mask0, stream1, mask1) == (0xc01, 0x80, 0xc41, 0x20), "audio SMMU streams")
    records["ion/streams"] = (stream0, mask0, stream1, mask1)
    hole = handles[ion.scalar("memory-region")]
    owner, *span = hole.cells("iommu-addresses")
    require(hole.parent is ion and handles[owner] is ion and span == [0, 0, 0, 0x18000000],
            "audio IOVA exclusion")
    record("ion/region", hole, "")
    records["ion/excluded"] = span
    motor = one("awinic,haptic_hv")
    props = [k for k in motor.properties if k.startswith("aw8693xs_")]
    require(len(props) == 19 and motor.cells("aw8693xs_cont_lra_vrms") == [1800]
            and motor.properties.get("aw8693xs_is_enabled_vbat_pro") == b"", "Awinic profile")
    record("haptics", motor, " ".join(props))
    return records

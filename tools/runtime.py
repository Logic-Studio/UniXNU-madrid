"""Madrid stock Android observations. No device access unless --collect is explicit."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

from extract import check
from inventory import cells, memory, nodes, strings

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence"
BUILD = "OS4.0.36.0.XEOCNXM"


def evidence(name):
    return json.loads((EVIDENCE / (name + ".json")).read_bytes())


def adb(*args):
    # Never log serials, command output, remote errors or a TimeoutExpired command.
    try:
        result = subprocess.run(["adb", *args], capture_output=True, timeout=18)
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("ADB unavailable or timed out") from None
    check(result.returncode == 0, "ADB request failed")
    return result.stdout


def reader():
    rows = [line.split() for line in adb("devices", "-l").splitlines()[1:] if line.strip()]
    check(len(rows) == 1 and rows[0][1:2] == [b"device"], "expected one authorized device")
    ids = [x.split(b":")[1] for x in rows[0] if re.fullmatch(rb"transport_id:\d+", x)]
    check(len(ids) == 1, "missing transport id")

    def read(command, binary=False):
        data = adb("-t", ids[0].decode(), "exec-out", command)
        return data if binary else data.decode("utf8", errors="replace").strip()

    check(read("getprop ro.product.device") == "madrid" and
          read("getprop ro.soc.model") == "SM8975" and
          read("getprop ro.build.version.incremental") == BUILD, "unexpected device or build")
    return read


def ranges(text, label):
    matches = re.findall(r"^ *([0-9a-f]+)-([0-9a-f]+) : " + label + "$", text, re.M)
    # /proc/iomem is inclusive. Deduplicate nested reserved lines.
    spans = sorted(set((int(a, 16), int(b, 16) + 1) for a, b in matches))
    check(spans and all(a > 0 and b > a for a, b in spans), "missing or redacted iomem")
    return spans


def displays(read, args):
    # Keep just the allocation geometry and compositor orientation. Drop all handles,
    # physical display IDs, app layers, pixels and other SurfaceFlinger fields.
    sf = read("dumpsys SurfaceFlinger")
    buffers = re.findall(r"\|\s*(\d+) \(\s*(\d+)\) x\s*(\d+)\s*\|\s*1\s*\|\s*(\d+)"
                         r"\s*\|[^|\n]*\|\s*LegacyFramebufferSurface\s*$", sf, re.M)
    formats = re.findall(r"name:LegacyFramebufferSurface, .*?w/h:(\d+)x(\d+), .*?"
                         r"fourcc/mod:(\d+)/(\d+), .*?compressed: (true|false)", sf)
    result = {}
    for index, (width, height) in enumerate(((1208, 2624), (596, 976))):
        connector = f"DSI-{index + 1}"
        drm = f"/sys/class/drm/card0-{connector}"
        check(read(f"cat {drm}/status") == "connected", "connector unavailable")
        modes = read(f"cat {drm}/modes").splitlines()
        rates = sorted({int(x) for x in re.findall(
            rf"^{width}x{height}x(\d+)cmd$", "\n".join(modes), re.M)})
        panel = read(f"cat /sys/class/mi_display/disp-DSI-{index}/panel_info")
        match = re.fullmatch(r"panel_name=(mdss_dsi_MADRID_42_[0-9a-f]{2}_0a_(prim|sec)_dsc_cmd)", panel)
        check(match and match[2] == ("prim", "sec")[index], "unrecognized panel")
        boot_panel = re.findall(rf"(?:^|\s)msm_drm\.dsi_display{index}=qcom,([^:\s]+)", args)
        check(boot_panel == [match[1].lower()], "panel disagreement")
        rows = [(int(s), int(fmt)) for w, s, h, fmt in buffers if (int(w), int(h)) == (width, height)]
        props = [(int(f), int(m), c == "true") for w, h, f, m, c in formats
                 if (int(w), int(h)) == (width, height)]
        check(len(set(rows)) == len(set(props)) == 1 and len(rows) == len(props),
              "missing or conflicting client target buffers")
        stride, fmt = rows[0]
        fourcc, modifier, compressed = props[0]
        orientation = re.findall(
            rf"framebufferSpace=ProjectionSpace{{bounds=Rect\(0, 0, {width}, {height}\), "
            r".*?orientation=ROTATION_(\d+)", sf)
        check(len(orientation) == 1, "missing orientation")
        check(fourcc == int.from_bytes(b"AB24", "little") and modifier == 0 and
              not compressed and fmt == 1 and stride >= width, "unexpected pixel layout")
        result[connector] = dict(panel=match[1], width=width, height=height, modes_hz=rates,
                                 rotation=int(orientation[0]), buffers=len(rows), format=fmt,
                                 fourcc="AB24", modifier=modifier, compressed=compressed,
                                 stride_pixels=stride, pitch_bytes=stride * 4,
                                 firmware_framebuffer=None, scanout_address=None)
    return result


def display_links(tree):
    """Resolve only reviewed display edges. An IOVA is never a physical grant."""
    heap = "/soc/qcom,dma-heaps/qcom,display"
    pool = "/reserved-memory/non_secure_display_region"
    part = "/soc/smmu_sde_iommu_region_partition"
    normal = "/soc/qcom,smmu_sde_unsec_cb"
    secure = "/soc/qcom,smmu_sde_sec_cb"
    refs = {v["phandle"]: p for p, v in tree.items() if "phandle" in v}
    check(cells(tree["/soc"]["#address-cells"]) == cells(tree["/soc"]["#size-cells"]) == [2],
          "SDE cell widths")
    check(refs[tree[heap]["memory-region"]] == pool and "reg" not in tree[pool] and
          int.from_bytes(tree[pool]["size"], "big") == 200 * 1024**2, "display pool")
    check("reg" not in tree[part] and all(refs[tree[p]["memory-region"]] == part
          for p in (normal, secure)), "SDE partition")
    rows = [[refs[handle], hex(start), hex(size)] for handle, start, size in
            struct.iter_unpack(">4sQQ", tree[part]["iommu-addresses"])]
    check(rows == [[normal, "0x0", "0x20000"], [normal, "0xf8c94000", "0x2ac8000"],
                   [secure, "0x0", "0x20000"]], "SDE IOVA layout")
    return dict(heap=heap, pool=pool, partition=part, iommu_device_start_size=rows,
                pool_physical=None, scanout_physical=None)


def collect():
    read = reader()
    blob = read("cat /sys/firmware/fdt", binary=True)
    tree = nodes(blob)
    ota = evidence("memory-map")
    live = memory(tree)
    for key in ("fixed", "dynamic", "other", "overlaps"):
        check(live[key] == ota[key], "reservation mismatch")
    check(struct.unpack_from(">QQ", blob, struct.unpack_from(">I", blob, 16)[0]) == (0, 0),
          "additional FDT header reservations")
    check(cells(tree["/"]["qcom,board-id"]) == [0x10008, 0], "board-id")
    check(tree["/"]["model"] == b"Qualcomm Technologies, Inc. Madrid based on SM8975\0", "model")
    chosen = tree["/chosen"]
    check(not any(b"simple-framebuffer" in v.get("compatible", b"") for v in tree.values()),
          "review published framebuffer")
    indices = read("grep -E '^androidboot\\.(dtb_idx|dtbo_idx) ' /proc/bootconfig")

    def boot_index(key):
        value, = re.findall(rf'^androidboot\.{key} = "(\d+)"$', indices, re.M)
        return int(value)

    soc_id = int(read("cat /sys/devices/soc0/soc_id"))
    rev = read("cat /sys/devices/soc0/revision")
    check(rev == "2.0" and read("cat /sys/devices/soc0/machine") == "ART", "SoC revision")
    gpu = tree["/soc/qcom,kgsl-3d0@3d00000"]
    identity = dict(product="madrid", build=BUILD, soc_id=soc_id, revision=rev,
                    dtb_idx=boot_index("dtb_idx"), dtbo_idx=boot_index("dtbo_idx"),
                    gpu=strings(gpu["compatible"])[0], chipid=hex(cells(gpu["qcom,chipid"])[0]))
    pairs = list(struct.iter_unpack(">II", tree["/"]["qcom,msm-id"]))
    check(len(pairs) == 4 and (soc_id, 0x20000) in pairs, "msm-id support list")
    ddr = "/sys/devices/virtual/mi_memory/mi_memory_device/ddr"
    size = int(read(f"cat {ddr}/ddr_size"))
    dtype = int(read(f"cat {ddr}/ddr_type"), 0)
    check(cells(tree["/memory"]["ddr_size"]) == [size] and
          cells(tree["/memory"]["ddr_device_type"]) == [dtype], "DDR mismatch")
    check(read("cat /sys/devices/system/cpu/online") == "0-7", "CPU online mask")
    midr = [hex(int(v, 16)) for v in read(
        "cat /sys/devices/system/cpu/cpu[0-7]/regs/identification/midr_el1").splitlines()]
    cpu = dict(online="0-7", midr=midr, page_bytes=int(read("getconf PAGE_SIZE")),
               timer_dt_hz=cells(tree["/soc/timer"]["clock-frequency"])[0])
    iomem = read("cat /proc/iomem")
    meminfo = read("grep -E '^(MemTotal|CmaTotal):' /proc/meminfo")
    pages = read('for d in /sys/kernel/mm/cma/*; do echo "${d##*/}" "$(cat "$d/total_pages")"; done')
    pools = dict((k, int(v)) for k, v in (line.split() for line in pages.splitlines()))
    order = [p.split("/")[-1] for p in tree if p.startswith("/reserved-memory/")
             and p.split("/")[-1] in live["dynamic"]]
    initrd = [struct.unpack(">Q", chosen["linux,initrd-" + k])[0] for k in ("start", "end")]
    handoff = dict(initrd=list(map(hex, initrd)), fdt_bytes=len(blob), fdt_physical=None,
                   fdt_header_reservations=0, efi_map=None, x0=None, simple_framebuffer=False)
    check(read("test -d /sys/firmware/efi || echo absent") == "absent", "review EFI interface")
    screens = displays(read, chosen["bootargs"].decode().rstrip("\0"))
    check(read("cat /sys/firmware/fdt", binary=True) == blob, "FDT changed")
    return dict(display_memory=display_links(tree), identity=identity, cpu=cpu, handoff=handoff, displays=screens,
                ddr_size=size, ddr_type=dtype, memory_reg=live["memory_reg_pairs"],
                meminfo_kib={k: int(v) for k, v in re.findall(r"(\w+):\s+(\d+) kB", meminfo)},
                cma_pages=pools, dynamic_order=order, usable_ram=None,
                system_ram=[[hex(a), hex(b)] for a, b in ranges(iomem, "System RAM")],
                reserved=[[hex(a), hex(b)] for a, b in ranges(iomem, "reserved")])


def spans(rows):
    return [(int(a, 16), int(b, 16)) for a, b in rows]


def subtract(pool, start, end):
    return [(lo, hi) for a, b in pool for lo, hi in ((a, min(b, start)), (max(a, end), b))
            if lo < hi]


def model(data, ota, banks, reserved, initrd, page):
    """One top-down hypothesis. Never use the result as a boot or allocation map."""
    fixed = ota["fixed"]
    pool = banks
    for item in fixed.values():
        pool = subtract(pool, int(item["start"], 16), int(item["end_exclusive"], 16))
    pool = subtract(pool, *initrd)
    # An anonymous reservation matches the page-rounded blob length. Its purpose
    # is unknown. Treat it as occupied without assigning an FDT physical address.
    blob_len = (data["handoff"]["fdt_bytes"] + page - 1) // page * page
    matches = [(a, b) for a, b in reserved if b - a == blob_len and b <= initrd[0]]
    check(len(matches) == 1, "ambiguous anonymous reservation, review this boot")
    pool = subtract(pool, *matches[0])
    guesses = {}
    for name in data["dynamic_order"]:
        item = ota["dynamic"][name]
        length = int(item["size"][0], 16)
        lo, size = map(lambda v: int(v, 16), item["alloc-ranges"])
        # Model 2 MiB minimum alignment for reusable CMA pools on this 4 KiB build.
        alignment = max(0x200000 if name in data["cma_pages"] else page,
                        int(item.get("alignment", ["0"])[0], 16))
        for a, b in reversed(pool):
            start = (min(b, lo + size) - length) // alignment * alignment
            if start >= max(a, lo):
                end = start + length
                break
        else:
            raise ValueError("cannot place " + name)
        check(any(x <= start and end <= y for x, y in reserved), "uncovered hypothesis: " + name)
        guesses[name] = [hex(start), hex(end)]
        pool = subtract(pool, start, end)
    return guesses


def verify(data):
    ota = evidence("memory-map")
    display = data["display_memory"]
    check(display["pool_physical"] is None and display["scanout_physical"] is None and
          display["pool"] == "/reserved-memory/non_secure_display_region",
          "unverified display address")
    ident = data["identity"]
    check(ident["product"] == "madrid" and ident["build"] == BUILD and
          ident["revision"] == "2.0" and ident["soc_id"] == 707 and ident["dtbo_idx"] == 0,
          "unexpected Madrid variant")
    matches = [b for b in evidence("firmware")["36"]["bases"]
               if b["msm_id"] == [hex(ident["soc_id"]), "0x20000"] and
               b["index"] == ident["dtb_idx"] and b["gpu"] == ident["gpu"] and
               b["chipid"] == ident["chipid"]]
    check(len(matches) == 1 and matches[0]["index"] == 0, "ambiguous or conflicting DTB")
    cpu = data["cpu"]
    page = cpu["page_bytes"]
    check(page == 4096 and cpu["timer_dt_hz"] == 19200000 and len(cpu["midr"]) == 8,
          "CPU evidence")
    check(data["usable_ram"] is None and data["ddr_size"] == 16 and data["ddr_type"] == 8,
          "unexpected RAM claim")
    handoff = data["handoff"]
    check(all(handoff[k] is None for k in ("x0", "fdt_physical", "efi_map")) and
          not handoff["simple_framebuffer"] and handoff["fdt_header_reservations"] == 0,
          "unverified handoff claim")
    ram, reserved = spans(data["system_ram"]), spans(data["reserved"])
    reg = data["memory_reg"]
    check(set(reg) == {"/memory", "/memory@38000000"} and
          reg["/memory@38000000"] == ["0x38000000", "0x200000"] and
          (0x38000000, 0x38200000) in reserved, "auxiliary memory")
    values = [int(x, 16) for x in reg["/memory"]]
    check(len(values) == 44 and values[1::2].count(0) == 1, "unexpected memory tuples")
    banks = []
    for a, n in sorted(zip(values[::2], values[1::2])):
        if not n:
            continue
        lo, hi = (a + page - 1) // page * page, (a + n) // page * page
        check(lo < hi and (not banks or banks[-1][1] <= lo), "overlapping DRAM")
        if banks and banks[-1][1] == lo:
            banks[-1] = (banks[-1][0], hi)
        else:
            banks.append((lo, hi))
    expected = list(banks)
    top = expected[-1][1]
    check((top - page, top) in reserved, "unaccounted high page")
    expected[-1] = (expected[-1][0], top - page)
    check(expected == ram and len(ram) == 20, "FDT and System RAM disagree")
    start, end = (int(x, 16) for x in handoff["initrd"])
    initrd = (start, (end + page - 1) // page * page)
    check(start < end and start % page == 0 and initrd in reserved and
          any(a <= start and initrd[1] <= b for a, b in ram), "initrd coverage")
    check((0xf8c60000, 0xfb760000) in reserved, "splash is not confirmed reserved")
    order = data["dynamic_order"]
    check(len(order) == len(set(order)) and set(order) == set(ota["dynamic"]), "dynamic nodes")
    dynamic_cma = set(order) - {"dump_mem_region", "debug_kinfo_region"}
    pools = data["cma_pages"]
    check(set(pools) == dynamic_cma | {"oem_vm_region@f4000000", "qdss_apps_region@fd000000",
                                      "shm@f7c00000", "trust_ui_vm_region@f0000000"}, "CMA names")
    for name, count in pools.items():
        size = (ota["dynamic"][name]["size"][0] if name in dynamic_cma else ota["fixed"][name]["size"])
        check(count * page == int(size, 16), "CMA size mismatch")
    check(sum(pools.values()) * page == data["meminfo_kib"]["CmaTotal"] * 1024, "CMA total")
    for name, width, height, rotation in (("DSI-1", 1208, 2624, 0), ("DSI-2", 596, 976, 90)):
        s = data["displays"][name]
        check((s["width"], s["height"], s["rotation"]) == (width, height, rotation) and
              s["modes_hz"] == [24, 30, 60, 90, 120] and s["stride_pixels"] >= width and
              s["pitch_bytes"] == 4 * s["stride_pixels"] and s["fourcc"] == "AB24" and
              s["format"] == 1 and s["modifier"] == 0 and not s["compressed"] and
              s["buffers"] > 0 and s["firmware_framebuffer"] is s["scanout_address"] is None,
              "invalid display evidence")
    return dict(main_reg_bytes=sum(values[1::2]), system_ram_bytes=sum(b - a for a, b in ram),
                dynamic_cma_bytes=sum(pools[n] * page for n in dynamic_cma),
                inferred_only=model(data, ota, banks, reserved, initrd, page))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collect", action="store_true", help="read stock Madrid and print filtered JSON")
    args = parser.parse_args()
    data = collect() if args.collect else evidence("runtime")
    report = verify(data)
    print(json.dumps(data if args.collect else report, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, IndexError, struct.error):
        sys.exit("Madrid evidence incomplete or unexpected. Check build, permissions and inputs.")

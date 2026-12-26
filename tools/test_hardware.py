"""Host-only regression checks. No stock files needed for CI."""
import json
from pathlib import Path
import struct
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import runtime
import ufs_inventory as ufs
from check_inputs import check_profile, verify, verify_member
from extract import PARTS, assemble, extract, message, sha
from inventory import memory, nodes
from trees import FDT, overlay, split_vendor

ROOT = Path(__file__).resolve().parents[1]


def evidence(name):
    return json.loads((ROOT / "evidence" / (name + ".json")).read_bytes())


class UfsTests(unittest.TestCase):
    def test_replayed_resources(self):
        record = evidence("ufs")
        for name in ("31", "36"):
            original = evidence("firmware")[name]
            self.assertEqual(record["matched_msm_ids"][name], [row["msm_id"] for row in original["bases"]])
            self.assertIn("dtbo-0", original["fdt_sha256"])
        r = record["resources"]
        self.assertEqual(r["resets"], [ufs.GCC, 31])
        self.assertEqual(r["reset-gpios"], [ufs.TLMM, 226, 1])
        self.assertEqual(r["phy_compatible"], ["qcom,ufs-phy-qmp-v5-art"])
        self.assertEqual(r["iommus"], [ufs.SMMU, 96, 0])
        self.assertEqual(r["msi_parent"], ["/soc/interrupt-controller@17000000/msi-controller@17040000", 96])
        self.assertIsNone(r["dma_region"]["physical_address"])
        self.assertEqual(len(r["supplies"]), 8)
        self.assertEqual(len({s["path"] for s in r["supplies"].values()}), 7)
        self.assertEqual(r["supplies"]["host/vccq"], r["supplies"]["host/qcom,vccq-proxy-vote"])
        self.assertEqual([v["core_clk"] for v in r["opp_hz_by_level"].values()], [100000000, 450000000])

    def test_provider_identity_and_width(self):
        ref = struct.pack(">I", 8)
        tree = {ufs.GCC: {"phandle": ref, "#reset-cells": struct.pack(">I", 1)}}
        handles = ufs.references(tree)
        raw = ref + struct.pack(">I", 31)
        self.assertEqual(ufs.link(tree, handles, raw, "#reset-cells"), [ufs.GCC, 31])
        for bad in (ref, raw + ref, b"\0" * 8):
            with self.assertRaises(ValueError):
                ufs.link(tree, handles, bad, "#reset-cells")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            ufs.references({**tree, "/other": {"phandle": ref}})

    def test_iova_only(self):
        target, region = struct.pack(">I", 1), struct.pack(">I", 2)
        host = {"phandle": target, "memory-region": region}
        area = {"phandle": region, "iommu-addresses": struct.pack(">IQQ", 1, 0, 4096)}
        path = "/soc/ufshc_dma_resv_region"
        tree = {ufs.HOST: host, path: area}
        handles = ufs.references(tree)
        self.assertEqual(ufs.region(tree, handles, host), evidence("ufs")["resources"]["dma_region"])
        for change in ({"reg": bytes(16)}, {"size": bytes(8)},
                       {"iommu-addresses": struct.pack(">IQQ", 2, 0, 4096)},
                       {"iommu-addresses": struct.pack(">IQQ", 1, (1 << 64) - 1, 4096)}):
            with self.assertRaises(ValueError):
                ufs.region({**tree, path: {**area, **change}}, handles, host)


class ParserTests(unittest.TestCase):
    def test_unknown_input_never_creates_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            source = tmp / "unknown"
            source.write_bytes(b"not an OTA")
            with self.assertRaisesRegex(ValueError, "prefix"):
                extract(source, tmp / "images")
            self.assertFalse((tmp / "images").exists())

    def test_corruption_before_decompression(self):
        part = {7: [b"\x08\x01\x12\x01x"]}
        op = {2: [0], 3: [1], 8: [bytes.fromhex(sha(b"a"))]}
        with self.assertRaisesRegex(ValueError, "digest"):
            assemble(part, [op], lambda start, length: b"b")

    def test_manifest(self):
        self.assertEqual(message(b"\x08\x81\x01\x12\x01x"), {1: [129], 2: [b"x"]})
        for data in (b"\x08\x80", b"\x0a\x81\x01x", b"\x0d"):
            with self.assertRaises(ValueError):
                message(data)

    def test_bad_tree_length(self):
        blob = bytearray(4136)
        struct.pack_into("<8s5I", blob, 0, b"VNDRBOOT", 4, 4096, 0, 0, 0)
        struct.pack_into("<II", blob, 2096, 2128, 40)
        struct.pack_into(">4sI", blob, 4096, FDT, 0)
        with self.assertRaisesRegex(ValueError, "base DTB"):
            list(split_vendor(blob))

    def test_single_overlay(self):
        table = struct.pack(">16I", 0xd7b7ab1e, 104, 32, 32, 1, 32, 4096, 0, 40, 64, *([0]*6))
        dt = FDT + struct.pack(">I", 40) + bytes(32)
        self.assertEqual(overlay(table + dt), dt)
        with self.assertRaises(ValueError):
            overlay(table + dt[:-1])

    def test_fdt(self):
        body = struct.pack(">6I", 1, 0, 3, 0, 0, 2) + struct.pack(">I", 9)
        data = struct.pack(">10I", 0xd00dfeed, 89, 56, 84, 40, 17, 16, 0, 5, 28)
        data += bytes(16) + body + b"flag\0"
        self.assertEqual(nodes(data), {"/": {"flag": b""}})
        with self.assertRaises(ValueError):
            nodes(data[:-1])

    def test_half_open_ranges(self):
        tree = {"/reserved-memory": dict.fromkeys(("#address-cells", "#size-cells"),
                                                   struct.pack(">I", 2))}
        for name, start in [("a", 16), ("b", 31), ("c", 32)]:
            tree["/reserved-memory/" + name] = {"reg": struct.pack(">QQ", start, 16)}
        self.assertEqual(memory(tree)["overlaps"], [["a", "b"], ["b", "c"]])


class ReportTests(unittest.TestCase):
    def test_inventory_is_not_a_boot_target(self):
        board = tomllib.loads((ROOT / "board.toml").read_text(encoding="utf8"))
        self.assertFalse(board["board"].get("example", False))
        self.assertEqual(board["components"]["include"], ["ArmDTPlatform", "ArmCpu", "DarwinBoot", "XnuPrelink"])
        self.assertNotIn("dram_size", board["payload"])
        self.assertNotIn("uefi_fd", board)
        self.assertEqual(board["bootimg"]["image"], dict(header_version=4,
                         embed_ramdisk_in_kernel=True, ramdisk_compression="uefi-chunks"))
        data = evidence("memory-map")
        self.assertIsNone(data["usable_ram"])
        self.assertEqual((len(data["fixed"]), len(data["dynamic"]), len(data["other"])), (64, 12, 1))
        fixed = sorted((int(r["start"], 16), int(r["end_exclusive"], 16), int(r["size"], 16))
                       for r in data["fixed"].values())
        end = 0
        for start, stop, size in fixed:
            self.assertLessEqual(end, start)
            self.assertEqual(stop - start, size)
            end = stop
        self.assertFalse(data["overlaps"])

    def test_phone_profile(self):
        board = tomllib.loads((ROOT / "board.toml").read_text(encoding="utf8"))
        name = board["board"]["os_profile"]
        self.assertEqual(name, "ios-27.0.1-24A446")
        phone = tomllib.loads((ROOT / "os-profiles" / name / "profile.toml").read_text(encoding="utf8"))
        self.assertEqual(phone["os"]["arch"], "arm64e")
        self.assertEqual(phone["os"]["xnu_version"], "12377.121.6")
        self.assertEqual(phone["os"]["darwin"], "25.5.0")
        self.assertEqual(phone["os"]["ios_version"], "27.0")
        self.assertEqual((phone["ipsw"]["version"], phone["ipsw"]["build"]), ("27.0.1", "24A446"))
        self.assertEqual(phone["ipsw"]["product"], "iPhone17,1")
        self.assertEqual(phone["adt"]["root"]["string"]["compatible"], "D93AP")
        self.assertEqual(int(board["payload"]["adt"]["chip_id"], 16), phone["ipsw"]["chip_id"])
        self.assertEqual(phone["ipsw"]["board_id"], phone["adt"]["chosen"]["u32"]["board-id"])
        self.assertEqual(board["kernel"]["defconfig"], board["package"]["defconfig"][name])
        check_profile(phone["ipsw"])

    def test_component_pins(self):
        spec = tomllib.loads((ROOT / "os-profiles/ios-27.0.1-24A446/profile.toml").read_text(encoding="utf8"))["ipsw"]
        for invalid in (dict(spec, sha256=spec["archive_sha256"]), dict(spec, fetch=spec["fetch"][:-1]),
                        dict(spec, sha256={}), dict(spec, archive_sha256="bad")):
            with self.assertRaises(ValueError):
                check_profile(invalid)

    def test_member_digests(self):
        import hashlib
        data = b"test component"
        sha256 = hashlib.sha256(data).hexdigest()
        digest = hashlib.sha384(data).digest()
        verify_member(data, sha256, digest)
        for pin, manifest in [("0" * 64, digest), (sha256, bytes(48)), (sha256, None)]:
            with self.assertRaises(ValueError):
                verify_member(data, pin, manifest)

    def test_wrong_restore_variant_and_swapped_caches(self):
        spec = tomllib.loads((ROOT / "os-profiles/ios-27.0.1-24A446/profile.toml").read_text(encoding="utf8"))["ipsw"]
        ipsw = Mock()
        ipsw.identity = {"Info": {"Variant": "Recovery Customer Install"}}
        with self.assertRaisesRegex(ValueError, "variant"):
            verify(ipsw, spec)
        ipsw.identity["Info"]["Variant"] = "Customer Erase Install (IPSW)"
        members = {"KernelCache": "kernelcache.release.iphone17", "DeviceTree": "DeviceTree.d93ap.im4p",
                   "OS": "043-70165-666.dmg.aea", "Cryptex1,SystemOS": "043-69419-713.dmg.aea",
                   "StaticTrustCache": "043-69419-713.dmg.aea.trustcache",
                   "Cryptex1,SystemTrustCache": "043-70165-666.dmg.aea.trustcache"}
        ipsw.member.side_effect = members.__getitem__
        with self.assertRaisesRegex(ValueError, "pairing"):
            verify(ipsw, spec)
        ipsw.extract.assert_not_called()

    def test_firmware_manifest(self):
        parts = evidence("firmware")["36"]["partitions"]
        rows = [row.split(" | ") for row in (ROOT / "proprietary-files.txt").read_text().splitlines()
                if row and not row.startswith("#")]
        self.assertEqual(len(rows), len(parts))
        self.assertEqual({Path(name).stem: digest for name, source, digest, consumer in rows},
                         {name: data["sha256"] for name, data in parts.items()})

    def test_firmware(self):
        a, b = (evidence("firmware")[v] for v in ("31", "36"))
        self.assertEqual(a["bases"], b["bases"])
        self.assertEqual(len({tuple(row["msm_id"]) for row in a["bases"]}), 4)
        for doc in (a, b):
            self.assertEqual(set(doc["partitions"]), PARTS)
            self.assertEqual(len(doc["fdt_sha256"]), 28)
            for row in doc["partitions"].values():
                self.assertRegex(row["sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(a["partitions"]["boot"]["kernel_sha256"],
                         b["partitions"]["boot"]["kernel_sha256"])
        self.assertEqual({k for k, v in a["fdt_sha256"].items() if v != b["fdt_sha256"][k]},
                         {"dtbo-0", *(f"vendor_boot-{i}" for i in range(4))})

    def test_wiring(self):
        hw = evidence("hardware")
        ctrls = hw["controllers"]
        self.assertEqual(len(ctrls), 41)
        self.assertEqual(len([p for p in ctrls if p.startswith("/cpus/")]), 8)
        self.assertEqual(ctrls["/soc/ufshc@1d84000"]["iommus"], ["/soc/apps-smmu@2e00000", 96, 0])
        touch = {d["compatible"][0]: (int(d["goodix,max-x"][0], 16),
                                     int(d["goodix,max-y"][0], 16))
                 for d in ctrls.values() if "goodix,max-x" in d}
        self.assertEqual(touch, {"goodix,gt9926": (1208, 2624), "goodix,gt9615": (976, 596)})
        self.assertEqual(len(hw["panel_timings"]), 6)


class RuntimeTests(unittest.TestCase):
    def test_display_links(self):
        links = evidence("runtime")["display_memory"]
        normal, _, secure = [row[0] for row in links["iommu_device_start_size"]]
        tree = {"/soc": {"#address-cells": struct.pack(">I", 2), "#size-cells": struct.pack(">I", 2)},
                links["heap"]: {"memory-region": b"pool"},
                links["pool"]: {"phandle": b"pool", "size": struct.pack(">Q", 200 << 20)},
                normal: {"phandle": b"norm", "memory-region": b"part"},
                secure: {"phandle": b"secu", "memory-region": b"part"},
                links["partition"]: {"phandle": b"part", "iommu-addresses": b"".join(
                    struct.pack(">4sQQ", h, a, s) for h, a, s in [
                        (b"norm", 0, 0x20000), (b"norm", 0xf8c94000, 0x2ac8000),
                        (b"secu", 0, 0x20000)])}}
        self.assertEqual(runtime.display_links(tree), links)
        tree[links["partition"]]["reg"] = bytes(16)
        with self.assertRaisesRegex(ValueError, "partition"):
            runtime.display_links(tree)

    def test_display_pool_base_is_not_unique_from_coverage(self):
        # Counterfactual order only. Do not replace the observed FDT order.
        data = evidence("runtime")
        original = runtime.verify(data)["inferred_only"]
        order = data["dynamic_order"]
        display, dma = "non_secure_display_region", "qmc_dma_region"
        i, j = order.index(display), order.index(dma)
        order[i], order[j] = order[j], order[i]
        other = runtime.verify(data)["inferred_only"]
        self.assertEqual({n for n in original if original[n] != other[n]}, {display, dma})
        self.assertEqual(original[display], ["0xe1800000", "0xee000000"])
        self.assertEqual(other[display], ["0xe0800000", "0xed000000"])
        data["display_memory"]["scanout_physical"] = "0xf8c94000"
        with self.assertRaisesRegex(ValueError, "unverified display"):
            runtime.verify(data)

    def test_primary_targets(self):
        record = evidence("interaction")
        live = evidence("runtime")
        self.assertEqual(record["build"], live["identity"]["build"])
        self.assertFalse(record["rear_touch_verified"])
        screen = live["displays"]["DSI-1"]
        w, h = screen["width"], screen["height"]
        touch = record["primary"]
        self.assertEqual(touch["raw_max"], [100*w-1, 100*h-1])
        targets = [(16, 16), (84, 16), (50, 52), (16, 84), (84, 84)]
        for (x, y, dx, dy), (u, v) in zip(touch["samples_xy_dx_dy"], targets, strict=True):
            self.assertLess(abs(x/w - u/100), 0.05)
            self.assertLess(abs(y/h - v/100), 0.05)
            self.assertLessEqual(max(abs(dx), abs(dy)), 9)  # recorded session only

    def test_panel_observations(self):
        states = evidence("interaction")["panel_states_primary_rear"]
        self.assertEqual(len(states), 6)
        for primary, code in (("On", 0), ("Off", 5)):
            for rear, value in (("On", 0), ("Off", 5), ("DozeSuspend", 1 if code == 0 else 2)):
                self.assertEqual(states[f"{primary}/{rear}"], [code, value])

    def test_ota_and_ram(self):
        d = evidence("runtime")
        report = runtime.verify(d)
        self.assertEqual(report["main_reg_bytes"] - report["system_ram_bytes"], 6144)
        self.assertEqual(report["system_ram_bytes"], 16362758144)
        self.assertEqual(report["dynamic_cma_bytes"], 374 * 1024**2)
        self.assertEqual(len(report["inferred_only"]), 12)
        self.assertNotIn("inferred_only", d)
        self.assertIsNone(d["usable_ram"])

    def test_reject_conflicting_evidence(self):
        for path, value in [
                (("identity", "dtb_idx"), 2), (("identity", "chipid"), "0x44051400"),
                (("system_ram", 0, 0), "0x0"), (("memory_reg", "/memory", 1), "0xfffffff"),
                (("cma_pages", "linux,cma"), 0), (("dynamic_order", 0), "unknown"),
                (("handoff", "initrd", 1), "0xd7801000"), (("handoff", "x0"), "0"),
                (("displays", "DSI-2", "pitch_bytes"), 2384),
                (("displays", "DSI-1", "scanout_address"), "0xf8c60000")]:
            with self.subTest(path=path):
                d = evidence("runtime")
                target = d
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                with self.assertRaises(ValueError):
                    runtime.verify(d)

    def test_aggregate_reservations_are_required(self):
        d = evidence("runtime")
        d["reserved"].remove(["0xde400000", "0xefe00000"])
        with self.assertRaisesRegex(ValueError, "uncovered"):
            runtime.verify(d)

    def test_iomem_bounds(self):
        text = "1000-1fff : reserved\n  1000-1fff : reserved\n2000-2fff : other"
        self.assertEqual(runtime.ranges(text, "reserved"), [(4096, 8192)])
        with self.assertRaises(ValueError):
            runtime.ranges("0000-0000 : System RAM", "System RAM")

    def test_adb_guard(self):
        for rows in (b"", b"x offline", b"x device transport_id:1\ny device transport_id:2"):
            with patch.object(runtime, "adb", return_value=b"List of devices attached\n" + rows) as adb:
                with self.assertRaises(ValueError):
                    runtime.reader()
                adb.assert_called_once_with("devices", "-l")
        with patch.object(runtime, "adb", side_effect=[
                b"List of devices attached\nx device transport_id:7\n", b"other"]) as adb:
            with self.assertRaises(ValueError):
                runtime.reader()
            adb.assert_called_with("-t", "7", "exec-out", "getprop ro.product.device")

    def test_display_filter(self):
        def sample(command):
            if command.endswith("/status"):
                return "connected"
            if command.endswith("/modes"):
                return "1208x2624x120cmd\n596x976x60cmd"
            if command.endswith("/panel_info"):
                return "panel_name=mdss_dsi_MADRID_" + (
                    "42_02_0a_prim_dsc_cmd" if "DSI-0" in command else "42_06_0a_sec_dsc_cmd")
            self.assertEqual(command, "dumpsys SurfaceFlinger")
            lines = ["private_app | 1208 (9999) x 2624 | 1 | 1 | usage | other"]
            for w, h, s, r in [(1208, 2624, 1216, 0), (596, 976, 640, 90)]:
                lines += [
                    f"private_handle | {w} ({s}) x {h} | 1 | 1 | usage | LegacyFramebufferSurface",
                    f"name:LegacyFramebufferSurface, id:123, w/h:{w}x{h}, usage:0, "
                    "fourcc/mod:875708993/0, compressed: false",
                    f"framebufferSpace=ProjectionSpace{{bounds=Rect(0, 0, {w}, {h}), "
                    f"orientation=ROTATION_{r}}}"]
            return "\n".join(lines)

        args = ("msm_drm.dsi_display0=qcom,mdss_dsi_madrid_42_02_0a_prim_dsc_cmd: "
                "msm_drm.dsi_display1=qcom,mdss_dsi_madrid_42_06_0a_sec_dsc_cmd:")
        screens = runtime.displays(sample, args)
        self.assertNotIn("private", json.dumps(screens))
        self.assertEqual(screens["DSI-2"]["pitch_bytes"], 2560)
        with self.assertRaisesRegex(ValueError, "panel disagreement"):
            runtime.displays(sample, args.replace("42_02", "42_00"))


if __name__ == "__main__":
    unittest.main()

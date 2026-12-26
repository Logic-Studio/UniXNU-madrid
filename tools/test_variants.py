"""Offline checks for Madrid restore comparisons. No IPSW or network is needed."""
from copy import deepcopy
import hashlib
from io import BytesIO
import json
import plistlib
import tempfile
import tomllib
from pathlib import Path
import unittest
from zipfile import ZipFile

import check_variants as v


def phone():
    return tomllib.loads((v.ROOT / "os-profiles" / v.PROFILE / "profile.toml").read_text("utf8"))


class Profile(unittest.TestCase):
    def test_isolation(self):
        original = (v.ROOT / "board.toml").read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            target = v.temporary_board(Path(tmp))
            board = tomllib.loads((target / "board.toml").read_text(encoding="utf8"))
            for name in v.TABLETS:
                item = board["os_overrides"][name]
                self.assertEqual(board["package"]["defconfig"].pop(name), v.CONFIG)
                self.assertEqual(item["kernel"]["config_fragments"][-1], "os:configs/ipados.config")
                self.assertEqual(item["kernel"]["patch_series"][-1], "os:patches/xnu/series")
                self.assertEqual(item["payload"]["adt"], {"chip_id": "8142"})
            self.assertEqual(set(board.pop("os_overrides")), set(v.TABLETS))
            self.assertEqual(board, tomllib.loads(original.decode("utf8")))
            self.assertFalse((target / "patches/xnu/d93-platform-rpc.patch").exists())
        self.assertEqual((v.ROOT / "board.toml").read_bytes(), original)

    def test_reject_wrong_resolved_root_or_product(self):
        profile = phone()
        board = deepcopy(profile)
        base = tomllib.loads((v.ROOT / "board.toml").read_text(encoding="utf8"))
        for key in ("board", "package", "arch"):
            board[key] = base[key]
        board["soc"] = {"name": "sm8975"}
        options = board["payload"]["adt"]
        options["chip_id"] = "8140"
        self.assertEqual(v.selection(board, profile)["product"], "iPhone17,1")
        for row, key, value in [(options, "root_match_volume_uuid", profile["root"]["systemos_volume_uuid"]),
                                (options, "chip_id", "8142"), (board["adt"]["chosen"]["u32"], "board-id", 2),
                                (board["userdata"], "windows", board["userdata"]["windows"][:1]),
                                (board["arch"], "page_size", 4096), (board["board"], "os_profile", v.TABLETS[0])]:
            previous = row[key]
            row[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                v.selection(board, profile)
            row[key] = previous

    def test_host_evidence(self):
        record = json.loads((v.ROOT / "evidence/restore-variants.json").read_bytes())
        self.assertEqual(record["scope"], "host")
        table = record["profiles"]
        self.assertEqual(set(table), {v.PROFILE, *v.TABLETS})
        self.assertEqual(len({row["root_uuid"] for row in table.values()}), 3)
        self.assertEqual(len({row["system_uuid"] for row in table.values()}), 3)
        self.assertEqual(table[v.PROFILE]["root_uuid"], phone()["root"]["os_volume_uuid"])
        for name, row in table.items():
            self.assertEqual(row["page_size"], 16384)
            self.assertEqual(row["chip"], "8140" if name == v.PROFILE else "8142")
            self.assertEqual(row["config_fragment"], "os:configs/ios.config" if name == v.PROFILE
                             else "os:configs/ipados.config")
            members = row["release"]["members"]
            self.assertEqual(members.keys(), {*v.WINDOWS, *v.BOOT, *v.SIDE})
            for key, item in members.items():
                self.assertGreater(item["size"], 0)
                self.assertRegex(item["manifest_sha384"], r"^[0-9a-f]{96}$")
                self.assertEqual("sha256" in item, key not in v.WINDOWS)
                if key not in v.WINDOWS:
                    self.assertRegex(item["sha256"], r"^[0-9a-f]{64}$")
        phone27, tablet27 = [table[k]["release"]["members"] for k in (v.PROFILE, v.TABLETS[0])]
        for key in phone27:
            self.assertNotEqual(phone27[key]["manifest_sha384"], tablet27[key]["manifest_sha384"])


class Manifest(unittest.TestCase):
    def setUp(self):
        self.spec = phone()["ipsw"]
        self.spec.pop("sha256")
        self.members = {}
        names = ("Base.dmg.aea", "Other.dmg.aea", "Kernel", "Tree", "Firmware/Base.dmg.aea.trustcache",
                 "Firmware/Other.dmg.aea.trustcache", "Firmware/Base.dmg.aea.root_hash",
                 "Firmware/Other.dmg.aea.root_hash", "Firmware/Base.dmg.aea.mtree")
        items = {}
        for key, name in zip((*v.WINDOWS, *v.BOOT, *v.SIDE), names, strict=True):
            data = self.members[name] = key.encode()
            items[key] = dict(Info=dict(Path=name, Personalize=key not in v.WINDOWS),
                              Digest=hashlib.sha384(data).digest())
        self.rows = [dict(Info=dict(DeviceClass="d93ap", Variant=variant, RestoreBehavior=kind),
                          ApChipID="0x8140", ApBoardID="0xc", Manifest=deepcopy(items))
                     for variant, kind in v.VARIANTS.items()]

    def examine(self):
        data = BytesIO()
        manifest = dict(SupportedProductTypes=["iPhone17,1"], ProductBuildVersion="24A446", ProductVersion="27.0.1",
                        BuildIdentities=self.rows)
        with ZipFile(data, "w") as archive:
            archive.writestr("BuildManifest.plist", plistlib.dumps(manifest))
            for name, value in self.members.items():
                archive.writestr(name, value)
        with ZipFile(data) as archive:
            return v.examine(archive, self.spec)

    def test_disks_remain_unverified(self):
        # A ZIP-member hash is not interchangeable with the digest of the logical disk.
        self.members["Base.dmg.aea"] = b"not a disk"
        items = self.examine()["members"]
        self.assertNotIn("sha256", items["OS"])
        self.assertEqual(items["DeviceTree"]["sha256"], hashlib.sha256(b"DeviceTree").hexdigest())

    def test_corrupt_content_or_different_install_pair(self):
        self.members["Kernel"] = b"other kernel"
        with self.assertRaisesRegex(ValueError, "content"):
            self.examine()
        self.members["Kernel"] = b"KernelCache"
        self.rows[1]["Manifest"]["OS"]["Digest"] = b"x" * 48
        with self.assertRaisesRegex(ValueError, "disagreement"):
            self.examine()

    def test_reject_ambiguous_identity_and_mixed_board(self):
        self.rows.append(self.rows[1])
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            self.examine()
        self.rows.pop()
        self.rows[1]["ApChipID"] = "0x8142"
        with self.assertRaisesRegex(ValueError, "identity"):
            self.examine()


if __name__ == "__main__":
    unittest.main()

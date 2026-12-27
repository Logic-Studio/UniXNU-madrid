"""Offline checks for Madrid restore comparisons. No IPSW or network is needed."""
from copy import deepcopy
import hashlib
from io import BytesIO
import json
import plistlib
import struct
import tempfile
import tomllib
from pathlib import Path
import unittest
from zipfile import ZipFile

import tablet_native as tablet
import check_variants as v
from qemu_storage import abi
import virtio_abi26 as abi26


def phone():
    return tomllib.loads((v.ROOT / "os-profiles" / v.PROFILE / "profile.toml").read_text("utf8"))


class TabletPrelink(unittest.TestCase):
    def test_archived_summary_uses_the_tablet_collection(self):
        import tablet_prelink as link
        folder = v.ROOT / "evidence"
        report = json.loads((folder / "23f84-prelink.json").read_bytes())
        phone_report = json.loads((folder / "23f77-prelink.json").read_bytes())
        metadata = json.loads((folder / "restore-dependencies.json").read_bytes())
        tablet_row = metadata["results"]["J820AP-23F84"]
        self.assertEqual(report["profile"], tablet.PROFILE)
        self.assertEqual(report["profile"], tablet_row["comparison"])
        self.assertEqual(report["tablet"], tablet_row["cache"])
        self.assertEqual(report["tablet"], phone_report["comparison"])
        self.assertNotEqual(report["tablet"], phone_report["phone"])
        self.assertFalse(report["boot_verified"])
        self.assertEqual(report["page_size"], 16384)
        for key in ("prelink", "upstream"):
            self.assertEqual(report[key], metadata[key])
        self.assertRegex(report["source"], r"^[a-f0-9]{40}$")
        for key in ("native", "pairing", "reference"):
            self.assertRegex(report[key], r"^[a-f0-9]{64}$")
            self.assertNotEqual(report[key], phone_report[key])
        spec = dict(roots=report["roots"]["profile"], tool="kits/XnuPrelink/emit_prelink.py")
        self.assertEqual(report["roots"], link.scopes(spec))
        self.assertEqual(len(spec["roots"]), tablet_row["roots"])
        self.assertEqual(len(report["results"]["profile"]["closure"]), tablet_row["closure"])

    def test_archived_strict_failures_are_not_runtime_results(self):
        report = json.loads((v.ROOT / "evidence/23f84-prelink.json").read_bytes())
        scopes = report["results"]
        self.assertEqual(set(scopes), {"profile", "storage"})
        self.assertEqual(scopes["profile"]["matcher"], scopes["storage"]["matcher"])
        self.assertLess(set(scopes["storage"]["closure"]), set(scopes["profile"]["closure"]))
        for label, size, targets, uses in (("profile", 38, 51, 141), ("storage", 23, 39, 96)):
            row = scopes[label]
            self.assertEqual(len(set(row["closure"])), size)
            self.assertTrue(set(report["roots"][label]) <= set(row["closure"]))
            self.assertTrue(row["owners"].keys() <= set(row["closure"]))
            self.assertEqual((row["targets"], row["uses"]), (targets, uses))
            self.assertEqual(sum(r["uses"] for r in row["owners"].values()), uses)
            self.assertEqual(row["missing_address_space"], "output collection")
            self.assertTrue(row["different_base"])
            self.assertFalse(row["retained_image"])
            self.assertFalse(row["mapping_complete"])
            self.assertEqual(row["generated_stubs"], 0)
        storage = scopes["storage"]["owners"]
        self.assertEqual(storage["com.apple.filesystems.apfs"], dict(targets=6, uses=10))
        self.assertEqual(storage["com.apple.iokit.IOStorageFamily"], dict(targets=3, uses=3))
        self.assertEqual(storage["com.apple.security.AppleImage4"], dict(targets=1, uses=1))

    def test_scope_and_source_ownership(self):
        import tablet_prelink as link
        prior = json.loads((v.ROOT / "evidence/23f77-prelink.json").read_bytes())
        storage = prior["roots"]["storage"]
        roots = storage + ["other." + str(i) for i in range(23)]
        spec = dict(roots=roots, tool="kits/XnuPrelink/emit_prelink.py")
        self.assertEqual(link.scopes(spec), dict(profile=roots, storage=storage))
        for bad in (dict(spec, roots=roots[1:] + ["new"]), dict(spec, roots=roots[:-1] + [roots[0]]),
                    dict(spec, roots=roots[:-1] + ["!excluded"]), dict(spec, tool="local.py"),
                    dict(spec, extra_args=["--allow-missing"])):
            with self.assertRaises(ValueError):
                link.scopes(bad)

    def test_refusal_is_separate_from_collection_and_runtime(self):
        import tablet_prelink as link
        expected = dict(inputs={"entry": "com.apple.kernel"}, init={"first": "0x10"}, reference="ref",
                        base=16384, origin=32768)
        report = dict(format="MH_FILESET", closure=["a", "b"], inputs=expected["inputs"],
                      collection_base="0x4000", collection_slide="-0x4000", missing_address_space="output collection",
                      stubbed={}, stub_symbol=None, reference_sha256="ref", matcher_signature="matcher",
                      page_size=16384, early_security_init=expected["init"], runtime_qualified=False,
                      loadable=False, missing={"a": {"1": 1, "2": 1}, "b": {"2": 5}},
                      mapping_complete=False, candidate_written=False)

        def summarize(data, status=1, written=False):
            return link.summarize(data, status, written, expected, {"a", "b"})

        failed = summarize(report)
        self.assertEqual((failed["targets"], failed["uses"]), (2, 7))
        self.assertTrue(failed["different_base"])
        self.assertEqual(failed["missing_address_space"], "output collection")
        for origin in (0, expected["base"]):
            alt = dict(report, collection_slide=hex(expected["base"] - origin))
            row = link.summarize(alt, 1, False, dict(expected, origin=origin), {"a", "b"})
            self.assertEqual(row["different_base"], origin != expected["base"])
        for key, value in (("stubbed", {"a": 1}), ("runtime_qualified", True), ("loadable", True),
                           ("page_size", 4096), ("allow_missing", True), ("early_security_init", {}),
                           ("inputs", {}), ("reference_sha256", "other"), ("closure", ["b"]),
                           ("missing_address_space", "original collection"), ("collection_base", "0x8000"),
                           ("collection_slide", "0x0"), ("collection_slide", "0xffffffffffffc000"),
                           ("mapping_complete", True), ("candidate_written", True),
                           ("missing", {"c": {"1": 1}}), ("missing", {"a": {"1": 0}})):
            with self.subTest(field=key), self.assertRaises(ValueError):
                summarize(dict(report, **{key: value}))
        with self.assertRaises(ValueError):
            summarize(report, 0)
        with self.assertRaises(ValueError):
            summarize(report, 1, True)
        complete = dict(report, missing={}, mapping_complete=True, candidate_written=True)
        result = summarize(complete, 0, True)
        self.assertEqual((result["targets"], result["uses"], result["retained_image"]), (0, 0, False))


class Profile(unittest.TestCase):
    def test_tablet_comparison_keeps_source_and_fixups_local(self):
        source = v.ROOT / "configs" / v.CONFIG
        before = source.read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = tablet.stage(root)
            expected = before.decode("utf8").replace("\r\n", "\n").rstrip()
            expected += '\nCONFIG_XNU_KERNEL_CHAINED_FIXUPS=y\nCONFIG_XNU_CRYPTO_BOOTSTRAP="source"\n'
            self.assertEqual((target / "configs" / v.CONFIG).read_text(encoding="utf8"), expected)
            self.assertEqual((target / "unixnu.lock").read_bytes(), (v.ROOT / "unixnu.lock").read_bytes())
            self.assertFalse((target / "os-profiles").exists())
            self.assertFalse((target / "patches/xnu/d93-platform-rpc.patch").exists())
            with self.assertRaises(ValueError):
                tablet.stage(root)
        self.assertEqual(source.read_bytes(), before)

    def test_tablet_native_configuration(self):
        config = dict(XNU_ARM64_16K_PAGES=True, XNU_KERNEL_CHAINED_FIXUPS=True,
                      XNU_CRYPTO_BOOTSTRAP="source", XNU_SOURCE_CORECRYPTO14=True)
        tablet.verify_config(config)
        for key in config:
            with self.subTest(missing=key), self.assertRaises(ValueError):
                tablet.verify_config({k: v for k, v in config.items() if k != key})
        for key in tablet.DISALLOWED:
            with self.subTest(extra=key), self.assertRaises(ValueError):
                tablet.verify_config({**config, key: True})
        with self.assertRaises(ValueError):
            tablet.verify_config(dict(config, XNU_CRYPTO_BOOTSTRAP="prelinked"))

    def test_only_explicit_tablet_workflow_selects_comparison(self):
        workflows = v.ROOT / ".github/workflows"
        child = (workflows / "components-23f84.yml").read_text("utf8")
        self.assertEqual(child.count("profile: " + tablet.PROFILE), 1)
        self.assertIn("uses: ./.github/workflows/components.yml", child)
        self.assertIn("tools/tablet_native.py", child)
        common = (workflows / "components.yml").read_text("utf8")
        self.assertIn("inputs.profile || '" + v.PROFILE + "'", common)
        self.assertIn('defconfig madrid_defconfig -D "$device" --os "$MADRID_OS"', common)
        self.assertIn('build kernel --skip-prelink --os "$MADRID_OS"', common)
        self.assertNotIn("build payload", common)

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
            for name in v.TABLETS:
                del board["os_overrides"][name]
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

    def test_two_phone_profiles_have_separate_inputs(self):
        default = phone()
        base = tomllib.loads((v.ROOT / "board.toml").read_text(encoding="utf8"))
        self.assertEqual(base["board"]["os_profile"], v.PROFILE)
        old = tomllib.loads((v.ROOT / "os-profiles" / v.PHONES[1] / "profile.toml").read_text("utf8"))
        self.assertEqual((old["ipsw"]["product"], old["ipsw"]["build"], old["os"]["ios_version"]),
                         ("iPhone17,1", "23F77", "26.0"))
        self.assertNotEqual(old["kernel"]["prelink"]["kernelcache_sha256"],
                            default["kernel"]["prelink"]["kernelcache_sha256"])
        self.assertNotEqual(old["ipsw"]["archive_sha256"], default["ipsw"]["archive_sha256"])
        self.assertTrue(set(old["ipsw"]["sha256"].values()).isdisjoint(default["ipsw"]["sha256"].values()))
        self.assertEqual(len(old["ipsw"]["sha256"]), 6)
        evidence = json.loads((v.ROOT / "evidence/active-checkpoints.json").read_bytes())["offline"]
        self.assertEqual(evidence["archive"], old["ipsw"]["archive_sha256"])
        releases = json.loads((v.ROOT / "evidence/restore-variants.json").read_bytes())["profiles"]
        for role, key in zip(("OS", "SystemOS"), v.WINDOWS, strict=True):
            volume = evidence["volumes"][role]
            self.assertEqual(old["root"][role.lower() + "_volume_uuid"], volume["apfs"]["uuid"])
            self.assertEqual(releases[v.PHONES[1]]["release"]["members"][key]["manifest_sha384"],
                             volume["raw_sha384"])
        self.assertEqual(old["payload"]["adt"]["root_match_volume_uuid"], old["root"]["os_volume_uuid"])
        self.assertEqual(set(base["os_overrides"]), {v.PHONES[1]})
        override = base["os_overrides"][v.PHONES[1]]
        self.assertEqual(set(override), {"kernel"})
        self.assertEqual(set(override["kernel"]), {"patch_series"})

    def test_ci_keeps_the_selected_os_on_each_command(self):
        workflow = (v.ROOT / ".github/workflows/components.yml").read_text(encoding="utf8")
        calls = [line.strip() for line in workflow.splitlines() if line.strip().startswith("./unixnu ")]
        self.assertEqual([line.split()[1] for line in calls],
                         ["defconfig", "fetch", "status", "tree", "build", "build"])
        for call in calls:
            with self.subTest(call=call):
                self.assertEqual(call.count('--os "$MADRID_OS"'), 1)
        self.assertIn('WORK=$PWD/out/madrid/$MADRID_OS/madrid', workflow)
        self.assertIn('board["os"]["ios_version"]', workflow)

    def test_compatibility_build_inputs(self):
        workflows = v.ROOT / ".github/workflows"
        caller = (workflows / "components-23f77.yml").read_text(encoding="utf8")
        paths = {line.strip()[2:] for line in caller.splitlines() if line.strip().startswith("- ")}
        self.assertLessEqual({".github/workflows/components.yml", "board.toml", "configs/madrid_defconfig",
                              "feeds.toml", "unixnu.lock", "patches/xnu/**", f"os-profiles/{v.PHONES[1]}/**"},
                             paths)
        for name in ("components.yml", "qemu-storage.yml"):
            with self.subTest(workflow=name):
                text = (workflows / name).read_text(encoding="utf8")
                self.assertIn("shasum -a 256 kernel.macho kernel.json status.json > native-inputs.sha256", text)
                self.assertIn("modules.txt,native-inputs.sha256} ../reference/", text)

    def test_host_evidence(self):
        record = json.loads((v.ROOT / "evidence/restore-variants.json").read_bytes())
        self.assertEqual(record["scope"], "host")
        table = record["profiles"]
        self.assertEqual(set(table), {*v.PHONES, *v.TABLETS})
        self.assertEqual(len({row["root_uuid"] for row in table.values()}), len(table))
        self.assertEqual(len({row["system_uuid"] for row in table.values()}), len(table))
        self.assertEqual(table[v.PROFILE]["root_uuid"], phone()["root"]["os_volume_uuid"])
        for name, row in table.items():
            self.assertEqual(row["page_size"], 16384)
            self.assertEqual(row["chip"], "8140" if name in v.PHONES else "8142")
            self.assertEqual(row["config_fragment"], "os:configs/ios.config" if name in v.PHONES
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

    def test_recovery_erase_is_not_a_customer_install(self):
        normal = self.examine()
        recovery = deepcopy(self.rows[0])
        recovery["Info"]["Variant"] = "Recovery Customer Install"
        recovery["Manifest"]["OS"]["Info"]["Path"] = "Recovery.dmg.aea"
        del recovery["Manifest"]["Cryptex1,SystemOS"]
        self.rows.insert(0, recovery)
        self.assertEqual(self.examine()["members"], normal["members"])
        self.rows.pop(1)
        with self.assertRaisesRegex(ValueError, "install pair"):
            self.examine()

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


class StorageObjects(unittest.TestCase):
    @staticmethod
    def obj(major):
        # One external method in an arm64e relocatable object.
        cls = abi.DRIVER
        label = f"__ZTV{len(cls)}{cls}".encode() + b"\0"
        strings = b"\0" + label + b"_method\0"
        header = struct.pack("<8I", 0xfeedfacf, 0x100000c, 0xc0000002, 1, 3, 200, 0, 0)
        segment = bytearray(152)
        struct.pack_into("<II", segment, 0, 0x19, len(segment))
        struct.pack_into("<I", segment, 64, 1)
        struct.pack_into("<QQ4I", segment, 104, 0, 24, 232, 3, 256, 1)
        tab = struct.pack("<6I", 2, 24, 264, 2, 296, len(strings))
        deploy = struct.pack("<6I", 0x32, 24, 2, major << 16, 0, 0)
        data = bytes(16) + struct.pack("<QII", 1 << 63, 16, 0xbe000001)
        base = struct.pack("<IBBHQ", 1, 0xf, 1, 0, 0)
        method = struct.pack("<IBBHQ", 1 + len(label), 1, 0, 0, 0)
        return header + segment + tab + deploy + data + base + method + strings

    def test_deployment_is_explicit(self):
        old = self.obj(26)
        new = self.obj(27)
        expected = ([("_method", 11)], [(1, 0, 0, 0)], ["_method"])
        self.assertEqual(abi.object_info(old, abi.DRIVER, ios=26), expected)
        self.assertEqual(abi.object_info(new, abi.DRIVER), expected)
        for data, options in ((old, {}), (new, {"ios": 26}), (old, {"ios": 25}), (new[:200], {})):
            with self.assertRaises(ValueError):
                abi.object_info(data, abi.DRIVER, **options)

    def test_compile_record_target(self):
        triple = "arm64e-apple-ios26.0.0"
        for args in (["--target="+triple], ["-target", triple]):
            self.assertEqual(abi26.target(args), triple)
        for args in ([], ["-target"], ["-target", "arm64-apple-ios26.0"],
                     ["--target=arm64e-apple-ios27.0"], ["-target", triple, "--target=arm64e-apple-ios27.0"],
                     ["-target", triple+"-simulator"]):
            with self.assertRaises(ValueError):
                abi26.target(args)

    def test_compiler_must_consume_the_expected_headers(self):
        with tempfile.TemporaryDirectory() as temp:
            cwd = Path(temp).resolve()
            directory = cwd / "storage"
            directory.mkdir()
            names = sorted(abi26.NEEDED)
            manifest = {}
            for name in names:
                (directory / name).write_bytes(name.encode())
                manifest[name] = hashlib.sha256(name.encode()).hexdigest()
            files = ["storage/" + x for x in names]
            deps = "abi: " + " \\\n ".join(files)
            read = lambda value: abi26.verify_headers(value, cwd, directory, manifest)
            self.assertEqual(read(deps), manifest)
            for wrong in (deps.replace("abi:", "driver.o:"), deps.replace(files[0], ""), deps + " " + files[1]):
                with self.assertRaises(ValueError):
                    read(wrong)
            mixed = cwd / "other/storage"
            mixed.mkdir(parents=True)
            (mixed / names[0]).write_bytes(names[0].encode())
            with self.assertRaises(ValueError):
                read(deps.replace(files[0], "other/" + files[0]))
            duplicate = mixed.parent / names[0]
            duplicate.write_bytes(b"another release")
            # All expected originals are still present in both cases.
            for extra in (duplicate, mixed / names[0]):
                with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "mixed storage headers"):
                    read(deps + " " + extra.relative_to(cwd).as_posix())
            (directory / names[0]).write_bytes(b"another release")
            with self.assertRaises(ValueError):
                read(deps)

    def test_abi_check_is_only_for_the_23f77_kernel(self):
        text = (v.ROOT / ".github/workflows/components.yml").read_text("utf8")
        step, = [s for s in text.split("      - name: ") if "tools/virtio_abi26.py" in s]
        self.assertIn("matrix.target == 'kernel' && env.MADRID_OS == 'ios-26.5-23F77'", step)
        self.assertIn('git submodule update --init --depth 1 -- drivers/VirtioMmioBlock', step)
        self.assertLess(text.index("tools/virtio_abi26.py"), text.index("shasum -a 256 *"))
        self.assertNotIn("XNU_EXTRA_LD_ARCHIVES", step)


if __name__ == "__main__":
    unittest.main()

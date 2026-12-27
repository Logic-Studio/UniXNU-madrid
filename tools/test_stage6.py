"""Host-only regression tests. No device, network, QEMU or firmware needed."""
import copy
import hashlib
import io
import json
from pathlib import Path
import struct
import tempfile
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid
from zipfile import ZipFile

import apfs_checkpoint as cp
import apfs_imports
import compression_status as decmpfs
import launchd_media as files
import launchd_trace as init
import packed_userdata as packed
import phone_prelink26 as pre26
import storage_imports26 as imports26
from check_inputs import volume_pins
from collection import IMAGE4_IMPORTS, validate_report
from qemu_storage import clock as rtc
from qemu_storage import policy
import root_handoff as live
import root_media as media
import restore_format
import root_trace as trace
import stage5
import stage6
import transport
import volume_publication as publication
import virtio_queues as queues
import read_buffers as rb


class Manifest(unittest.TestCase):
    def setUp(self):
        self.member = media.WINDOWS["OS"]["member"]
        self.path = "Firmware/" + self.member + ".root_hash"
        self.data = (b"\x30\x81\xe2\x16\x04IM4P\x16\x04isys").ljust(229, b"\0")
        self.identity = {
            "Info": {"Variant": "Customer Erase Install (IPSW)", "RestoreBehavior": "Erase",
                     "DeviceClass": "d93ap"}, "ApBoardID": "0xc", "ApChipID": "0x8140",
            "Manifest": {
                "OS": {"Info": {"Path": self.member}},
                "SystemVolume": {"Digest": hashlib.sha384(self.data).digest(),
                                 "Info": {"Path": self.path, "Personalize": True,
                                          "IsLoadedByiBoot": False, "IsLoadedByiBootStage1": False}}}}
        self.update = copy.deepcopy(self.identity)
        self.update["Info"].update(Variant="Customer Upgrade Install (IPSW)", RestoreBehavior="Update")

    def read(self):
        with ZipFile(io.BytesIO(), "w") as archive:
            archive.writestr(self.path, self.data)
            return media.component(SimpleNamespace(zip=archive, identity=self.identity,
                manifest={"BuildIdentities": [self.identity, self.update]}), "SystemVolume")

    def test_profile_and_root_selection_match_the_read_policy(self):
        path = media.ROOT / "os-profiles" / media.PROFILE / "profile.toml"
        profile = tomllib.loads(path.read_text(encoding="utf8"))
        self.assertEqual(media.root_uuid(profile), media.WINDOWS["OS"]["uuid"])
        for role, spec in media.WINDOWS.items():
            self.assertIn(spec["member"], profile["ipsw"]["sha256"])
            for field in ("_volume_uuid", "_image_sha256"):
                with patch.dict(profile["root"], {role.lower() + field: "wrong"}), self.assertRaises(ValueError):
                    media.root_uuid(profile)
        with patch.dict(profile["payload"]["adt"], {"root_match_volume_uuid": media.WINDOWS["SystemOS"]["uuid"]}):
            with self.assertRaises(ValueError):
                media.root_uuid(profile)
        profile["userdata"]["windows"].reverse()
        with self.assertRaises(ValueError):
            media.root_uuid(profile)

    def test_raw_disk_is_bound_to_both_normal_manifests(self):
        data = b"logical volume" * 512
        spec = dict(media.WINDOWS["OS"], size=len(data), sha256=hashlib.sha256(data).hexdigest())
        rows = [self.identity, self.update]
        for row in rows:
            entry = row["Manifest"]["OS"]
            entry["Info"].update(HashMethod="sha2-384", Personalize=False)
            entry["Digest"] = hashlib.sha384(data).digest()
        record = media.verify_raw(io.BytesIO(data), spec, rows)
        self.assertEqual(record["identities"], ["Erase", "Update"])
        self.assertEqual(record["raw_sha384"], hashlib.sha384(data).hexdigest())
        for row in rows:
            entry = row["Manifest"]["OS"]
            with patch.dict(entry, {"Digest": bytes(48)}), self.assertRaises(ValueError):
                media.verify_raw(io.BytesIO(data), spec, rows)
            for key, value in [("HashMethod", "sha2-256"), ("Personalize", True), ("Path", "wrong")]:
                with patch.dict(entry["Info"], {key: value}), self.assertRaises(ValueError):
                    media.verify_raw(io.BytesIO(data), spec, rows)
        for data_in, config, identities in [(data[:-1], spec, rows), (data, dict(spec, sha256="bad"), rows),
                                            (data, spec, rows[:1]), (data, spec, [rows[0], rows[0]])]:
            with self.assertRaises(ValueError):
                media.verify_raw(io.BytesIO(data_in), config, identities)

    def test_archive_pins_apply_to_zip_members_only(self):
        with ZipFile(io.BytesIO(), "w") as archive:
            spec = {"sha256": {}}
            members = {}
            for disk in media.WINDOWS.values():
                key, value = disk["component"], disk["member"]
                members[key] = value
                archive.writestr(value, key.encode())
                spec["sha256"][value] = hashlib.sha256(key.encode()).hexdigest()
            ipsw = SimpleNamespace(member=members.__getitem__, zip=archive)
            self.assertEqual(set(volume_pins(ipsw, spec)), set(members))
            spec["sha256"][members["OS"]] = media.WINDOWS["OS"]["sha256"]
            with self.assertRaises(ValueError):
                volume_pins(ipsw, spec)

    def test_forwarded_isys(self):
        payload = struct.pack("<4I", 2, 0, 1, 32).ljust(208, b"\0")
        header = self.data[:15] + b"\x16\x010\x04\x81\xd0"
        archive = header + payload
        self.assertEqual(media.forwarded(archive, lambda row: row[21:]), payload)
        for wrapper in (archive.replace(b"isys", b"cssy"), archive[:-1], header + bytes(208)):
            with self.assertRaises(ValueError):
                media.forwarded(wrapper, lambda row: row[21:])
        with self.assertRaises(ValueError):
            media.forwarded(archive, lambda row: row)

    def test_restore_component(self):
        data, info = self.read()
        self.assertEqual(data, self.data)
        self.assertEqual(info["form"], "IM4P")
        self.assertTrue(info["personalize"])
        self.assertFalse(info["loaded_by_iboot"])

    def test_upgrade_disagrees(self):
        self.update["Manifest"]["SystemVolume"]["Digest"] = bytes(48)
        with self.assertRaises(ValueError):
            self.read()

    def test_swapped_type_even_when_digests_agree(self):
        self.data = self.data.replace(b"isys", b"cssy")
        for row in (self.identity, self.update):
            row["Manifest"]["SystemVolume"]["Digest"] = hashlib.sha384(self.data).digest()
        with self.assertRaises(ValueError):
            self.read()

    def test_same_wrong_board_in_both_identities(self):
        for row in (self.identity, self.update):
            row["ApBoardID"] = "0x0d"
        with self.assertRaises(ValueError):
            self.read()

    def test_recovery_not_accepted(self):
        self.update["Info"]["Variant"] = "Customer Recovery"
        with self.assertRaises(ValueError):
            self.read()


class Container(unittest.TestCase):
    def setUp(self):
        self.fixture()

    def fixture(self):
        self.data = bytearray(4096 * 10)
        self.profile = dict(blocks=10, uuid=media.WINDOWS["OS"]["uuid"])
        for index, oid in [(0, 1), (1, 1), (2, 2), (3, 7), (4, 7), (6, 1), (7, 1), (8, 1025)]:
            self.write(index, 8, "QQ", oid, 42)
        # Block zero and a historic descriptor both point to an older commit.
        for index in (0, 6, 7):
            self.write(index, 24, "Q4sIQ", cp.NX, b"NXSB", 4096, 10)
            self.write(index, 104, "IIQQ", 3, 2, 5, 8)
            self.write(index, 160, "Q", 1)
            self.write(index, 184, "Q", 7)
        for index in (0, 7):
            self.write(index, 16, "Q", 41)
            self.write(index, 160, "Q", 3)
        self.write(6, 128, "6I", 2, 1, 0, 2, 0, 1)
        self.write(5, 8, "QQIIII", 5, 42, cp.CP_MAP, 0, 1, 1)
        self.write(5, 40, "IIIIQQQ", 0x80000011, 0, 4096, 0, 0, 1025, 8)
        self.write(8, 24, "Q", 0x80000011)
        self.write(1, 24, "Q", 0x4000000b)
        self.write(1, 48, "Q", 2)
        self.write(2, 24, "IIHHIHH", 0x40000002, 11, 7, 0, 1, 0, 8)
        self.write(2, 56, "HH", 0, 16)
        self.write(2, 64, "QQ", 7, 42)
        self.write(2, 4096 - 56, "IIQ", 0, 4096, 4)
        for i in (3, 4):
            self.write(i, 24, "Q4s", 13, b"APSB")
            self.write(i, 240, "16s", uuid.UUID(self.profile["uuid"]).bytes)
        self.write(3, 216, "Q", 99)

    def write(self, block, offset, fmt, *values):
        struct.pack_into("<" + fmt, self.data, block * 4096 + offset, *values)

    def inspect(self, corrupt=None):
        for i in range(self.profile["blocks"]):
            mod = 0xffffffff
            words = struct.unpack_from("<1022I", self.data, 4096 * i + 8)
            # Equivalent weighted sum, independent of the streaming implementation.
            low = mod - sum(k * w for k, w in enumerate(reversed(words), 2)) % mod
            high = mod - (sum(words) + low) % mod
            self.write(i, 0, "II", low, high)
        if corrupt is not None:
            self.data[corrupt * 4096 + 102] ^= 1
        return media.inspect_apfs(io.BytesIO(self.data), self.profile)

    def test_restore_summary_rechecks_pinned_active_volume(self):
        self.write(4, 40, "Q", 0x12)
        self.write(4, 968, "Q", 7)
        row = self.inspect()
        pin = dict(size=len(self.data), sha256=hashlib.sha256(self.data).hexdigest(),
                   apfs={k: row[k] for k in ("uuid", "xid", "checkpoint", "role")})
        with tempfile.TemporaryDirectory() as work:
            disk = Path(work) / "os.raw"
            disk.write_bytes(self.data)
            report = restore_format.inspect(disk, pin)
            self.assertEqual((report["apsb"], report["features"], report["root_to_xid"]), (4, "0x12", 7))
            self.assertNotIn("uuid", report)
            self.assertNotIn("checkpoint", report)
            with self.assertRaisesRegex(ValueError, "active checkpoint"):
                restore_format.inspect(disk, dict(pin, apfs={**pin["apfs"], "xid": 41}))
            # A change outside the selected metadata must also be detected.
            self.data[-1] ^= 1
            disk.write_bytes(self.data)
            with self.assertRaisesRegex(ValueError, "volume hash"):
                restore_format.inspect(disk, pin)
            disk.write_bytes(self.data[:-1])
            with self.assertRaisesRegex(ValueError, "length"):
                restore_format.inspect(disk, pin)
            with self.assertRaisesRegex(ValueError, "regular raw"):
                restore_format.inspect(disk.parent, pin)

    def test_active_ring_supersedes_locator(self):
        state = self.inspect()
        active = state["checkpoint"]
        self.assertEqual((active["locator_xid"], active["candidates"], state["xid"]), (41, [41, 42], 42))
        self.assertEqual((active["slot"], active["nx_block"], active["map_block"]), (1, 6, 5))
        self.assertEqual((active["ephemeral"], active["apsb"]), ([8], 4))

    def test_features_are_from_the_active_volume_and_independent_of_group(self):
        self.write(3, 40, "Q", 0x2)
        self.write(4, 40, "Q", 0x12)
        self.write(4, 968, "Q", 7)
        self.write(4, 1000, "Q", 9)
        row = self.inspect()
        self.assertEqual((row["features"], row["system_inode_space"], row["group"]),
                         ("0x12", True, "00000000-0000-0000-0000-000000000000"))
        self.assertEqual((row["root_to_xid"], row["snap_meta_ext_oid"]), (7, 9))
        self.write(4, 40, "Q", 0x2)
        self.write(4, 1008, "16s", b"\x01" * 16)
        other = self.inspect()
        self.assertFalse(other["system_inode_space"])
        self.assertNotEqual(row["group"], other["group"])

    def test_wrapped_descriptor_and_data_ring(self):
        self.data[7 * 4096:8 * 4096] = self.data[5 * 4096:6 * 4096]
        self.data[5 * 4096:6 * 4096] = self.data[6 * 4096:7 * 4096]
        self.data[6 * 4096:7 * 4096] = bytes(4096)
        self.write(7, 8, "Q", 7)
        self.write(5, 128, "6I", 1, 0, 2, 2, 1, 1)
        self.data[9 * 4096:] = self.data[8 * 4096:9 * 4096]
        self.write(7, 72, "Q", 9)
        active = self.inspect()["checkpoint"]
        self.assertEqual((active["nx_block"], active["map_block"], active["ephemeral"]), (5, 7, [9]))

    def test_reject_invalid_metadata_checksums(self):
        for block in (0, 1, 2, 4, 5, 6, 7, 8):
            self.fixture()
            with self.subTest(block=block), self.assertRaisesRegex(ValueError, "checksum"):
                self.inspect(corrupt=block)

    def test_reject_mixed_or_incomplete_checkpoint(self):
        for index, offset, fmt, value in (
                (0, 16, "Q", 43), (0, 104, "I", 0x80000003), (0, 120, "Q", 6), (6, 72, "Q", 1), (7, 16, "Q", 42),
                (6, 128, "I", 0), (6, 132, "I", 0), (6, 148, "I", 50), (6, 160, "Q", 8),
                (5, 16, "Q", 41), (5, 32, "I", 0), (5, 36, "I", 10), (5, 48, "I", 8192),
                (5, 72, "Q", 6), (8, 8, "Q", 1030), (8, 16, "Q", 41), (4, 24, "Q", 11)):
            self.fixture()
            self.write(index, offset, fmt, value)
            with self.subTest(block=index, offset=offset), self.assertRaises(ValueError):
                self.inspect()

    def test_match_checkpoint_indices_across_interleaved_disks(self):
        a = self.inspect()
        other = copy.deepcopy(a)
        other["checkpoint"].update(xid=6, slot=2, mapping_slot=1)
        volumes = {"OS": dict(apfs=a), "SystemOS": dict(apfs=other)}
        blocks = {"OS": set(range(10)), "SystemOS": {0, 1, 2, 4, 5, 6}}
        console = "\n".join([
            "nx_mount:100: disk2 checkpoint search: largest xid 42, best xid 42 @ 1",
            "nx_mount:100: disk0 checkpoint search: largest xid 6, best xid 6 @ 2",
            "nx_mount:101: disk2 stable checkpoint indices: desc 0 data 0",
            "nx_mount:101: disk0 stable checkpoint indices: desc 1 data 0",
            "nx_mount:100: disk3 checkpoint search: largest xid 42, best xid 42 @ 1",
            "nx_mount:101: disk3 stable checkpoint indices: desc 0 data 0"])
        result = cp.observed(console, volumes, "disk3s1", blocks)
        self.assertEqual(result["OS"]["search_disks"], ["disk2", "disk3"])
        self.assertEqual(result["OS"]["missing"], [])
        self.assertEqual(result["SystemOS"]["missing"], [8])
        for old, new in (("xid 42,", "xid 43,"), ("xid 6 @", "xid 5 @"), ("42 @ 1", "42 @ 2"),
                         ("desc 1", "desc 0"), ("data 0", "data 2"), ("disk0 stable", "disk4 stable")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                cp.observed(console.replace(old, new), volumes, "disk3s1", blocks)
        for name in ("disk0s1", "disk4s1", "disk3", None):
            with self.subTest(name=name), self.assertRaises(ValueError):
                cp.observed(console, volumes, name, blocks)

    def test_recorded_active_checkpoints(self):
        report = json.loads((media.ROOT / "evidence/active-checkpoints.json").read_bytes())
        older, guest = report["offline"], report["guest"]
        self.assertEqual((older["build"], guest["build"]), ("23F77", "24A446"))
        self.assertNotIn("runs", older)
        for image, ids in [(older, (465, 16)), (guest, (497, 15))]:
            for name, xid in zip(("OS", "SystemOS"), ids, strict=True):
                row = image["volumes"][name]
                self.assertEqual(row["identities"], ["Erase", "Update"])
                volume = row["apfs"]
                active = volume["checkpoint"]
                self.assertEqual((volume["xid"], active["xid"], max(active["candidates"])), (xid,) * 3)
                self.assertEqual(active["nx_block"], active["descriptor_base"] + active["slot"])
                self.assertEqual(active["map_block"], active["descriptor_base"] + active["mapping_slot"])
                self.assertEqual(len(set(active["ephemeral"])), 5)
                self.assertEqual((volume["sealed_flag"], volume["snapshots"]), (name == "SystemOS", 0))
                if image is guest:
                    self.assertEqual(volume["uuid"], media.WINDOWS[name]["uuid"])
                    self.assertEqual(row["sha256"], media.WINDOWS[name]["sha256"])
        previous = json.loads((media.ROOT / "evidence/launchd-exec.json").read_bytes())
        baseline = report["baseline"]
        for key in ("source", "kernel", "strict", "build"):
            self.assertEqual(baseline[key], previous["joined"][key])
        self.assertEqual(guest["data_ranges"], previous["joined"]["data_ranges"])
        runs = guest["runs"]
        self.assertEqual([r["slot_systemos"] for r in runs], [30, 31, 31])
        self.assertEqual([r["single_queue"] for r in runs], [False, False, True])
        self.assertEqual(len({r["chain"] for r in runs}), 3)
        for item in runs:
            self.assertEqual(item["verified"], 281)
            self.assertEqual(sum(item["device_reads"].values()), 281 + item["single_queue"])
            self.assertEqual((item["write_requests"], item["owner_trust"], item["root_errno"]), (0, 0, 80))
            self.assertEqual((item["exit_status"], item["ignition_errno"]), (1, None))
            self.assertFalse(item["pid1"] or item["exec_confirmed"] or item["launchd"])
            for name in ("OS", "SystemOS"):
                observed = item["observed"][name]
                self.assertEqual((observed["metadata_blocks"], observed["missing"]), (11, []))
                self.assertEqual(item["root"][:-2] in observed["search_disks"], name == "OS")
        self.assertTrue(runs[2]["packed_unchanged"])
        self.assertEqual(runs[2]["packed_sha256"], previous["joined"]["packed"])

    def test_use_object_map_instead_of_first_apsb(self):
        state = self.inspect()
        self.assertEqual(state["snapshots"], 0)
        self.assertFalse(state["sealed_flag"])

    def test_reject_wrong_uuid(self):
        self.write(4, 240, "16s", bytes(16))
        with self.assertRaises(ValueError):
            self.inspect()

    def test_reject_mixed_xid(self):
        self.write(2, 72, "Q", 41)
        with self.assertRaises(ValueError):
            self.inspect()

    def test_reject_outside_disk(self):
        self.write(2, 4096 - 48, "Q", 10)
        with self.assertRaises(ValueError):
            self.inspect()

    def test_reject_empty_table_with_plausible_key(self):
        self.write(2, 42, "H", 0)
        self.write(2, 56, "H", 8)
        with self.assertRaises(ValueError):
            self.inspect()

    def test_reject_bad_omap_offsets(self):
        self.write(2, 56, "HH", 0xff80, 16)
        with self.assertRaises(ValueError):
            self.inspect()


class Transport(unittest.TestCase):
    def test_readonly_at_both_layers(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "os,read-only=off"
            disk.write_bytes(b"x")
            with patch.dict(media.WINDOWS["OS"], size=1):
                options = transport.blockdev({"OS": disk}, ("OS",))
            block = json.loads(options[options.index("-blockdev") + 1])
            self.assertEqual(block["driver"], "raw")
            self.assertEqual(block["file"]["driver"], "file")
            self.assertEqual(block["file"]["filename"], str(disk.resolve()))
            self.assertTrue(block["read-only"] and block["file"]["read-only"])
            self.assertNotIn("-drive", options)
            with self.assertRaises(ValueError):
                transport.blockdev({"OS": disk}, ("OS",))

    def test_wrong_disk_combinations(self):
        for order in ((), ("OS", "OS"), ("SystemOS",), ("other",)):
            with self.assertRaises(ValueError):
                transport.blockdev({}, order)

    def test_bad_policy_archive_rejected_before_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "wrong.zip"
            path.write_bytes(b"wrong")
            with self.assertRaises(ValueError):
                policy.unpack(path, path.parent / "copy")
            self.assertFalse((path.parent / "copy").exists())

    def test_menu_no_second_darwinboot(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "unixnu.toml"
            config = ('[boot]\ndefault="madrid"\n[[entry]]\nid="madrid"\n'
                      'path="Payloads/kernel.macho"\nargs="' + stage5.BOOT_ARGS + '"\n')
            path.write_text(config)
            stage6.menu(path)
            self.assertEqual(path.read_text(), config.replace(stage5.BOOT_ARGS, stage6.BOOT_ARGS))
            path.write_text(config + '[[driver]]\npath="DarwinBoot.efi"\n')
            with self.assertRaises(ValueError):
                stage6.menu(path)

    def test_exact_command(self):
        log = f"[ 0.1]: Darwin Kernel Version 25.5.0: test\n[ 1.0]: XNU boot arguments: {stage6.BOOT_ARGS}\n"
        self.assertEqual(stage5.kernel_log(log, stage6.BOOT_ARGS)["boot_args"], stage6.BOOT_ARGS)
        with self.assertRaises(ValueError):
            stage5.kernel_log(log)
        with self.assertRaises(ValueError):
            stage5.kernel_log(log.rstrip() + " other=1\n", stage6.BOOT_ARGS)

    def test_unreviewed_trap(self):
        report = dict(mapping_complete=True, missing={}, page_size=16384, collection_slide="0x0",
                      closure=["com.apple.security.AppleImage4", "com.apple.security.Image4",
                               "com.apple.driver.AppleMobileFileIntegrity"], runtime_qualified=False,
                      loadable=False, stub_symbol="_unixnu_fileset_unmapped", stubbed=copy.deepcopy(IMAGE4_IMPORTS))
        validate_report(report, IMAGE4_IMPORTS)
        report["stubbed"]["com.apple.driver.AppleARMPlatform"] = {"0x1234": 1}
        with self.assertRaises(ValueError):
            validate_report(report, IMAGE4_IMPORTS)


class StorageImports(unittest.TestCase):
    def test_smr_requires_direct_object(self):
        image = SimpleNamespace(read=lambda address, size: struct.pack("<QQ", 2, 2))
        labels = {"_apfs_smr": 88, "__vfs_smr": 88, "_vfs_smr": 72}
        apfs_imports.verify_clock(image, labels, {72: (88,)})
        with self.assertRaises(ValueError):
            apfs_imports.verify_clock(image, {**labels, "_apfs_smr": 72}, {72: (88,)})
        with self.assertRaises(ValueError):
            apfs_imports.verify_clock(image, labels, {72: (80,)})

    def test_only_matching_existing_cluster_binding_may_be_reused(self):
        name = "_cluster_max_io_size"
        row = dict(name=name, how="reference-order", native="0x200", addend=0)
        mapping = {"functions": {"0x100": row}, "data": {}}
        self.assertTrue(apfs_imports.reference_binding(mapping, 256, name, 512))
        self.assertFalse(apfs_imports.reference_binding(mapping, 264, "_thread_tid", 512))
        for changes in (dict(native="0x208"), dict(addend=4), dict(name="_other")):
            different = {"functions": {"0x100": {**row, **changes}}, "data": {}}
            with self.assertRaises(ValueError):
                apfs_imports.reference_binding(different, 256, name, 512)


class Authentication(unittest.TestCase):
    def setUp(self):
        counts = dict.fromkeys(trace.FIELDS, 0)
        counts.update(madrid_qemu_aes_phase=6, native_aes_registered=1, native_aes_kat_status=1,
                      native_aes_interface_status=1, madrid_qemu_storage_phase=6, native_virtio_ready=1,
                      native_virtio_verified_devices=2, verified_root_policy_count=2,
                      native_virtio_read_requests=70, native_virtio_verified_blocks=71,
                      native_verified_block_root_uuid_match=1, native_owner_root_readonly=1,
                      native_owner_root_apple_autherr=80, native_owner_root_decision=1,
                      native_owner_root_mount_device=27, native_owner_root_selected_device=27)
        self.info = dict(counts=counts, audit=[80, 1, 27], os_mounted=True, root_hash_import_seen=True,
                         root_auth_requested=True, root_lookup_verified=True, order=["OS", "SystemOS"],
                         storage_events=[dict(event="root_audit"), dict(event="panic")],
                         panic_format="rootvp not authenticated after mounting @%s:%d",
                         apple_root_errno=80, ignition_errno=None, launchd_observed=False)

    def test_authenticated_reads_are_not_root_acceptance(self):
        state = trace.assess(self.info)
        self.assertTrue(state["read_only_transport"])
        self.assertFalse(state["apple_root_authenticated"])
        self.assertFalse(state["ignition_success"])
        self.assertFalse(state["load_init_program_observed"])
        self.assertIsNone(state["dyld_entry_confirmed"])

    def test_terminal_sample_preserves_root_audit(self):
        counters = self.info["counts"].copy()
        names = {name: i for i, name in enumerate(trace.FIELDS)}
        fields = list(trace.FIELDS)

        def read(address, width):
            return counters[fields[address]].to_bytes(width, "little")

        trace.sample_storage(self.info, read, names, at_audit=True)
        initial = self.info["audit_storage"]["counts"]
        counters["native_virtio_read_requests"] += 1
        counters["native_virtio_verified_blocks"] += 4
        trace.sample_storage(self.info, read, names)
        self.assertEqual((initial["native_virtio_read_requests"], initial["native_virtio_verified_blocks"]),
                         (70, 71))
        self.assertEqual(self.info["counts"]["native_virtio_verified_blocks"], 75)
        self.assertFalse(trace.assess(self.info)["apple_root_authenticated"])
        for key in ("native_virtio_integrity_failures", "native_virtio_read_failures", "native_owner_root_trust_enabled"):
            for phase in (initial, self.info["counts"]):
                with patch.dict(phase, {key: 1}), self.assertRaises(ValueError):
                    trace.assess(self.info)
        with patch.dict(initial, native_virtio_read_requests=72), self.assertRaisesRegex(ValueError, "moved back"):
            trace.assess(self.info)
        with self.assertRaisesRegex(ValueError, "repeated"):
            trace.sample_storage(self.info, read, names, at_audit=True)

    def test_bad_counters(self):
        for key in ("native_owner_root_trust_enabled", "native_owner_root_mount_device",
                    "native_owner_root_selected_device", "native_virtio_read_failures",
                    "native_virtio_integrity_failures", "native_virtio_ambiguous_policies",
                    "native_owner_root_readonly", "native_aes_local_hw_key_uses",
                    "native_verified_block_root_uuid_match", "native_virtio_verified_devices"):
            info = copy.deepcopy(self.info)
            info["counts"][key] ^= 1
            with self.subTest(counter=key), self.assertRaises(ValueError):
                trace.assess(info)

    def test_raw_errno_and_return_must_agree(self):
        self.info["audit"][0] = 0
        with self.assertRaises(ValueError):
            trace.assess(self.info)

    def test_unrelated_panic_or_fictitious_ignition(self):
        for fields in (dict(panic_format="IO error"), dict(ignition_errno=0),
                       dict(launchd_observed=True), dict(apple_root_errno=0),
                       dict(root_lookup_verified=False), dict(os_mounted=False)):
            with self.assertRaises(ValueError):
                trace.assess({**self.info, **fields})


class InitObserver(unittest.TestCase):
    """Host protocol fixtures only. No boot success is inferred from these packets."""
    def setUp(self):
        self.base = 0x100000000
        self.sp = 0x160000000
        self.proc = live.MIN_VA + 0x400
        self.caller = live.MIN_VA + 0x100
        self.lr = self.caller
        entry = 0x200000000 + 0x5a90
        self.loader = dict(entry_offset=0x5a90, entry32_sha256=files.digest(bytes(range(32, 64))))
        self.addrs = [live.MIN_VA + 16, live.MIN_VA + 32, entry, entry + 4,
                      self.base + 64, self.base + 68]
        self.names = dict(zip(init.STOPS[:2], self.addrs[:2]))
        self.memory = {self.sp: struct.pack("<QQ", self.base, 1), entry: bytes(range(32, 64)),
                       self.base: bytes(range(32)), self.base + 64: bytes(range(16))}
        self.target = dict(entry_offset=64, header_sha256=files.digest(self.memory[self.base]),
                           entry_sha256=files.digest(self.memory[self.base + 64]))
        self.info = dict(apple_root_errno=0, launchd_observed=None)
        self.pending = {}
        with patch.object(init, "identity", return_value=self.target), \
                patch.object(init.dyld, "reference", return_value=self.loader):
            self.observer = init.Observer(self.info, self.request, self.names, self.pending, self.caller)

    def request(self, command):
        if command.startswith("Z1,"):
            return "OK"
        self.assertTrue(command.startswith("m"))
        address, length = [int(i, 16) for i in command[1:].split(",")]
        data = self.memory[address]
        if isinstance(data, str):
            return data
        self.assertEqual(len(data), length)
        return data.hex()

    def stop(self, index, *, mode=None):
        pc = self.addrs[index]
        if index:
            self.assertEqual(self.pending.pop(pc), init.STOPS[index])
        status = (5 if index < 2 else 0) if mode is None else mode
        packet = struct.pack("<33QI", self.proc, self.addrs[2], *([0] * 28), self.lr, self.sp, pc, status)
        self.observer.observe(init.STOPS[index], packet, self.proc)

    def test_entry_is_not_completion(self):
        for i in range(5):
            self.stop(i)
            self.assertIsNone(self.info["launchd_observed"])
        self.stop(5)
        self.assertIs(self.info["launchd_observed"], True)
        self.assertFalse(self.pending)
        record = self.info["init_trace"]
        self.assertIs(init.confirm(record, self.target, self.loader), True)
        for key, bad in (("levels", [0, 0, 0, 5]), ("next_pc", self.addrs[4]), ("dyld_next_pc", self.addrs[2]),
                         ("entry_caller_matched", False), ("dyld_entry32_sha256", "0" * 64),
                         ("entry_sha256", "0" * 64), ("initproc_matched", False)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                init.confirm({**record, key: bad}, self.target, self.loader)

    def test_wrong_caller(self):
        self.stop(0)
        self.lr += 4
        with self.assertRaisesRegex(ValueError, "entrypoint caller"):
            self.stop(1)

    def test_other_loader_offset(self):
        self.stop(0)
        self.addrs[2] = 0x200000000 + 0x30f0
        with self.assertRaisesRegex(ValueError, "dyld offset"):
            self.stop(1)

    def test_dyld_next_is_el0(self):
        for i in range(3):
            self.stop(i)
        with self.assertRaisesRegex(ValueError, "EL0"):
            self.stop(3, mode=5)

    def test_matching_prefix_wrong_second_half(self):
        self.memory[self.addrs[2]] = bytes(range(32, 48)) + bytes(16)
        for i in range(3):
            self.stop(i)
        with self.assertRaisesRegex(ValueError, "dyld entry bytes"):
            self.stop(3)
        self.assertFalse(self.pending)

    def test_unreadable_loader_is_unknown(self):
        self.memory[self.addrs[2]] = "E14"
        for i in range(len(init.STOPS)):
            self.stop(i)
        self.assertIsNone(init.confirm(self.info["init_trace"], self.target, self.loader))
        self.assertIs(self.info["launchd_observed"], True)
        self.assertIsNone(self.info["init_trace"]["dyld_entry32_sha256"])

    def test_malformed_read_is_no_memory_error(self):
        for data in ("", "Ezz", "E140", "00" * 31, " " * 64):
            self.memory[self.addrs[2]] = data
            with self.assertRaisesRegex(ValueError, "unreadable"):
                init.user_bytes(self.request, self.addrs[2], 32, optional=True)
        self.memory[self.addrs[2]] = "E14"
        with self.assertRaisesRegex(ValueError, "unreadable"):
            init.user_bytes(self.request, self.addrs[2], 32)

    def test_refusal_cannot_start_observation(self):
        self.info["apple_root_errno"] = 80
        with self.assertRaisesRegex(ValueError, "authenticated initproc"):
            self.stop(0)
        self.assertFalse(self.pending)

    def test_enforce_user_mode(self):
        self.stop(0)
        self.stop(1)
        with self.assertRaisesRegex(ValueError, "EL0"):
            self.stop(2, mode=5)

    def test_reject_unrelated_text(self):
        self.memory[self.addrs[4]] = bytes(16)
        for i in range(5):
            self.stop(i)
        with self.assertRaisesRegex(ValueError, "differs"):
            self.stop(5)
        self.assertIsNone(self.info["launchd_observed"])

    def test_guest_pointers_are_bounded(self):
        for addr, length in ((0, 16), (live.MIN_VA, 32), (self.base, 64), (init.USER_LIMIT - 8, 16)):
            with self.assertRaisesRegex(ValueError, "bounds"):
                init.user_bytes(self.request, addr, length)


class Compression(unittest.TestCase):
    def observe(self, first=0x2000, version=3, fetch=0x9876, target=0x3000, base=0x1000, code=b"A"):
        section = dict(segment="__DATA", name="__bss", va=0x1000, size=15 * 8)
        provider = SimpleNamespace(segments=[dict(name="__DATA_CONST", va=0x2000, filesize=56),
                                            dict(name="__TEXT_EXEC", va=0x3000, filesize=32)],
                                   read=lambda addr, size: b"A" * size)
        reads = {(0x1020, 8): struct.pack("<Q", first), (0x1070, 8): bytes(8),
                 (0x2000, 48): struct.pack("<6Q", version, 0, 0, fetch, 0, 0),
                 (0x3000, 32): code * 32}
        links = {0x2018: (target,)} if target else {}
        return decmpfs.observe(lambda addr, size: reads[addr, size], base, [section], provider, links)

    def test_read_only_known_record_and_entry(self):
        self.assertEqual(self.observe(), {"4": dict(present=True, registration_offset=0, version=3,
                         fetch_nonzero=True, linked_fetch_offset=0, entry_32_matches=True),
                         "14": dict(present=False)})
        self.assertFalse(self.observe(code=b"B")["4"]["entry_32_matches"])
        self.assertFalse(self.observe(fetch=0)["4"]["fetch_nonzero"])
        self.assertNotIn("fetch_nonzero", self.observe(version=1)["4"])

    def test_unknown_addresses_are_never_followed(self):
        for address in (0x1ff8, 0x2001, 0x2010):
            self.assertEqual(self.observe(first=address)["4"], dict(present=True))
        for destination in (None, 0x2ffc, 0x3004, 0x9876):
            self.assertNotIn("entry_32_matches", self.observe(target=destination)["4"])
        for table in (0x1001, 0x1008):
            with self.assertRaises(ValueError):
                self.observe(base=table)

    def test_audit_matches_media_and_preserves_apple_refusal(self):
        path = init.REFERENCE.parent
        run = json.loads((path / "compression.json").read_bytes())
        original = json.loads((path / "systemos-first.json").read_bytes())
        for key in ("build", "source", "upstream", "strict", "kernel", "qemu"):
            self.assertEqual(run[key], original[key])
        self.assertEqual(run["launchd_media"], files.digest(init.REFERENCE.read_bytes()))
        self.assertEqual(run["provider"], decmpfs.COMPONENT)
        self.assertEqual(set(run["compression"]), {"4", "14"})
        self.assertEqual({str(row["type"]) for row in run["decmpfs"].values()}, set(run["compression"]))
        for name, row in run["decmpfs"].items():
            header = struct.pack("<4sIQ", b"fpmc", row["type"], row["bytes"])
            self.assertEqual(files.digest(header), row["header_sha256"])
            if name in ("/sbin/launchd", "/usr/lib/dyld"):
                self.assertEqual(row["type"], 4)
                self.assertEqual(row["bytes"], json.loads(init.REFERENCE.read_bytes())[Path(name).name]["bytes"])
        for entry in run["compression"].values():
            self.assertTrue(entry["present"] and entry["fetch_nonzero"] and entry["entry_32_matches"])
            self.assertEqual(entry["version"], 3)
        self.assertEqual(run["events"], ["root_audit", "panic"])
        self.assertEqual(run["verified"], 281)
        self.assertEqual((run["owner_trust"], run["ioctl"]["errno"], run["exit_status"]), (0, 80, 1))
        self.assertFalse(run["result"]["apple_root_authenticated"])
        self.assertIsNone(run["result"]["ignition_errno"])
        self.assertFalse(run["result"]["launchd_observed"])


class LaunchFiles(unittest.TestCase):
    def test_volume_pair(self):
        launchd = init.identity()
        cache = json.loads(init.REFERENCE.read_bytes())["cache"]
        self.assertEqual(launchd["entry_offset"], 0x18458)
        self.assertEqual(set(cache["dependency_files"]), set(launchd["dependencies"]))
        self.assertEqual((cache["images"], cache["subcaches"]), (4697, 77))
        self.assertEqual(sum(kind == "required" for kind in launchd["dependencies"].values()), 7)

    def test_real_refusal_precedes_init(self):
        folder = init.REFERENCE.parent
        stop = json.loads((folder / "launchd-stop.json").read_bytes())
        original = json.loads((folder / "systemos-first.json").read_bytes())
        for key in ("build", "source", "upstream", "strict", "kernel", "qemu"):
            self.assertEqual(stop[key], original[key])
        self.assertEqual(stop["launchd_media"], files.digest(init.REFERENCE.read_bytes()))
        self.assertEqual(stop["events"], ["root_audit", "panic"])
        self.assertEqual(stop["reads"], {"OS": 199, "SystemOS": 82})
        self.assertEqual(stop["verified"], sum(stop["reads"].values()))
        self.assertEqual((stop["exit_status"], stop["owner_trust"], stop["ioctl"]["errno"]), (1, 0, 80))
        self.assertEqual(stop["init_trace"], dict(events=[], levels=[], initproc_present_at_root_audit=False))
        self.assertEqual(stop["result"]["apple_root_errno"], 80)
        self.assertIsNone(stop["result"]["ignition_errno"])
        self.assertIs(stop["result"]["launchd_observed"], False)

    def test_cache_bounds_and_suffixes(self):
        buf = bytearray(0x500)
        buf[:16] = files.MAGIC
        struct.pack_into("<I", buf, 0xd8, 2)
        struct.pack_into("<Q", buf, 0xe0, 0x180000000)
        struct.pack_into("<II", buf, 0x188, 0x280, 1)
        struct.pack_into("<II", buf, 0x1c0, 0x240, 1)
        struct.pack_into("<3Q2I", buf, 0x240, 0x180004000, 0, 0, 0x300, 0)
        struct.pack_into("<16sQ32s", buf, 0x280, b"test", 0x4000, b".01")
        buf[0x300:0x305] = b"/lib\0"
        paths, parts = files.index_cache(buf)
        self.assertEqual(paths["/lib"], parts[".01"][1])
        for offset, data in ((0x1c0, bytes(8)), (0x188, bytes(8)), (0x298, b"../"),
                             (0x240 + 24, bytes(4)), (0x280, bytes(16))):
            bad = bytearray(buf)
            bad[offset:offset + len(data)] = data
            with self.assertRaises(ValueError):
                files.index_cache(bad)

    def test_reject_invalid_resource_fork_before_loading_library(self):
        meta = struct.pack("<4sIQ", b"fpmc", 14, 65536)
        with self.assertRaisesRegex(ValueError, "table"):
            files.unpack_linkedit(meta, bytes(10), None)
        with self.assertRaisesRegex(ValueError, "ZBM"):
            files.unpack_linkedit(bytes(16), b"", None)


class LiveGuest(unittest.TestCase):
    def setUp(self):
        self.vnode = live.MIN_VA + 0x200000
        self.context = live.MIN_VA + 0x100
        self.regs = [0] * 33
        self.regs[:5] = [self.vnode, 0x80046833, 0, 0, self.context]
        self.regs[31:] = [live.MIN_VA + 0x8000, live.MIN_VA + 0x5000]

    def test_zero_and_refusal_are_distinct(self):
        state = live.entry(self.regs, self.vnode, self.context)
        self.regs[32] += 4
        for errno in (0, 80):
            self.regs[0] = errno
            result = live.returned(self.regs, self.vnode, state)
            self.assertEqual(result["errno"], errno)

    def test_wrong_command_vnode_data_flags_and_context(self):
        for reg in [0, 1, 2, 3, 4, 31]:
            regs = self.regs.copy()
            regs[reg] ^= 1
            with self.subTest(reg=reg), self.assertRaises(ValueError):
                live.entry(regs, self.vnode, self.context)

    def test_wrong_continuation(self):
        state = live.entry(self.regs, self.vnode, self.context)
        self.regs[0] = 80
        with self.assertRaises(ValueError):
            live.returned(self.regs, self.vnode, state)
        self.regs[32] += 4
        with self.assertRaises(ValueError):
            live.returned(self.regs, self.vnode + 8, state)
        self.regs[31] += 16
        with self.assertRaises(ValueError):
            live.returned(self.regs, self.vnode, state)

    def test_no_aliasing_or_unowned_read(self):
        spans = []
        live.reserve(spans, 0x1000, 0x1000, 0x1000, 0x5000)
        live.reserve(spans, 0x2000, 0x1800, 0x1000, 0x5000)
        for address, length in ((0, 1), (0x3800, 0), (0x3000, 0x500), (0x3800, 0x1801)):
            with self.assertRaises(ValueError):
                live.reserve(spans, address, length, 0x1000, 0x5000)

    def test_full_sidecar_digest_and_short_read(self):
        data = b"A" * 2048 + b"B" * 2048 + b"C"
        def read(offset, length):
            self.assertLessEqual(length, 2048)
            return data[offset:offset+length]
        self.assertEqual(live.digest(read, 0, len(data)), hashlib.sha256(data).hexdigest())
        with self.assertRaises(ValueError):
            live.digest(read, 0, len(data) + 1)

    def test_only_expected_adt_changes(self):
        chosen = live.CHOSEN
        memory = chosen + "/memory-map"
        original = {chosen: {"random-seed": b"x" * 256, "system-volume-auth-blob": b"a" * 208},
                    memory: {"TrustCache": bytes(16), "RootPolicies": bytes(16)}}
        guest = copy.deepcopy(original)
        guest[chosen]["random-seed"] = bytes(256)
        maps = {"TrustCache": (0x2000, 40), "RootPolicies": (0x3000, 64)}
        for name, value in maps.items():
            guest[memory][name] = struct.pack("<QQ", *value)
        self.assertEqual(live.reconcile(original, guest, maps), hashlib.sha256(b"a" * 208).hexdigest())
        for node, key in [(chosen, "random-seed"), (chosen, "system-volume-auth-blob"), (memory, "RootPolicies")]:
            bad = copy.deepcopy(guest)
            bad[node][key] = b"y" + bad[node][key][1:]
            with self.assertRaises(ValueError):
                live.reconcile(original, bad, maps)

    def test_contradictory_reports(self):
        media_record = {"forwarded": {"sha256": "payload"}}
        state = dict(live_inputs={"isys_payload": "payload"}, root_ioctl={"errno": 80},
                     apple_root_errno=80, audit=[80, 1, 27])
        live.confirm(state, media_record)
        for fields in (dict(root_ioctl={"errno": 0}), dict(apple_root_errno=0),
                       dict(audit=[0, 1, 27]), dict(live_inputs={"isys_payload": "other"})):
            with self.assertRaises(ValueError):
                live.confirm({**state, **fields}, media_record)


class PackedUserdata(unittest.TestCase):
    def setUp(self):
        self.content = {"OS": b"A" * 4096, "SystemOS": b"B" * 8192}
        self.windows = {key: dict(size=len(data), sha256=hashlib.sha256(data).hexdigest())
                        for key, data in self.content.items()}
        self.total, self.entries = packed.layout(self.windows)
        self.data = bytearray(self.total)
        struct.pack_into("<8sIIQ", self.data, 0, b"SHNGROOT", 1, 2, self.total)
        for index, row in enumerate(self.entries):
            struct.pack_into("<32sQQII32s40s", self.data, 24 + index * 128, row["name"].encode(),
                             row["offset"], row["size"], 512, 1, bytes.fromhex(row["sha256"]), bytes(40))
            self.data[row["offset"]:row["offset"] + row["size"]] = self.content[row["name"]]
        self.data[4064:4096] = hashlib.sha256(self.data[:4064]).digest()
        self.report = dict(image_bytes=self.total, userdata_bytes=self.total, windows=self.entries,
                           image_sha256=hashlib.sha256(self.data).hexdigest(),
                           manifest_sha256=hashlib.sha256(self.data[:4096]).hexdigest(), objects=[],
                           source="local", hardware_tested=False, flash_command="unused")

    def stage(self, directory, free, fallback, *, shared=True, raw_free=None):
        self.sources = {}
        raw = directory / "raw"
        raw.mkdir()
        for name, data in self.content.items():
            path = directory / (name + ".dmg")
            path.write_bytes(data)
            self.sources[name] = path
        link = packed.os.link

        def controlled_link(source, target):
            if source.stem in fallback:
                raise OSError("cross-device link")
            link(source, target)

        work = directory if shared else SimpleNamespace(stat=lambda: SimpleNamespace(st_dev=raw.stat().st_dev + 1))

        def available(folder):
            if folder is work:
                return SimpleNamespace(free=free)
            extra = sum(map(len, self.content.values())) + 1 if raw_free is None else raw_free
            return SimpleNamespace(free=extra)

        with patch.object(packed.os, "link", controlled_link), patch.object(packed.shutil, "disk_usage", available):
            return packed.stage_sources(self.sources, raw, work, self.total, self.windows)

    def test_same_volume_does_not_duplicate_input_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            actual = self.stage(base, self.total + 1, set())
            self.assertEqual(actual["methods"], {"OS": "hardlink", "SystemOS": "hardlink"})
            self.assertEqual((actual["temporary_bytes"], actual["copied_bytes"]), (self.total, 0))
            for name, source in self.sources.items():
                self.assertTrue(source.samefile(base / "raw" / (name + ".raw.dmg")))

    def test_joint_space_requirement_precedes_copy(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(packed.shutil, "copyfile") as copy:
            required = self.total + sum(map(len, self.content.values()))
            with self.assertRaisesRegex(ValueError, f"need {required} bytes"):
                self.stage(Path(tmp), required - 1, packed.ORDER)
            copy.assert_not_called()

    def test_separate_volumes_and_one_failed_link(self):
        for shared in (True, False):
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                amount = len(self.content["SystemOS"])
                expected = self.total + amount if shared else self.total
                actual = self.stage(base, expected + 1, {"SystemOS"}, shared=shared)
                self.assertEqual(actual, dict(shared_volume=shared, copied_bytes=amount, temporary_bytes=expected,
                                              methods={"OS": "hardlink", "SystemOS": "copy"}))
                target = base / "raw/SystemOS.raw.dmg"
                self.assertFalse(self.sources["SystemOS"].samefile(target))
                self.assertEqual(target.read_bytes(), self.content["SystemOS"])

    def test_short_cache_volume_fails_before_any_copy(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(packed.shutil, "copyfile") as copy:
            expected = sum(map(len, self.content.values()))
            with self.assertRaisesRegex(ValueError, f"need {expected} bytes on the input cache volume"):
                self.stage(Path(tmp), self.total + 1, packed.ORDER, shared=False, raw_free=expected - 1)
            copy.assert_not_called()

    def test_cache_option_requires_packed_mode_and_existing_parent(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "output"
            cmd = ["stage6", "--out", str(output)]
            for key in ("uefi", "bundle", "upstream", "run", "collection", "kernel", "package", "ipsw",
                        "os", "systemos", "policy"):
                cmd.extend(["--" + key, tmp])
            for args in (["--userdata-cache-parent", tmp],
                         ["--guest-userdata", "--userdata-cache-parent", str(output)]):
                with patch("sys.argv", cmd + args), patch("sys.stderr", new_callable=io.StringIO) as err:
                    with self.assertRaises(SystemExit) as exc:
                        stage6.main()
                    self.assertEqual(exc.exception.code, 2)
                    self.assertIn("--userdata-cache-parent requires", err.getvalue())
                    self.assertFalse(output.exists())

    def test_real_input_cache_matches_first_single_queue_boot(self):
        folder = media.ROOT / "evidence"
        previous = (folder / "launchd-exec.json").read_bytes()
        baseline = json.loads(previous)
        replay = json.loads((folder / "userdata-cache.json").read_bytes())
        self.assertEqual(replay["baseline"], hashlib.sha256(previous).hexdigest())
        self.assertEqual(replay["upstream"], baseline["upstream"])
        new = baseline["joined"]
        for tag in ("build", "kernel", "packed"):
            self.assertEqual(replay[tag], new[tag])
        self.assertTrue(replay["packed_unchanged"])
        self.assertEqual(replay["ranges"], new["data_ranges"])
        self.assertEqual(replay["raw_bytes"], sum(spec["size"] for spec in media.WINDOWS.values()))
        self.assertEqual(replay["image_bytes"], packed.layout(media.WINDOWS)[0])
        self.assertEqual(replay["cache"], dict(methods={"OS": "hardlink", "SystemOS": "hardlink"},
                                               copied_bytes=0, shared_volume=False,
                                               temporary_bytes=replay["image_bytes"]))
        self.assertTrue(replay["after"]["removed"])
        sources = replay["after"]["sources"]
        self.assertEqual(set(sources), set(packed.ORDER))
        for name, spec in media.WINDOWS.items():
            self.assertEqual(sources[name], dict(same_file=True, same_mtime=True, same_nlink=True,
                                                 size=spec["size"], sha256=spec["sha256"]))
        orig, actual = new["boots"][0], replay["boot"]
        self.assertNotEqual(actual["chain"], orig["chain"])
        for key in ("order", "serial", "single_queue", "live_cache", "os_mounted", "device_reads", "verified",
                    "write_requests", "audit", "root_errno", "owner_trust", "ignition_errno", "samples", "pid1",
                    "init_exec", "exec_confirmed", "launchd", "exit_status"):
            self.assertEqual(actual[key], orig[key], key)

    def test_rejects_wrong_bounds_even_with_updated_header_digest(self):
        self.assertEqual([e["offset"] for e in self.entries], [1 << 20, 2 << 20])
        for index in [0, 8, 12, 16, 24, 56, 64, 72, 76, 80, 112, 152, 184, 280, 4063]:
            bad = self.data[:4096]
            bad[index] ^= 1
            bad[4064:] = hashlib.sha256(bad[:4064]).digest()
            with self.assertRaises(ValueError):
                packed.manifest(bad, self.windows)

    def test_readback_rejects_mutated_window_or_padding(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "data.img"
            image.write_bytes(self.data)
            record = packed.inspect(image, self.report, self.windows)
            self.assertNotIn("flash_command", record)
            for offset in [4064, 4096, 1 << 20, 2 << 20, self.total - 1]:
                bad = bytearray(self.data)
                bad[offset] ^= 1
                image.write_bytes(bad)
                # A self-consistent aggregate digest cannot mask the wrong window.
                report = dict(self.report, image_sha256=hashlib.sha256(bad).hexdigest())
                with self.assertRaises(ValueError):
                    packed.inspect(image, report, self.windows)

    def test_two_read_only_slices_are_matched_by_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "test,packed.img"
            image.write_bytes(self.data)
            disks = {role: Path(tmp) / role for role in self.content}
            for role, path in disks.items():
                path.write_bytes(self.content[role])
            with patch.object(transport, "WINDOWS", self.windows):
                args = transport.blockdev(disks, ("SystemOS", "OS"), (image, self.report))
            options = [json.loads(args[i + 1]) for i, flag in enumerate(args) if flag == "-blockdev"]
            self.assertEqual([o["offset"] for o in options], [2 << 20, 1 << 20])
            for desc, key in zip(options, ("SystemOS", "OS"), strict=True):
                self.assertTrue(desc["read-only"] and desc["file"]["read-only"])
                self.assertEqual(Path(desc["file"]["filename"]), image.resolve())
                self.assertEqual(queues.check_slice("json:" + json.dumps(desc), (image, self.report), key),
                                 desc["offset"])
                for changed in (dict(desc, offset=0), dict(desc, size=512),
                                dict(desc, file={"driver": "file", "filename": str(disks[key])})):
                    with self.assertRaises(ValueError):
                        queues.check_slice("json:" + json.dumps(changed), (image, self.report), key)


class VirtioQueues(unittest.TestCase):
    def setUp(self):
        self.device = {"name": "virtio-blk", "device-id": 2, "num-vqs": 1, "started": True,
                       "broken": False, "disabled": False, "status": {"statuses": sorted(queues.READY)},
                       "guest-features": {"transports": ["VIRTIO_F_VERSION_1: negotiated"],
                                          "dev-features": ["VIRTIO_BLK_F_RO: negotiated"]}}
        self.queue = {"name": "virtio-blk", "queue-index": 0, "vring-num": 8,
                      "inuse": 0, "last-avail-idx": 5, "used-idx": 5}
        self.stats = {"rd_operations": 5, "rd_bytes": 20480, "rd_merged": 0}
        for op in ("rd", "wr", "unmap", "zone_append"):
            for prefix in ("failed_", "invalid_"):
                self.stats[prefix + op + "_operations"] = 0
            if op != "rd":
                self.stats[op + "_operations"] = self.stats[op + "_bytes"] = 0
        self.data = {"query-status": {"running": False, "status": "debug"},
                     "query-block": [], "query-blockstats": [], "x-query-virtio": []}
        for role in ("SystemOS", "OS"):
            path, node = "/machine/" + role, "d93-" + role.lower()
            block = {"node-name": node, "ro": True, "drv": "raw", "image": {"virtual-size": media.WINDOWS[role]["size"]}}
            self.data["query-block"].append({"qdev": path, "inserted": block})
            self.data["query-blockstats"].insert(0, {"qdev": path, "node-name": node, "stats": self.stats})
            self.data["x-query-virtio"].append({"name": "virtio-blk", "path": path})
        self.counts = {"native_virtio_read_requests": 10, "native_virtio_verified_blocks": 10}

    def query(self, command, **args):
        if command == "x-query-virtio-status":
            return self.device
        if command == "x-query-virtio-queue-status":
            self.assertEqual(args["queue"], 0)
            return self.queue
        return self.data[command]

    def root_samples(self, reads=5):
        probe = queues.RootIO()
        probe.query = self.query
        stops = ("ioctl_call", "ioctl_return")
        info = dict(order=["SystemOS", "OS"], vfs_root=dict(samples=[dict(event=k) for k in stops]))
        for event, count in zip(stops, [5, reads], strict=True):
            self.queue.update({"last-avail-idx": count, "used-idx": count})
            self.stats.update(rd_operations=count, rd_bytes=count * 4096)
            counters = dict(native_virtio_read_requests=count * 2, native_virtio_verified_blocks=count * 2,
                            native_virtio_read_failures=0, native_virtio_integrity_failures=0)
            probe.snapshot(info, event, counters, None)
        info.update(counts=counters.copy(), queues=copy.deepcopy(info["root_io"][-1]["queues"]))
        return info

    def test_root_probes_share_the_negotiated_session(self):
        info = dict(qemu="QEMU emulator version 11.2.0 (test)", order=["OS", "SystemOS"])
        messages = io.BytesIO()
        calls = []

        def reply(row):
            pos = messages.tell()
            messages.seek(0, 2)
            messages.write(json.dumps(row).encode() + b"\n")
            messages.seek(pos)

        def send(packet):
            request = json.loads(packet)
            name = request["execute"]
            calls.append(name)
            result = {} if name == "qmp_capabilities" else self.query(name, **request["arguments"])
            reply({"id": request["id"], "return": result})

        def at_stops(query):
            self.assertEqual(calls, [])
            io_probe = queues.RootIO()
            io_probe.query = query
            for event in ("ioctl_call", "ioctl_return"):
                io_probe.snapshot(info, event, dict(self.counts, native_virtio_read_failures=0,
                                                    native_virtio_integrity_failures=0), None)
            self.assertEqual(calls[:2], ["qmp_capabilities", "query-status"])
            info["counts"] = info["root_io"][-1]["counts"].copy()
            for _ in range(20):
                reply({"event": "RESUME"})
                reply({"event": "STOP"})

        reply({"QMP": {"version": {"qemu": {"major": 11, "minor": 2, "micro": 0}}}})
        info["queues"] = queues.session(SimpleNamespace(sendall=send), messages, info, probe=at_stops)
        self.assertEqual(info["queues"], info["root_io"][0]["queues"])
        self.assertEqual(calls.count("qmp_capabilities"), 1)
        self.assertEqual(calls.count("query-status"), 3)
        self.assertEqual(calls.count("x-query-virtio-queue-status"), 6)
        self.assertEqual(set(calls), queues.QUERIES)

    def test_root_io_does_not_accept_unbounded_events(self):
        info = dict(qemu="QEMU emulator version 11.2.0 (test)")
        hello = {"QMP": {"version": {"qemu": {"major": 11, "minor": 2, "micro": 0}}}}
        rows = [hello, {"id": "qmp_capabilities", "return": {}}, *[{"event": "STOP"}] * 96]
        stream = io.BytesIO(b"".join(json.dumps(row).encode() + b"\n" for row in rows))
        with self.assertRaisesRegex(ValueError, "event limit"):
            queues.session(SimpleNamespace(sendall=lambda b: None), stream, info,
                           probe=lambda query: query("query-status"))

    def test_dual_disk_multiblock_reads(self):
        changed = self.data["query-blockstats"][0]
        changed["stats"] = dict(self.stats, rd_bytes=4 * 4096 + 16384)
        counts = dict(self.counts, native_virtio_verified_blocks=13)
        observed = queues.capture(self.query, ["OS", "SystemOS"], counts)
        self.assertEqual(sum(q["reads"] for q in observed.values()), 10)
        self.assertEqual(sum(q["bytes_read"] for q in observed.values()), 13 * 4096)
        with self.assertRaisesRegex(ValueError, "different totals"):
            queues.capture(self.query, ["OS", "SystemOS"], self.counts)
        for bad in (0, 4 * 4096, 5 * 65536 + 4096, 32769):
            with patch.dict(changed["stats"], rd_bytes=bad), self.assertRaisesRegex(ValueError, "accounting"):
                queues.capture(self.query, ["OS", "SystemOS"], counts)

    def test_root_io_multiblock_interval(self):
        info = self.root_samples(6)
        for phase in (info["root_io"][-1], info):
            phase["queues"]["OS"]["bytes_read"] += 3 * 4096
            phase["counts"]["native_virtio_verified_blocks"] += 3
        self.assertEqual(queues.root_activity(info)["OS"], dict(submitted=1, completed=1, bytes_read=16384))
        # Matching cumulative totals cannot explain an interval with bytes but no submissions.
        info["queues"]["OS"]["bytes_read"] += 4096
        info["counts"]["native_virtio_verified_blocks"] += 1
        with self.assertRaisesRegex(ValueError, "interval"):
            queues.root_activity(info)

    def test_root_io_idle_and_active(self):
        for count in (5, 6):
            info = self.root_samples(count)
            extra = count - 5
            delta = dict(submitted=extra, completed=extra, bytes_read=4096 * extra)
            self.assertEqual(queues.root_activity(info), {"OS": delta, "SystemOS": delta})
        with self.assertRaisesRegex(ValueError, "interval"):
            queues.root_activity(self.root_samples(4))

    def test_root_io_requires_stopped_and_paired_endpoints(self):
        with patch.dict(self.data["query-status"], running=True), self.assertRaisesRegex(ValueError, "stopped"):
            self.root_samples()
        with patch.dict(self.queue, inuse=1), self.assertRaisesRegex(ValueError, "idle"):
            self.root_samples()
        probe = queues.RootIO()
        probe.query = self.query
        with self.assertRaisesRegex(ValueError, "unpaired"):
            probe.snapshot({}, "ioctl_return", {}, None)
        with self.assertRaisesRegex(ValueError, "backend"):
            probe.snapshot({"serial": {"single_device": True}}, "ioctl_call", {}, None)

    def test_root_io_rejects_skew_and_stale_counts(self):
        info = self.root_samples(6)
        call, ret = info["root_io"]
        for obj, key, value in (
                (info, "order", ["OS"]), (info, "root_io", [ret, call]), (info["vfs_root"], "samples", []),
                (ret["counts"], "native_virtio_read_failures", 1), (call["counts"], "native_virtio_verified_blocks", 8),
                (info["counts"], "native_virtio_integrity_failures", 1),
                (info["counts"], "native_virtio_read_requests", 11),
                (call["queues"]["OS"], "in_use", 1), (ret["queues"]["SystemOS"], "completed", 5),
                (ret["queues"]["OS"], "writes", 1), (info["queues"]["OS"], "bytes_read", 5 * 4096),
                (info["queues"]["OS"], "discards", 1)):
            with self.subTest(key=key), patch.dict(obj, {key: value}), self.assertRaises(ValueError):
                queues.root_activity(info)

    def test_root_io_checks_each_device_before_summing(self):
        info = self.root_samples(6)
        for role, n in (("OS", 4), ("SystemOS", 6)):
            info["root_io"][0]["queues"][role].update(submitted=n, completed=n, reads=n, bytes_read=n * 4096)
        delta = queues.root_activity(info)
        self.assertEqual([delta[k]["completed"] for k in ("OS", "SystemOS")], [2, 0])
        for role, n in (("OS", 5), ("SystemOS", 7)):
            info["queues"][role].update(submitted=n, completed=n, reads=n, bytes_read=n * 4096)
        with self.assertRaisesRegex(ValueError, "interval"):
            queues.root_activity(info)

    def test_queue_uses_device_identity_and_guest_counter(self):
        result = queues.capture(self.query, ("OS", "SystemOS"), self.counts)
        self.assertEqual(result["OS"]["reads"], 5)
        self.assertEqual(result["SystemOS"]["depth"], 8)
        for key in self.counts:
            with self.assertRaises(ValueError):
                queues.capture(self.query, ("OS", "SystemOS"), {**self.counts, key: 9})
        self.data["query-blockstats"].reverse()
        self.data["query-blockstats"][0]["node-name"] = "d93-os"
        with self.assertRaises(ValueError):
            queues.capture(self.query, ("OS", "SystemOS"), self.counts)

    def test_rejects_broken_queue_writes_and_discard(self):
        for key in ("wr_operations", "wr_bytes", "unmap_operations", "zone_append_bytes",
                    "invalid_rd_operations", "failed_wr_operations", "rd_bytes", "rd_merged"):
            with self.assertRaises(ValueError):
                queues.measure(self.device, self.queue, {**self.stats, key: 1})
        for key in ("inuse", "used-idx", "last-avail-idx", "vring-num"):
            with self.assertRaises(ValueError):
                queues.measure(self.device, {**self.queue, key: 1}, self.stats)
        for change in ({"broken": True}, {"guest-features": {"transports": [], "dev-features": []}},
                       {"num-vqs": 2}, {"status": {"statuses": []}}):
            with self.assertRaises(ValueError):
                queues.measure({**self.device, **change}, self.queue, self.stats)

    def test_requires_unique_paused_read_only_backends(self):
        for target, key, value in [(self.data["query-status"], "running", True),
                                   (self.data["query-block"][0]["inserted"], "ro", False),
                                   (self.data["query-block"][0]["inserted"]["image"], "virtual-size", 1),
                                   (self.data["query-block"][0], "qdev", "/machine/OS")]:
            with patch.dict(target, {key: value}), self.assertRaises(ValueError):
                queues.capture(self.query, ("OS", "SystemOS"), self.counts)

    def test_session_accepts_only_bounded_matching_replies(self):
        sent = []
        conn = SimpleNamespace(sendall=lambda b: sent.append(json.loads(b)["execute"]))
        info = dict(qemu="QEMU emulator version 11.2.0 (test)", order=["OS", "SystemOS"], counts=self.counts)
        hello = {"QMP": {"version": {"qemu": {"major": 11, "minor": 2, "micro": 0}}}}
        valid = {"id": "qmp_capabilities", "return": {}}

        def stream(rows):
            return io.BytesIO(b"".join(json.dumps(record).encode() + b"\n" for record in rows))

        for rows in [[hello], [hello, {"id": "other", "return": {}}],
                     [hello, {"id": "qmp_capabilities", "error": {}}],
                     [hello, valid, *([{"event": "STOP"}] * 32)]]:
            with self.assertRaises(ValueError):
                queues.session(conn, stream(rows), info)
        self.assertTrue(sent and set(sent) <= {"qmp_capabilities", "query-status"})
        with self.assertRaises(ValueError):
            queues.session(conn, io.BytesIO(b" " * (1 << 20)), info)

    def test_range_digest_is_relative_to_each_volume(self):
        def event(device, sector, count=8):
            return f"virtio_blk_handle_read vdev {device} req 0x5678 sector {sector} nsectors {count}\n"

        def sample(single):
            serial = dict(single_device=single, events=[dict(event="first_read", reads=reads, role=role)
                          for reads, role in [(1, "SystemOS"), (3, "OS")]])
            plain = {role: dict(reads=2, bytes_read=8192) for role in ("OS", "SystemOS")}
            if not single:
                return dict(serial=serial, queues=plain)
            _, layout = packed.layout(media.WINDOWS)
            return dict(serial=serial, queues={"userdata": dict(reads=5)},
                        container=dict(windows=[dict(name=w["name"], offset=w["offset"], reads=2, bytes=8192)
                                                for w in layout]))

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "qemu.log"
            single = sample(True)
            os_base, sys_base = [w["offset"] // 512 for w in single["container"]["windows"]]
            plain = event("A", 0) + event("A", 8) + event("B", 0) * 2
            path.write_text(plain)
            observed = {}
            transfers = []
            original = queues.read_ranges(path, sample(False), observed=observed, transfers=transfers)
            self.assertEqual(transfers, [("SystemOS", 0, 4096), ("SystemOS", 4096, 4096),
                                         ("OS", 0, 4096), ("OS", 0, 4096)])
            self.assertEqual(observed, {"SystemOS": {0, 1}, "OS": {0}})
            self.assertEqual(original["OS"]["unique_ranges"], 1)
            self.assertEqual(original["SystemOS"]["unique_ranges"], 2)
            trace = event("F", 0) + event("F", sys_base) + event("F", sys_base + 8) + event("F", os_base) * 2
            path.write_text(trace)
            packed_reads = {}
            packed_transfers = []
            self.assertEqual(queues.read_ranges(path, single, observed=packed_reads,
                                                transfers=packed_transfers), original)
            self.assertEqual(packed_transfers, transfers)
            self.assertEqual(packed_reads, observed)
            path.write_text(trace.replace(event("F", sys_base + 8), event("F", sys_base + 16)))
            self.assertNotEqual(queues.read_ranges(path, single), original)
            for bad in (trace + event("F", 0), trace.replace("req", "other"), trace.replace("F", "0xZ"),
                        trace.replace(event("F", 0), event("F", 8)), trace.replace(event("F", os_base), event("A", os_base)),
                        trace.replace(event("F", sys_base + 8), event("F", sys_base - 8, 16)),
                        trace.replace(event("F", sys_base), event("F", sys_base + 8))):
                path.write_text(bad)
                with self.assertRaises(ValueError):
                    queues.read_ranges(path, single)

    def test_whole_file_and_guest_header_read(self):
        order = stage6.ORDERS["both"]
        report = json.loads((media.ROOT / "evidence/packed-userdata.json").read_bytes())["container"]
        guest = dict(header_verified=1, manifest_sha256=report["manifest_sha256"], capacity=report["image_bytes"],
                     windows=[dict(name=w["name"], offset=w["offset"], reads=2, bytes=8192)
                              for w in report["windows"]])
        counts = dict(native_virtio_read_requests=5, native_virtio_verified_blocks=4)
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "one,container"
            image.write_bytes(b"test")
            bundle = (image, report)
            with self.assertRaises(ValueError):
                transport.guest_block(bundle)
            opts = transport.guest_block((image, dict(report, image_bytes=4)))
            self.assertEqual((opts.count("-blockdev"), opts.count("-device")), (1, 1))
            raw = json.loads(opts[opts.index("-blockdev") + 1])
            self.assertTrue(raw["read-only"] and raw["file"]["read-only"])
            self.assertTrue({"size", "offset"}.isdisjoint(raw))
            self.assertEqual(raw["node-name"], "d93-userdata")
            for key in ("x-query-virtio", "query-block"):
                self.data[key].pop()
            self.data["query-blockstats"].pop(0)
            block = self.data["query-block"][0]["inserted"]
            block.update(file=str(image), image={"virtual-size": report["image_bytes"]})
            block["node-name"] = self.data["query-blockstats"][0]["node-name"] = raw["node-name"]

            def capture():
                return queues.capture(self.query, order, counts, bundle, guest)

            self.assertEqual(capture()["userdata"]["bytes_read"], 5 * 4096)
            block["file"] = "json:" + json.dumps(raw)
            self.assertEqual(capture()["userdata"]["reads"], 5)
            probe = queues.RootIO(bundle)
            probe.query = self.query
            events = ["ioctl_call", "ioctl_return"]
            full = dict(counts, native_virtio_read_failures=0, native_virtio_integrity_failures=0)
            trace = dict(order=order, counts=full, serial={"single_device": True}, queues=capture(),
                         vfs_root={"samples": [dict(event=e) for e in events]})
            for event in events:
                probe.snapshot(trace, event, full.copy(), guest)
            self.assertEqual(queues.root_activity(trace),
                             {"userdata": dict(submitted=0, completed=0, bytes_read=0)})
            with patch.dict(full, native_virtio_verified_blocks=5), self.assertRaises(ValueError):
                queues.root_activity(trace)
            # One 16 KiB OS read can follow the audit. A balanced shift of
            # reads between volumes must still fail the per-window check.
            trace["audit_storage"] = dict(container=guest, counts=counts)
            trace["container"] = copy.deepcopy(guest)
            trace["container"]["windows"][0].update(reads=3, bytes=24576)
            trace["counts"] = dict(native_virtio_read_requests=6, native_virtio_verified_blocks=8)
            queues.check_windows(trace, report)
            trace["container"]["windows"][0].update(reads=4, bytes=28672)
            trace["container"]["windows"][1].update(reads=1, bytes=4096)
            with self.assertRaisesRegex(ValueError, "timeline"):
                queues.check_windows(trace, report)
            for target, key, value in [
                (guest, "header_verified", 0), (guest, "manifest_sha256", "other"), (guest, "capacity", 9),
                (guest["windows"][0], "offset", 0), (guest["windows"][1], "reads", 0),
                (guest["windows"][0], "bytes", 8193), (guest["windows"][1], "name", "OS"),
                (counts, "native_virtio_verified_blocks", 5), (counts, "native_virtio_read_requests", 4),
                (block, "node-name", "d93-os"), (block, "file", tmp),
                (block, "file", "json:" + json.dumps(dict(raw, offset=1 << 20))),
                (block, "file", "json:" + json.dumps(dict(raw, size=8192)))]:
                with self.subTest(key=key), patch.dict(target, {key: value}), self.assertRaises(ValueError):
                    capture()
            # Requests may span several verified blocks, but may not include
            # unaccounted bytes even when the QEMU request count agrees.
            guest["windows"][1]["bytes"] += 4096
            counts["native_virtio_verified_blocks"] += 1
            with self.assertRaises(ValueError):
                capture()
            self.stats["rd_bytes"] += 4096
            self.assertEqual(capture()["userdata"]["bytes_read"], 6 * 4096)

    def test_window_counters_are_read_at_native_widths(self):
        observed = [1, b"H" * 32, 1 << 34, 1 << 20, 82, 82 * 4096, 10 << 30, 199, 199 * 4096]
        names = {f"madrid_userdata_{key}": base for key, base in
                 zip(("header_verified", "header_sha256", "capacity", "offset", "requests", "bytes"),
                     (8, 64, 128, 144, 176, 208), strict=True)}
        cells = dict(zip((8, 64, 128, 144, 176, 208, 152, 184, 216), observed, strict=True))

        def read(address, width):
            self.assertEqual(width, {8: 4, 64: 32}.get(address, 8))
            value = cells[address]
            return value if isinstance(value, bytes) else value.to_bytes(width, "little")

        fields = trace.container_record(read, names)
        self.assertEqual(fields["manifest_sha256"], (b"H" * 32).hex())
        self.assertEqual(fields["windows"][1], dict(name="SystemOS", offset=10 << 30, reads=199, bytes=199 * 4096))


class ReadBuffers(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.disks, self.volumes, self.copies, self.buffers = {}, {}, {}, {}
        self.events, self.trace = [], []
        for role, byte in (("SystemOS", 51), ("OS", 97)):
            path = Path(directory.name) / role
            self.disks[role] = path
            data = b"".join(bytes([byte + b]) * 4096 for b in range(7))
            path.write_bytes(data)
            cp = dict(map_block=1, nx_block=2, ephemeral=[3], omap=4, tree=5, apsb=6)
            self.volumes[role] = dict(apfs=dict(checkpoint=cp))
            self.trace.append((role, 0, 4096))
            self.events.append(dict(event="first_read", reads=len(self.trace), role=role))
            for block in range(7):
                pos = block * 4096
                self.trace.append((role, pos, 4096))
                digest = hashlib.sha256(data[pos:pos + 4096]).digest()
                self.copies[len(self.trace)] = (role, pos, 4096, digest, 1, False)
                if role == "OS":
                    self.buffers[len(self.trace)] = (23, block, digest.hex())

    def compare(self):
        return rb.reconcile(self.trace, self.events, self.copies, self.buffers, self.disks, self.volumes)

    def sample_trace(self, single, size):
        header = int(single)
        def sample(n, length):
            counts = dict(native_virtio_read_requests=16 + header + n,
                          native_virtio_verified_blocks=16 + length // 4096)
            windows = [dict(name="SystemOS", reads=8, bytes=32768),
                       dict(name="OS", reads=8 + n, bytes=32768 + length)]
            if single:
                return dict(counts=counts, container=dict(windows=windows))
            return dict(counts=counts, queues={w["name"]: dict(completed=w["reads"], bytes_read=w["bytes"])
                                               for w in windows})

        info = sample(1, size)
        info.update(serial=dict(events=self.events, single_device=single),
                    root_io=[dict(event=event, **sample(0, 0)) for event in ("ioctl_call", "ioctl_return")])
        obs = rb.Observer()
        obs.trace, obs.copies, obs.buffers = self.trace + [("OS", 0, size)], self.copies.copy(), self.buffers.copy()
        return obs, info

    def test_copies_stop_before_later_multiblock_reads(self):
        for single in (True, False):
            for size in (4096, 16384):
                obs, info = self.sample_trace(single, size)
                def verify():
                    return obs.confirm(info, self.disks, {"volumes": self.volumes})
                self.assertEqual(verify(), self.compare())
                # One new read in the interval is accounted for but not a copied descriptor.
                entry = info["root_io"][1]
                with patch.dict(entry, {k: info[k] for k in ("counts", "container" if single else "queues")}):
                    self.assertEqual(verify(), self.compare())
                with patch.dict(info["counts"], native_virtio_read_requests=999), self.assertRaises(ValueError):
                    verify()
                with patch.dict(info["root_io"][0]["counts"], native_virtio_verified_blocks=17), \
                        self.assertRaisesRegex(ValueError, "boundary"):
                    verify()
                obs.trace[-1] = ("SystemOS", 0, size)
                with self.assertRaisesRegex(ValueError, "volume transfer"):
                    verify()
                obs.trace[-1] = ("OS", 0, size)
                del obs.copies[2]
                with self.assertRaisesRegex(ValueError, "missing or extra"):
                    verify()

    def test_pre_ioctl_multiblock_copy_is_not_accepted(self):
        obs, info = self.sample_trace(False, 16384)
        info["root_io"][0].update(counts=info["counts"], queues=info["queues"])
        info["root_io"][1].update(counts=info["counts"], queues=info["queues"])
        with self.assertRaisesRegex(ValueError, "multi-block copy"):
            rb.before_ioctl(obs.trace, info)

    def test_complete_reads_and_short_window(self):
        self.trace.append(("OS", 0, 4096))
        short = self.disks["OS"].read_bytes()[512:2048]
        self.copies[17] = ("OS", 512, 1536, hashlib.sha256(short).digest(), 2, True)
        report = self.compare()
        self.assertEqual(report["OS"]["lengths"], {"4096": 7, "1536": 1})
        self.assertEqual(report["OS"]["cross_page"], 1)
        self.assertEqual(report["OS"]["bsd_completed"], 7)
        self.assertEqual(report["SystemOS"]["bsd_completed"], 0)
        self.assertEqual(report["SystemOS"]["metadata_blocks"], 7)
        self.assertNotIn(self.copies[17][3].hex(), json.dumps(report))

    def test_checks_exact_ordinal_and_disk(self):
        for change in (("OS", 0, 4096), ("SystemOS", 4096, 4096), ("SystemOS", 0, 8192)):
            self.trace[1] = change
            with self.assertRaisesRegex(ValueError, "trace and copy"):
                self.compare()
        self.trace[1] = ("SystemOS", 0, 4096)
        with patch.dict(self.events[1], reads=10), self.assertRaises(ValueError):
            self.compare()
        del self.copies[2]
        with self.assertRaises(ValueError):
            self.compare()

    def test_guest_and_raw_bytes_are_checked(self):
        with patch.dict(self.disks, OS=self.disks["SystemOS"]), self.assertRaisesRegex(ValueError, "raw disk"):
            self.compare()
        for index in (2, 13):
            item = list(self.copies[index])
            item[3] = bytes(32)
            with patch.dict(self.copies, {index: item}), self.assertRaisesRegex(ValueError, "raw disk"):
                self.compare()

    def test_mismatched_or_unobserved_bsd_blocks(self):
        device, block, content = self.buffers[11]
        for changed in ((device + 1, block, content), (device, block + 1, content), (device, block, "bad")):
            with patch.dict(self.buffers, {11: changed}), self.assertRaises(ValueError):
                self.compare()
        del self.buffers[11]
        with self.assertRaisesRegex(ValueError, "checkpoint contents"):
            self.compare()

    def test_rejects_ambiguous_or_incomplete_copy(self):
        obs = rb.Observer()
        obs.trace = self.trace
        info = dict(counts=dict(native_virtio_verified_blocks=16))
        obs.pending[1] = {}
        with self.assertRaises(ValueError):
            obs.confirm(info, self.disks, {})
        obs.pending.clear()
        info["counts"]["native_virtio_verified_blocks"] += 1
        with self.assertRaises(ValueError):
            obs.confirm(info, self.disks, {})

    def test_physical_read_always_restores_virtual_view(self):
        for reply in ("E14", "00", "a5" * 2048):
            commands = []

            def request(packet):
                commands.append(packet)
                if packet == "qqemu.PhyMemMode":
                    return "0"
                if packet.startswith("Qqemu.PhyMemMode:"):
                    return "OK"
                self.assertTrue(packet.startswith("m"))
                return reply

            if len(reply) == 4096:
                self.assertEqual(rb.physical(request, [(0x40004000, 4096)]), b"\xa5" * 4096)
                self.assertEqual(commands[2:4], ["m40004000,800", "m40004800,800"])
            else:
                with self.assertRaises(ValueError):
                    rb.physical(request, [(0x40004000, 4096)])
            self.assertEqual(commands[-2:], ["Qqemu.PhyMemMode:0", "qqemu.PhyMemMode"])

    def test_wrong_view_and_mmio_refused(self):
        for spans in ([], [(0x02003e00, 512)], [(0xbfffffff, 2)], [(0x40000000, 4096)] * 2):
            with self.assertRaises(ValueError):
                rb.physical(self.fail, spans)
        with self.assertRaises(ValueError):
            rb.physical(lambda packet: "1", [(0x41000000, 512)])

    def test_buf_accessors_and_completion(self):
        offsets = dict(size=88, count=92, resid=96, device=100, blkno=120, lblkno=112, dataptr=104, error=84)
        routines = {"buf_flags": bytes.fromhex("5f2403d5 084c40b9 69ff9b52 0001090a c0035fd6")}
        for name, offset in offsets.items():
            width = 8 if name in ("blkno", "lblkno", "dataptr") else 4
            load = (0xf9400000 if width == 8 else 0xb9400000) | (offset // width << 10)
            routines["buf_" + name] = struct.pack("<III", 0xd503245f, load, 0xd65f03c0)
        labels = {name: name for name in routines}
        fields = rb.layout(lambda key, n: routines[key][:n], labels)
        buf = bytearray(128)
        base = live.MIN_VA
        struct.pack_into("<I", buf, 76, 1)
        struct.pack_into("<IIIIQQQ", buf, 88, 4096, 4096, 0, 7, base + 128, 11, 11)

        def read(addr, count):
            return buf if addr == base else b"A" * count

        self.assertEqual(rb.completed(read, fields, base), (7, 11, hashlib.sha256(b"A" * 4096).hexdigest()))
        for at in (76, 84, 88, 92, 96, 120):
            buf[at] ^= 1
            with self.assertRaises(ValueError):
                rb.completed(read, fields, base)
            buf[at] ^= 1
        for blob in (bytes(12), routines["buf_error"]):
            with patch.dict(routines, buf_size=blob), self.assertRaises(ValueError):
                rb.layout(lambda key, n: routines[key][:n], labels)

    def test_descriptor_stack_and_segments(self):
        obs = rb.Observer()
        obs.driver, obs.write, obs.copy, obs.done, obs.bsd = 1, 2, 3, 4, 5
        obs.sites = set(range(1, 6))
        obs.blocks = [70, 80]
        obs.read = lambda addr, size: bytes(size)
        obs.request = self.fail
        stack = live.MIN_VA + 4096

        def hit(site, *args, sp=stack):
            regs = [0] * 33
            regs[:len(args)] = args
            regs[31:33] = [sp, site]
            obs.visit(regs, 2)

        with self.assertRaises(ValueError):
            hit(1, 70, 1, 4096)
        hit(1, 70, 8, 4096)
        hit(2, 12, 0, live.MIN_VA, 4096)
        with self.assertRaises(ValueError):
            hit(3, live.MIN_VA, 0x41000000, 2048, sp=stack + 16)
        hit(3, live.MIN_VA + 16, 0x41000120, 512, sp=stack - 160)
        hit(3, live.MIN_VA, 0x41003c00, 1024, sp=stack - 160)
        hit(3, live.MIN_VA + 1024, 0x41004000, 3072, sp=stack - 160)
        with patch.object(rb, "physical", return_value=bytes(4096)):
            hit(4, 4096)
        self.assertEqual(obs.copies[2], ("SystemOS", 4096, 4096, hashlib.sha256(bytes(4096)).digest(), 2, True))
        with self.assertRaises(ValueError):
            hit(4, 4096)

    def test_three_cold_boot_buffer_reports(self):
        path = Path(__file__).resolve().parents[1] / "evidence/read-buffers.json"
        proof = json.loads(path.read_bytes())
        self.assertEqual(proof["strict_missing"], 4)
        self.assertFalse(proof["runtime_qualified"])
        self.assertEqual(proof["esp"]["cold_boots"], 7)
        for vector in proof["esp"]["sgi"]:
            self.assertEqual(len(vector), 8)
            self.assertGreater(min(vector), 0)
        for role, count, distinct, bsd in [("OS", 198, 98, 100), ("SystemOS", 81, 70, 0)]:
            row = proof["read_buffers"][role]
            self.assertEqual(row["descriptors"], count)
            self.assertEqual(row["segments"], count)
            self.assertEqual(row["cross_page"], 0)
            self.assertEqual(row["bsd_completed"], bsd)
            self.assertEqual(row["metadata_blocks"], 11)
            self.assertEqual(row["distinct_whole_blocks"], distinct)
            self.assertEqual(row["bytes"], sum(int(n) * v for n, v in row["lengths"].items()))
            self.assertEqual(row["lengths"], {"512": 4, "1536": 1, "4096": count - 5})
            self.assertEqual(proof["read_ranges"][role]["reads"], count + 1)
        self.assertEqual(set(proof["runs"]), {"ordered", "reverse", "packed"})
        self.assertEqual(len({r["chain"] for r in proof["runs"].values()}), 3)
        for kind, row in proof["runs"].items():
            self.assertEqual(row["order"], ["SystemOS", "OS"] if kind == "reverse" else ["OS", "SystemOS"])
            self.assertEqual(row["first_sectors"], ["SystemOS", "OS"])
            self.assertEqual(row["single_device"], kind == "packed")
            self.assertEqual(row["requests"], 281 + int(kind == "packed"))
            self.assertEqual((row["verified"], row["writes"], row["vfs_root"]), (281, 0, 0))
            self.assertEqual(row["mounts"], [1, 1])
            self.assertEqual(row["root_errno"], 80)
            self.assertTrue(row["panic"])
            self.assertIsNone(row["ignition_errno"])
            self.assertFalse(row["launchd"] or row["pid1"] or row["attempts"])


class SystemOSFirst(unittest.TestCase):
    def setUp(self):
        self.system, self.media, self.os = [live.MIN_VA + offset for offset in (512, 1024, 1536)]
        self.registered = {self.system, self.media, self.os}
        self.fields = {self.media: {"UUID": media.WINDOWS["SystemOS"]["uuid"]}}
        self.status = 0x1e

    def start(self, order=("OS", "SystemOS")):
        self.slot = publication.systemos_slot(order)
        self.record = dict(slot=self.slot, events=[])
        self.seq = publication.Sequence(order, self.record)
        self.hit(publication.START, self.system, 0, 0)

    def hit(self, event, obj, devices, reads, slot=None, error=0, wrong_sector=False):
        if slot is None:
            slot = self.slot
        role = "SystemOS" if obj == self.system else "OS"
        values = dict(verified_devices=devices, verified_blocks=reads,
                      first_sector_sha256=1 if role == "SystemOS" else 2,
                      mmio_physical=0xa000000 + slot * 512,
                      sectors=media.WINDOWS[role]["size"] // 512 + int(wrong_sector))
        self.seq.hit(event, (obj, slot, error), self.fields, self.registered, lambda obj: self.status,
                     lambda name, width: values[name])

    def test_one_transport_has_distinct_windows(self):
        order = stage6.ORDERS["both"]
        self.assertEqual(stage6.boot_args(order, True, True),
                         stage6.BOOT_ARGS + " madrid-qemu-sys=31 madrid-qemu-img=1")
        for key, first in (("os", True), ("reverse", True), ("both", False)):
            with self.assertRaises(ValueError):
                stage6.boot_args(stage6.ORDERS[key], first, True)
        self.slot = 31
        self.record = dict(events=[], slot=31, single_device=True)
        self.seq = publication.Sequence(order, self.record)
        self.hit(publication.START, self.system, 0, 0)
        self.hit(publication.FIRST, self.system, 1, 1)
        self.hit(publication.READY, self.media, 1, 82)
        with self.assertRaises(ValueError):
            self.hit(publication.START, self.system, 1, 82)
        self.hit(publication.START, self.os, 1, 82)
        with self.assertRaises(ValueError):
            self.hit(publication.FIRST, self.os, 2, 83, 30)
        self.hit(publication.FIRST, self.os, 2, 83)
        self.seq.finish(self.registered)

    def test_both_slots_and_exact_menu(self):
        for key, slot in (("both", 30), ("reverse", 31)):
            order = stage6.ORDERS[key]
            self.start(order)
            self.assertEqual(self.slot, slot)
            self.assertEqual(stage6.boot_args(order, True), stage6.BOOT_ARGS + f" madrid-qemu-sys={slot}")
            self.assertEqual(stage6.boot_args(order, False), stage6.BOOT_ARGS)
            self.hit(publication.FIRST, self.system, 1, 1)
            self.hit(publication.READY, self.media, 1, 82)
            self.hit(publication.START, self.os, 1, 82)
            self.hit(publication.FIRST, self.os, 2, 83, 61 - slot)
            self.seq.finish(self.registered)
            volumes = {role: dict(first_sector=index.to_bytes(32, "little").hex())
                       for index, role in enumerate(("SystemOS", "OS"), 1)}
            publication.check_sectors(self.record, dict(volumes=volumes))
            with self.assertRaises(ValueError):
                publication.check_sectors(self.record, dict(volumes={"OS": volumes["SystemOS"],
                                                                      "SystemOS": volumes["OS"]}))
            self.assertEqual([e["role"] for e in self.record["events"]],
                             ["SystemOS"] * 2 + ["OS"] * 2)
        with self.assertRaises(ValueError):
            publication.systemos_slot(("SystemOS",))

    def test_early_observation_requires_both_driver_entries(self):
        self.slot = 30
        self.record = dict(slot=30, events=[])
        self.seq = publication.Sequence(stage6.ORDERS["both"], self.record)
        with self.assertRaises(ValueError):
            self.hit(publication.FIRST, self.system, 1, 2)
        with self.assertRaises(ValueError):
            self.hit(publication.FIRST, self.system, 1, 1)
        self.hit(publication.START, self.system, 0, 0)
        self.hit(publication.FIRST, self.system, 1, 1)
        self.assertTrue(self.record["events"][0]["entry_observed"])
        self.hit(publication.READY, self.media, 1, 82)
        with self.assertRaises(ValueError):
            self.hit(publication.FIRST, self.os, 2, 83, 31)
        self.hit(publication.START, self.os, 1, 82)
        self.hit(publication.FIRST, self.os, 2, 83, 31)
        self.assertTrue(self.record["events"][-1]["entry_observed"])
        self.seq.finish(self.registered)

    def test_first_read_belongs_to_expected_device(self):
        self.start()
        for obj, slot, wrong in ((self.system, 31, False), (self.os, 30, False), (self.system, 30, True)):
            with self.assertRaises(ValueError):
                self.hit(publication.FIRST, obj, 1, 1, slot, wrong_sector=wrong)
        with self.assertRaises(ValueError):
            self.seq.finish(self.registered)

    def test_no_early_or_duplicate_os(self):
        self.start()
        self.hit(publication.FIRST, self.system, 1, 1)
        with self.assertRaises(ValueError):
            self.hit(publication.START, self.os, 1, 1)
        for status in (0x0a, 0x1f):
            self.status = status
            with self.assertRaises(ValueError):
                self.hit(publication.READY, self.media, 1, 82)
        self.status = 0x1e
        for role in ("SystemOS", "OS"):
            self.fields[self.os] = {"UUID": media.WINDOWS[role]["uuid"]}
            with self.assertRaises(ValueError):
                self.hit(publication.READY, self.media, 1, 82)
        del self.fields[self.os]
        self.registered.remove(self.system)
        with self.assertRaises(ValueError):
            self.hit(publication.READY, self.media, 1, 82)

    def test_timeout_records_no_unauthorized_second_start(self):
        record = dict(slot=30, events=[])
        seq = publication.Sequence(("OS",), record)
        with self.assertRaisesRegex(ValueError, "error 2"):
            seq.hit(publication.READY, (0, 30, 2), {}, set(), None, lambda key, size: 0)
        self.assertEqual(record["events"], [dict(event="refused", slot=30, error=2, devices=0, reads=0)])
        with self.assertRaises(ValueError):
            seq.finish(set())


class EarlyPublication(unittest.TestCase):
    """Exercise an early read even when QEMU happens to schedule the disk later."""
    def pre_root(self, mode):
        names = {k: live.MIN_VA + (i + 1) * 0x1000 for i, k in enumerate((
            "madrid_qemu_storage_start", "IOFindBSDRoot", "panic", "unixnu_fileset_unmapped",
            publication.PROPERTY, publication.REGISTER, publication.STATE,
            publication.READY, publication.START, publication.FIRST,
            "native_virtio_verified_devices", "native_virtio_verified_blocks",
            "native_virtio_sectors", "native_virtio_mmio_physical", "native_virtio_first_sector_sha256"))}
        events = ["madrid_qemu_storage_start"]
        if mode == "early":
            events.extend([publication.START, publication.FIRST])
        events.append("panic" if mode == "panic" else "IOFindBSDRoot")
        commands = []
        regs = [0] * 33
        regs[0], regs[1] = live.MIN_VA + 0x34, 32
        select, caller = live.MIN_VA + 0x20000, live.MIN_VA + 0x30000
        counters = {"verified_blocks": int(mode == "early"), "verified_devices": int(mode == "early"),
                    "first_sector_sha256": 123, "sectors": media.WINDOWS["SystemOS"]["size"] // 512,
                    "mmio_physical": 0xa000000 + 512 * 30}

        def request(command):
            commands.append(command)
            if command == "vCont?":
                return "vCont;c;s"
            if command.startswith(("Z1,", "z1,")):
                return "OK"
            if command == "c":
                key = events.pop(0)
                regs[32] = names[key]
                if key == publication.FIRST:
                    regs[30] = caller + 4
                return "T05thread:02;"
            if command == "vCont;s:02":
                regs[32] += 4
                return "T05thread:02;"
            self.assertEqual(command, "g")
            return struct.pack("<33Q", *regs).hex()

        def read(addr, width):
            if addr == names[publication.STATE]:
                return publication.GET_STATE
            if width == 184:
                return bytes(180) + bytes.fromhex("ff0f5fd6")
            if addr in (names[publication.PROPERTY], names[publication.REGISTER]):
                return bytes.fromhex("7f2303d5")
            if regs[32] == names[publication.START]:
                return bytes(width)
            key, = [k for k in counters if names["native_virtio_" + k] == addr]
            return counters[key].to_bytes(width, "little")

        serial = dict(slot=30, events=[])
        iterator = publication._walk(request, read, None, names, stage6.ORDERS["both"], set(), 0, serial)
        with patch.object(live, "direct_call", side_effect=[select, caller]):
            self.assertEqual(next(iterator), "T05thread:02;")
        self.assertFalse(events)
        return serial, commands, iterator, regs, names

    def test_both_disk_orders_from_mu(self):
        folder = media.ROOT / "evidence"
        early = json.loads((folder / "pre-root.json").read_bytes())
        original = json.loads((folder / "userland.json").read_bytes())
        packed = json.loads((folder / "guest-userdata.json").read_bytes())
        for key in ("source", "upstream", "build", "kernel", "qemu"):
            self.assertEqual(early[key], original[key])
        self.assertEqual(early["layout"], original["process_layout"]["sha256"])
        self.assertEqual(early["firmware"], original["fw"])
        self.assertEqual(early["data_ranges"], packed["repeat"]["control"]["ranges"])
        old = early["interrupted"]
        self.assertEqual(old["observer"], original["observer"])
        self.assertEqual((old["exit_status"], old["observed_events"], old["root_ioctl_observed"]), (1, 0, False))
        records = early["runs"]
        self.assertEqual(len(records), 4)
        self.assertEqual(len({old["chain"], *(run["chain"] for run in records)}), 5)
        self.assertCountEqual([run["order"] for run in records], [["OS", "SystemOS"], ["SystemOS", "OS"]] * 2)
        for run in records:
            for key in ("chain", "uart", "console"):
                self.assertRegex(run[key], "^[a-f0-9]{64}$")
            self.assertEqual((run["lookup_count"], run["root_lookup_verified"]), (1, True))
            self.assertEqual(run["at_lookup"], dict(events=0, devices=0, reads=0, start_seen=True))
            self.assertEqual(run["driver_starts_observed"], [True, True])
            self.assertEqual(run["checkpoints"], [["SystemOS", "first_read", 1], ["SystemOS", "ready", 82],
                                                 ["OS", "start", 82], ["OS", "first_read", 83]])
            self.assertEqual(run["reads"], {"SystemOS": 82, "OS": 199})
            self.assertEqual((run["root_errno"], run["exit_status"], run["owner_trust"]), (80, 1, 0))
            self.assertIsNone(run["ignition_errno"])
            self.assertIs(run["pid1_observed"], False)
            self.assertIs(run["launchd_observed"], False)

    def test_both_sides_of_the_first_read(self):
        for mode in ("early", "late"):
            record, commands, iterator, regs, names = self.pre_root(mode)
            self.assertEqual(regs[32], names["IOFindBSDRoot"])
            self.assertEqual(record["at_lookup"]["events"], int(mode == "early"))
            self.assertEqual(record["at_lookup"]["reads"], int(mode == "early"))
            self.assertEqual(record["at_lookup"]["start_seen"], mode == "early")
            self.assertEqual(commands.count("c"), 4 if mode == "early" else 2)
            iterator.close()

    def test_changed_lookup_registers_or_breakpoint_collision(self):
        for change in (False, True):
            _, commands, iterator, regs, names = self.pre_root("early")
            if change:
                regs[0] += 1
            with self.assertRaisesRegex(ValueError, "root handoff"):
                iterator.send((set() if change else {names[publication.START]}, None))
            self.assertEqual(commands.count("c"), 4)

    def test_panic_before_lookup(self):
        record, commands, iterator, regs, names = self.pre_root("panic")
        self.assertEqual(regs[32], names["panic"])
        self.assertNotIn("at_lookup", record)
        self.assertEqual(commands.count("c"), 2)
        iterator.close()


class VolumePublication(unittest.TestCase):
    def setUp(self):
        self.fields = {i: {"UUID": media.WINDOWS[role]["uuid"], "BSD Name": f"disk{i}s1"}
                       for i, role in [(3, "OS"), (2, "SystemOS")]}
        self.args = dict(properties=self.fields, registered={2, 3}, state=lambda obj: 0x1e,
                         order=("OS", "SystemOS"), root=3, bsd="disk3s1", device=0x01000005, flags=0)

    def test_uuid_selects_root_independent_of_disk_order(self):
        result = publication.published(**self.args)
        self.assertTrue(result["volumes"]["OS"]["selected"])
        self.assertFalse(result["volumes"]["SystemOS"]["selected"])
        self.assertEqual(publication.published(**{**self.args, "order": ("SystemOS", "OS")}), result)
        with self.assertRaises(ValueError):
            publication.published(**{**self.args, "order": ("OS",)})
        del self.fields[2]
        single = publication.published(**{**self.args, "order": ("OS",)})
        self.assertEqual(list(single["volumes"]), ["OS"])

    def test_requires_one_registered_instance_per_uuid(self):
        for changes in (dict(registered={3, 4}), dict(root=2), dict(flags=1), dict(bsd="disk2s1"),
                        dict(properties={3: self.fields[3]}),
                        dict(properties={**self.fields, 4: self.fields[2]}),
                        dict(properties={**self.fields, 2: {"UUID": self.fields[2]["UUID"]}})):
            with self.assertRaises(ValueError):
                publication.published(**{**self.args, **changes})
        for state in [0x1f, 0x1c, 0x1a, 0x16, 0x0e, 0]:
            with self.assertRaises(ValueError):
                publication.published(**{**self.args, "state": lambda obj: state if obj == 2 else 0x1e})
        self.fields[2]["BSD Name"] = "disk3s1"
        with self.assertRaises(ValueError):
            publication.published(**self.args)

    def test_correlates_concurrent_returns_by_pc_and_stack(self):
        rows, pending = {}, {(88, sp): (sp, "BSD Name", f"disk{sp}s1") for sp in (2, 3)}
        with self.assertRaises(ValueError):
            publication.record_return(rows, pending, 88, 4, 1)
        for sp in [3, 2]:
            publication.record_return(rows, pending, 88, sp, 1)
            self.assertEqual(rows[sp]["BSD Name"], f"disk{sp}s1")
        self.assertFalse(pending)
        for result in [0, 1, 2]:
            with self.assertRaises(ValueError):
                publication.record_return(rows, {(88, 3): (3, "BSD Name", "disk4s1")}, 88, 3, result)
        self.assertEqual(rows[3]["BSD Name"], "disk3s1")

    def test_selection_can_precede_systemos_bsd_name(self):
        fields = copy.deepcopy(self.fields)
        del fields[2]["BSD Name"]
        snapshot = publication.snapshot(fields, {2, 3}, lambda obj: 10 if obj == 2 else 30,
                                        self.args["order"], 3, "disk3s1")
        self.assertIsNone(snapshot["SystemOS"]["bsd"])
        self.assertEqual(snapshot["SystemOS"]["state"], 10)
        with self.assertRaises(ValueError):
            publication.published(**{**self.args, "properties": fields})
        with self.assertRaises(ValueError):
            publication.snapshot(fields, {2, 3}, lambda obj: 30, self.args["order"], 2, "disk3s1")
        self.assertEqual(publication.published(**self.args)["volumes"]["SystemOS"]["state"], 30)

    def test_only_the_stopped_cpu_can_advance(self):
        for bad in ("S05", "T05thread:00;", "T05thread:09;", "T05thread:03;extra", "T02thread:03;"):
            with self.assertRaises(ValueError):
                publication.thread(bad)
        observed = []

        def request(packet):
            observed.append(packet)
            return "T05thread:05;"

        publication.step(request, publication.thread("T05thread:05;"))
        with self.assertRaisesRegex(ValueError, "wrong CPU"):
            publication.step(request, publication.thread("T05thread:03;"))
        self.assertEqual(observed, ["vCont;s:05", "vCont;s:03"])

    def test_selection_must_survive_mount(self):
        report = publication.published(**self.args)
        counts = dict(native_owner_root_selected_device=report["device"],
                      native_owner_root_mount_device=report["device"])
        publication.confirm(report, self.args["order"], "disk3s1", counts)
        for key in counts:
            with self.assertRaises(ValueError):
                publication.confirm(report, self.args["order"], "disk3s1", {**counts, key: 1})
        with self.assertRaises(ValueError):
            publication.confirm(report, self.args["order"], "disk2s1", counts)


class PublishedRootIO(unittest.TestCase):
    def test_same_boot_queue_and_root_refusal(self):
        folder = media.ROOT / "evidence"
        data = json.loads((folder / "root-io.json").read_bytes())
        earlier = folder / "volume-format.json"
        previous = json.loads(earlier.read_bytes())["current"]
        self.assertEqual(data["baseline_sha256"], hashlib.sha256(earlier.read_bytes()).hexdigest())
        self.assertEqual((data["kernel_source"], data["workflow"], data["upstream"]),
                         (previous["source"], previous["workflow"], previous["upstream"]))
        self.assertFalse(data["owner_root_trust"] or data["strict_complete"])
        self.assertEqual(data["control"]["root_errno"], 80)
        self.assertTrue(data["control"]["active_adt_identical"])
        self.assertEqual(data["control"]["differing_adt_properties"], ["random-seed"])
        self.assertEqual(data["control"]["differing_fdt_properties"], ["kaslr-seed", "rng-seed"])
        runs = data["runs"]
        self.assertEqual(set(runs), {"initial", "final"})
        observations = [data["control"], *runs.values()]
        self.assertEqual(len({row["chain"] for row in observations}), 3)
        for record in observations:
            self.assertEqual(record["published"], ["OS", "SystemOS"])
            self.assertEqual(record["mounts"], {
                event: dict(count=1, role="OS", read_only=True, target="/")
                for event in ("ioctl_call", "ioctl_return")
            })
        for row in runs.values():
            for key in ("chain", "console", "result"):
                self.assertRegex(row[key], "^[0-9a-f]{64}$")
            self.assertEqual((row["status"], row["errno"], row["vfs_root"]), (1, 80, 0))
            self.assertEqual((row["init_attempts"], row["iokit_copies"], row["bsd_completed"], row["writes"]),
                             (0, 279, 100, 0))
            self.assertIsNone(row["ignition_errno"])
            self.assertIsNone(row["dyld_entry_confirmed"])
            self.assertIs(row["pid1"], False)
            self.assertIs(row["launchd_at_el0"], False)
            self.assertEqual(set(row["endpoints"]), {"OS", "SystemOS"})
            for role, n in (("OS", 199), ("SystemOS", 82)):
                endpoint = row["endpoints"][role]
                self.assertEqual(endpoint["start"], dict(submitted=n, completed=n, bytes_read=n * 4096, in_use=0))
                self.assertEqual(endpoint["end"], endpoint["start"])
                self.assertEqual(endpoint["delta"], dict(submitted=0, completed=0, bytes_read=0))
            counts = dict(native_virtio_read_requests=281, native_virtio_verified_blocks=281,
                          native_virtio_integrity_failures=0, native_virtio_read_failures=0)
            self.assertEqual(row["driver"], [counts, counts])
        final = runs["final"]
        self.assertEqual(final["audit_counts"], final["driver"][1])
        self.assertEqual(final["audit_counts"], final["terminal_counts"])
        self.assertTrue(final["audit_agrees_with_terminal"])
        self.assertEqual(final["buffer_scope"], dict(through="ioctl_call", verified_blocks=281, later_blocks=0))

    def test_later_strict_builds_are_not_guest_observations(self):
        rows = json.loads((media.ROOT / "evidence/root-io.json").read_bytes())["host_strict"]
        self.assertEqual({row["workflow"] for row in rows}, {52049259180, 52049489495})
        self.assertEqual(len({row["source"] for row in rows}), 2)
        self.assertEqual(len({row["storage_archive"] for row in rows}), 1)
        self.assertEqual(len({v for row in rows for v in row["inputs"].values()}), 6)
        for row in rows:
            self.assertEqual(row["modules"], 24)
            self.assertEqual(row["unresolved"], {"com.apple.security.Image4": 4})
            self.assertEqual(row["generated_stubs"], 0)
            self.assertFalse(row["boot_attempted"] or row["mapping_complete"] or row["candidate_written"])


class PublishedTrace(unittest.TestCase):
    def test_one_endpoint_preserves_both_verified_volumes(self):
        folder = media.ROOT / "evidence"
        proof = json.loads((folder / "guest-userdata.json").read_bytes())
        source = json.loads((folder / "systemos-first.json").read_bytes())
        disk = json.loads((folder / "packed-userdata.json").read_bytes())["container"]
        self.assertEqual(proof["unbound"], IMAGE4_IMPORTS)
        self.assertEqual(proof["esp"]["boots"], 5)
        self.assertTrue(proof["esp"]["timer_17"] and proof["esp"]["distinct_threads"])
        self.assertEqual(proof["upstream"], source["upstream"])
        self.assertEqual(proof["objects"]["previous"], source["objects"]["current"])
        self.assertEqual(proof["objects"]["changed"], ["MadridQemuStorage.o", "NativeVirtioBlock.late.o"])
        a, b = proof["control"], proof["single"]
        self.assertNotEqual(a["chain"], b["chain"])
        self.assertEqual(set(a["queues"]), {"OS", "SystemOS"})
        self.assertEqual(set(b["queues"]), {"userdata"})
        self.assertEqual(b["image_after"], disk["image_sha256"])
        guest = b["container"]
        self.assertEqual((guest["header_verified"], guest["capacity"], guest["manifest_sha256"]),
                         (1, disk["image_bytes"], disk["manifest_sha256"]))
        for window, expected in zip(guest["windows"], disk["windows"], strict=True):
            name = expected["name"]
            self.assertEqual((window["name"], window["offset"]), (name, expected["offset"]))
            self.assertEqual(window["reads"], a["reads"][name])
            self.assertEqual(window["bytes"], a["queues"][name]["bytes_read"])
        self.assertEqual(proof["repeat"]["control"]["ranges"], proof["repeat"]["single"]["ranges"])
        for name, trial in proof["repeat"].items():
            self.assertNotEqual(trial["chain"], proof[name]["chain"])
            self.assertEqual((trial["ioctl"]["errno"], trial["exit"]), (80, 1))
            for role, ranges in trial["ranges"].items():
                self.assertEqual(ranges["reads"], a["reads"][role])
                self.assertEqual(ranges["byte_count"], a["queues"][role]["bytes_read"])
                self.assertRegex(ranges["ranges_sha256"], "^[a-f0-9]{64}$")
        for single, run in enumerate((a, b)):
            self.assertTrue(run["os_mounted"])
            self.assertEqual(run["integrity_failures"], 0)
            self.assertEqual(set(run["volumes"]), {"OS", "SystemOS"})
            self.assertEqual((run["order"], run["verified"]), (["OS", "SystemOS"], 281))
            for role, item in run["volumes"].items():
                self.assertEqual((item["uuid"], item["selected"]), (media.WINDOWS[role]["uuid"], role == "OS"))
            serial = run["serial"]
            self.assertEqual(bool(serial.get("single_device")), bool(single))
            rows = serial["events"]
            self.assertEqual([e["event"] for e in rows], ["first_read", "ready", "start", "first_read"])
            self.assertEqual([e["role"] for e in rows], ["SystemOS"] * 2 + ["OS"] * 2)
            self.assertEqual([e["reads"] for e in rows], [1, 82, 82, 83])
            self.assertEqual(rows[0]["mmio"] == rows[3]["mmio"], bool(single))
            self.assertEqual(sum(run["reads"].values()), run["verified"] + single)
            for key, queue in run["queues"].items():
                self.assertEqual((queue["submitted"], queue["completed"]), (run["reads"][key],) * 2)
                self.assertTrue(queue["version_1"] and queue["read_only"])
                self.assertEqual((queue["in_use"], queue["writes"], queue["discards"]), (0, 0, 0))
            self.assertEqual((run["owner_trust"], run["ioctl"]["errno"], run["exit"]), (0, 80, 1))
            self.assertEqual(run["events"], ["root_audit", "panic"])
            self.assertIsNone(run["ignition_errno"])
            self.assertIs(run["launchd_observed"], False)
        self.assertEqual(b["queues"]["userdata"]["bytes_read"], (1 + b["verified"]) * 4096)
        for i in (0, 3):
            self.assertEqual(a["serial"]["events"][i]["first_sector"], b["serial"]["events"][i]["first_sector"])

    def test_guest_rejects_only_header(self):
        proof = json.loads((media.ROOT / "evidence/guest-userdata.json").read_bytes())
        refused = proof["truncated"]
        accepted = proof["single"]["container"]
        self.assertEqual((refused["image_bytes"], refused["expected_bytes"]), (4096, accepted["capacity"]))
        self.assertEqual(refused["input"], accepted["manifest_sha256"])
        self.assertEqual(refused["header_verified"], 0)
        self.assertEqual(refused["fat"], proof["single"]["fat"])
        counts = dict(error=9, reads=1, read_errors=0, devices=0, verified=0)
        self.assertEqual(refused["rejection"], dict(sample="IOFindBSDRoot", **counts))
        retry = refused["repeat"]
        self.assertEqual(retry["rejection"], dict(sample=publication.READY, provider=0, slot=31, **counts))
        self.assertEqual((retry["first_sector"], retry["sectors"]), (0, 8))

    def test_systemos_precedes_root_driver(self):
        folder = media.ROOT / "evidence"
        proof = json.loads((folder / "systemos-first.json").read_bytes())
        prior = json.loads((folder / "virtio-queues.json").read_bytes())
        self.assertEqual(proof["unbound"], IMAGE4_IMPORTS)
        self.assertEqual(proof["esp"]["boots"], 5)
        self.assertEqual(proof["upstream"], prior["upstream"])
        self.assertEqual(proof["objects"]["changed"], ["MadridQemuStorage.o"])
        self.assertEqual(proof["baseline"]["kernel"], prior["kernel"])
        for row in proof["baseline"]["runs"]:
            self.assertLess(row["register"][-1]["reads"], row["first_uuid"][0]["reads"])
            self.assertEqual(row["errno"], 80)
        self.assertEqual([tuple(r["order"]) for r in proof["runs"]],
                         [stage6.ORDERS[key] for key in ("both", "both", "reverse")])
        data = [proof["baseline"]["control"], *proof["runs"]]
        self.assertEqual(len({r["chain"] for r in data}), 4)
        for i, run in enumerate(data):
            self.assertEqual(run["verified"], sum(run["reads"].values()))
            self.assertEqual(set(run["volumes"]), {"OS", "SystemOS"})
            for key, row in run["volumes"].items():
                self.assertEqual(row["uuid"], media.WINDOWS[key]["uuid"])
                self.assertEqual(row["selected"], key == "OS")
            self.assertEqual((run["owner_trust"], run["ioctl"]["errno"]), (0, 80))
            self.assertIsNone(run["ignition_errno"])
            self.assertIs(run["launchd_observed"], False)
            if i < 2:
                self.assertIsNone(run["serial"])
                continue
            serial = run["serial"]
            self.assertEqual(serial["slot"], publication.systemos_slot(run["order"]))
            rows = serial["events"]
            self.assertEqual([e["event"] for e in rows], ["first_read", "ready", "start", "first_read"])
            self.assertEqual([e["devices"] for e in rows], [1, 1, 1, 2])
            self.assertEqual([e["role"] for e in rows], ["SystemOS"] * 2 + ["OS"] * 2)
            self.assertEqual((rows[1]["uuid"], rows[1]["state"]), (media.WINDOWS["SystemOS"]["uuid"], 30))
            self.assertLessEqual(rows[1]["reads"], rows[2]["reads"])
            self.assertTrue(rows[3]["entry_observed"])
            self.assertNotEqual(rows[0]["mmio"], rows[3]["mmio"])
        absent = proof["absent"]
        self.assertEqual(absent["order"], ["OS"])
        self.assertEqual(absent["serial"]["events"], [dict(event="refused", error=2, slot=30, devices=0, reads=0)])
        self.assertIsNone(absent["root_ioctl"])
        self.assertEqual(absent["exit"], 1)

    def test_official_packed_windows_against_loose_control(self):
        folder = media.ROOT / "evidence"
        proof = json.loads((folder / "packed-userdata.json").read_bytes())
        control = json.loads((folder / "d93-root-profile.json").read_bytes())
        prior = json.loads((folder / "virtio-queues.json").read_bytes())
        for key in ("source", "upstream", "build", "kernel", "strict", "fw", "qemu"):
            self.assertEqual(proof[key], prior[key])
        self.assertEqual(proof["root_uuid"], control["root_match_volume_uuid"])
        container = proof["container"]
        total, expected = packed.layout(media.WINDOWS)
        self.assertEqual((container["image_bytes"], container["windows"]), (total, expected))
        for key in ("image_sha256", "manifest_sha256"):
            self.assertRegex(container[key], "^[0-9a-f]{64}$")
        runs = proof["runs"]
        self.assertEqual([tuple(row["order"]) for row in runs],
                         [stage6.ORDERS[k] for k in ("both", "both", "reverse")])
        self.assertEqual(len({row["chain"] for row in runs}), 3)
        for key in ("root", "chain", "inputs", "console"):
            self.assertEqual(runs[0][key], control[key])
        for index, row in enumerate(runs):
            self.assertEqual(row["image_after"], container["image_sha256"] if index else None)
            queues_by_role = copy.deepcopy(prior["runs"][0]["queues"])
            if index:
                for window in expected:
                    queues_by_role[window["name"]]["offset"] = window["offset"]
            self.assertEqual(row["queues"], queues_by_role)
            self.assertEqual(row["verified_blocks"], 281)
            self.assertEqual((row["owner_trust"], row["apple_root_errno"]), (0, 80))
            self.assertIsNone(row["ignition_errno"])
            self.assertIs(row["launchd_observed"], False)

    def test_main_build_queue_evidence(self):
        proof = json.loads((media.ROOT / "evidence/virtio-queues.json").read_bytes())
        self.assertEqual(proof["unbound"], IMAGE4_IMPORTS)
        self.assertEqual(proof["esp"]["boots"], 5)
        self.assertTrue(proof["esp"]["distinct_threads"] and proof["esp"]["timer_17"])
        self.assertEqual((proof["esp"]["cpus"], proof["esp"]["timer_irq"]), (8, 27))
        self.assertGreaterEqual(proof["esp"]["interrupts"], 17)
        self.assertEqual([tuple(row["order"]) for row in proof["runs"]], list(stage6.ORDERS.values()))
        self.assertEqual(len({row["chain"] for row in proof["runs"]}), 3)
        for row in proof["runs"]:
            self.assertEqual(set(row["queues"]), set(row["order"]))
            self.assertEqual(row["guest_reads"], row["verified_blocks"])
            self.assertEqual(row["guest_reads"], sum(q["reads"] for q in row["queues"].values()))
            for role, q in row["queues"].items():
                self.assertTrue(q["read_only"] and q["version_1"])
                self.assertEqual((q["queue"], q["depth"], q["in_use"], q["writes"], q["discards"]),
                                 (0, 8, 0, 0, 0))
                self.assertEqual(q["reads"], {"OS": 199, "SystemOS": 82}[role])
                self.assertEqual(q["submitted"], q["completed"])
                self.assertEqual(q["completed"], q["reads"])
                self.assertEqual(q["reads"] * 4096, q["bytes_read"])
            self.assertEqual((row["owner_trust"], row["apple_root_errno"]), (0, 80))
            self.assertIsNone(row["ignition_errno"])
            self.assertIs(row["launchd_observed"], False)

    def test_media_publication_evidence(self):
        folder = media.ROOT / "evidence"
        proof = json.loads((folder / "volume-publication.json").read_bytes())
        handoff = json.loads((folder / "root-handoff.json").read_bytes())
        for key in ("source", "upstream", "kernel", "strict", "fw", "root_uuid"):
            self.assertEqual(proof[key], handoff[key])
        self.assertEqual(len({row["chain"] for row in proof["runs"]}), 3)
        self.assertEqual([tuple(row["order"]) for row in proof["runs"]], list(stage6.ORDERS.values()))
        for row in proof["runs"]:
            report = row["publication"]
            self.assertEqual(row["virtio"], 31 - row["order"].index("OS"))
            self.assertEqual(set(report["volumes"]), set(row["order"]))
            self.assertEqual(row["device"], report["device"])
            self.assertEqual(row["mounted"], report["bsd"])
            self.assertEqual(report["volumes"]["OS"]["bsd"], row["mounted"])
            self.assertEqual(report["at_selection"]["OS"]["bsd"], row["mounted"])
            self.assertTrue(report["at_selection"]["OS"]["selected"])
            self.assertEqual(len({vol["bsd"] for vol in report["volumes"].values()}), len(row["order"]))
            for role, volume in report["volumes"].items():
                self.assertEqual(volume["uuid"], media.WINDOWS[role]["uuid"])
                self.assertIs(volume["selected"], role == "OS")
                self.assertEqual(volume["state"], 0x1e)
            self.assertEqual(row["owner_trust"], 0)
            self.assertEqual(row["apple_root_errno"], 80)
            self.assertIsNone(row["ignition_errno"])
            self.assertIs(row["launchd_observed"], False)

    def test_three_live_handoffs_share_the_collection_and_result(self):
        evidence = media.ROOT / "evidence"
        build = json.loads((evidence / "qemu-storage.json").read_bytes())
        proof = json.loads((evidence / "root-handoff.json").read_bytes())
        self.assertEqual(proof["kernel"], build["prelink"]["candidate"])
        self.assertEqual(proof["source"], build["device_build"])
        self.assertEqual(proof["isys"], build["media"]["forwarded"]["sha256"])
        self.assertEqual(proof["strict"], build["prelink"]["strict_report"])
        self.assertEqual(proof["fw"], build["mu"]["firmware"]["sha256"])
        self.assertEqual(proof["root_uuid"], media.WINDOWS["OS"]["uuid"])
        for name, suffix in live.SIDECARS.items():
            filename = "EFI/UniXNU/Payloads/kernel.macho." + suffix
            self.assertEqual(proof["sidecars"][name]["sha256"], build["mu"]["stage"][filename])
        ioctl = proof["ioctl"]
        self.assertEqual(int(ioctl["command"], 16), live.ROOTAUTH)
        self.assertEqual(int(ioctl["continuation"], 16) - int(ioctl["call"], 16), 4)
        self.assertEqual(ioctl["errno"], 80)
        self.assertCountEqual([tuple(row["order"]) for row in proof["runs"]], stage6.ORDERS.values())
        self.assertEqual(len({row["chain"] for row in proof["runs"]}), 3)
        for row in proof["runs"]:
            self.assertEqual(row["virtio"], 31 - row["order"].index("OS"))
            self.assertEqual(row["devices"], len(row["order"]))
            self.assertGreater(row["verified_blocks"], 0)
            self.assertEqual((row["read_failures"], row["integrity_failures"], row["override"]), (0, 0, 0))
            self.assertEqual(row["audit"][:2], [ioctl["errno"], 1])
            self.assertEqual(row["events"], ["root_audit", "panic"])

    def test_evidence_is_consistent_with_a_refused_boot(self):
        # Check only the consistency of the checked-in record. Reproducing it
        # requires the real IPSW, both raw volumes and the QEMU run.
        proof = json.loads((media.ROOT / "evidence/qemu-storage.json").read_bytes())
        run, result = proof["mu"], proof["result"]
        self.assertFalse(proof["prelink"]["strict_complete"])
        self.assertFalse(proof["prelink"]["runtime_qualified"])
        self.assertEqual(proof["prelink"]["strict_missing"], IMAGE4_IMPORTS)
        self.assertEqual(run["stage"]["EFI/UniXNU/Payloads/kernel.macho"], proof["prelink"]["candidate"])
        self.assertEqual(run["stage"]["EFI/UniXNU/Payloads/kernel.macho.vroot"], policy.PIN["policy"]["bundle"])
        self.assertEqual(run["tree"]["root_input_size"], proof["media"]["forwarded"]["size"])
        self.assertEqual(run["tree"]["root_uuid"], media.WINDOWS["OS"]["uuid"])
        self.assertEqual([e["name"] for e in run["events"]], ["arm_init", *stage5.PROVIDERS,
                                                               "trust_cache_runtime_init", "IOFindBSDRoot"])
        self.assertEqual(run["firmware"]["unixnu"], proof["upstream"])
        self.assertTrue(proof["esp"]["qemu_stage5"] and proof["esp"]["timer_17"])
        self.assertEqual(proof["esp"]["cold_boots"], 5)
        self.assertEqual(result["apple_root_errno"], 80)
        self.assertIsNone(result["ignition_errno"])
        self.assertIs(result["launchd_observed"], False)
        current = trace.assess({**run, **result})
        # The archived refusal predates the additional EL0 stop.
        self.assertNotIn("dyld_entry_confirmed", result)
        self.assertIsNone(current.pop("dyld_entry_confirmed"))
        for key, value in current.items():
            self.assertIs(result[key], value)


class StrictPhonePrelink(unittest.TestCase):
    def test_deployment(self):
        command = struct.pack("<6I", 0x32, 24, 2, 26 << 16, 0, 0)
        header = struct.pack("<8I", 0xfeedfacf, 0x100000c, 0xc0000002, 2, 1, len(command), 0, 0)
        pre26.deployment(header + command)
        for off, value in ((4, 12), (8, 0), (12, 12), (16, 2), (20, 8),
                           (32, 2), (36, 16), (40, 1), (44, 27 << 16)):
            changed = bytearray(header + command)
            struct.pack_into("<I", changed, off, value)
            with self.subTest(offset=off), self.assertRaises(ValueError):
                pre26.deployment(changed)
        for limit in (1, 32, 35, 55):
            with self.assertRaises(ValueError):
                pre26.deployment((header + command)[:limit])

    def test_anchor_set_rejects_aliases_and_partial_matches(self):
        sites = [{"symbol": "test", "sites": [["a", 16], ["b", 32]]}]
        a = {("a", 24, 16): 42, ("b", 40, 32): 42}
        b = {key: 43 for key in a}
        self.assertEqual(imports26.sites(sites, a, b), {"test": (42, 43)})
        for first, second in ((dict.fromkeys(a, 42), {}), (a, {**b, ("a", 24, 16): 44}),
                              ({**a, ("a", 24, 8): 42}, b), ({**a, ("b", 48, 32): 48}, b),
                              (a, {("a", 32, 16): 43, ("b", 40, 32): 43})):
            with self.assertRaises(ValueError):
                imports26.sites(sites, first, second)
        with self.assertRaises(ValueError):
            imports26.sites(sites * 2, a, b)

    def test_vtable_must_be_one_contiguous_extent(self):
        rows = {8: (20, 1, 2), 16: (21, 1, 3)}
        obj = SimpleNamespace(segments=[dict(name="__DATA_CONST", va=8, filesize=16)])
        attrs = [(1, 2), (1, 3)]
        self.assertEqual(list(imports26.anchors(obj, rows, 2, attrs)), [8])
        for ptr in ({8: rows[8]}, {**rows, 0: rows[8]}, {**rows, 24: rows[8]}, {**rows, 16: (21, 1, 4)}):
            self.assertEqual(list(imports26.anchors(obj, ptr, 2, attrs)), [])
        with self.assertRaises(ValueError):
            imports26.unique([1, 2], "ambiguous table")

    def test_storage_methods_and_attributes_are_separate(self):
        names = [None] * 14 + ["___cxa_pure_virtual"] * 14 + ["test"] * 162
        attrs = [(1, 0, i, 0) for i in range(190)]
        local = list(range(14))
        contract = dict(local_slots=local, pure_slots=list(range(14, 28)),
                        methods_sha256=hashlib.sha256(json.dumps(names).encode()).hexdigest(),
                        attributes_sha256=hashlib.sha256(json.dumps(attrs).encode()).hexdigest())
        self.assertEqual(pre26.verify_table(names, attrs, local, contract)["inherited"], 162)
        for n, a in ((names[:-1], attrs), (names[:-1]+["other"], attrs),
                     (names, attrs[::-1]), (names[::-1], attrs)):
            with self.assertRaises(ValueError):
                pre26.verify_table(n, a, local, contract)

    def test_summary_keeps_native_failure(self):
        report = dict(closure=["a", "b"], missing={"a": {"t": 2}, "b": {"t": 5}},
                      stubbed={}, stub_symbol=None, early_security_init=False, page_size=16384,
                      mapping_complete=False, runtime_qualified=False, loadable=False, matcher_signature="test")
        summary = pre26.summarize(report)
        self.assertEqual((summary["targets"], summary["uses"]), (1, 7))
        self.assertFalse(summary["candidate_written"])
        for change in ({"stubbed": {"a": 1}}, {"stub_symbol": "anything"}, {"page_size": 4096},
                       {"loadable": True}, {"mapping_complete": True}, {"early_security_init": True}):
            with self.assertRaises(ValueError):
                pre26.summarize(report | change)

    def test_imports_may_only_shrink_in_the_same_closure(self):
        before = dict(closure=["a", "b"], missing={"a": {"x": 3}, "b": {"x": 6}})
        pre26.preserved(before, before | {"missing": {"a": {"x": 1}}})
        for diff in ({"closure": ["a"]}, {"missing": {"a": {"x": 4}}},
                     {"missing": {"b": {"y": 1}}}, {"missing": {"new": {"x": 1}}}):
            with self.assertRaises(ValueError):
                pre26.preserved(before, before | diff)

    def test_retained_binding_must_not_change(self):
        before = {"functions": {"0x8": {"native": "0x18", "name": "a"}}, "data": {}}
        empty = {"functions": {}, "data": {}}
        self.assertEqual(pre26.compare_maps(before, empty, set())["lost_outside_closure"], ["a"])
        with self.assertRaises(ValueError):
            pre26.compare_maps(before, empty, {8})
        changed = copy.deepcopy(before)
        changed["functions"]["0x8"]["native"] = "0x28"
        with self.assertRaises(ValueError):
            pre26.compare_maps(before, changed, set())

    def test_real_reports(self):
        folder = pre26.ROOT / "evidence"
        record = json.loads((folder / "23f77-prelink.json").read_bytes())
        ledger = json.loads((folder / "23f77-imports.json").read_bytes())
        names = [item["symbol"] for item in ledger["records"]]
        self.assertCountEqual(names, imports26.DATA | imports26.FUNCTIONS)
        self.assertEqual(pre26.sha(folder / "23f77-imports.json"), record["review"])
        self.assertEqual((ledger["phone"], ledger["peer"]), (record["phone"], record["comparison"]))
        self.assertEqual(record["reviewed"], {"functions": 25, "data": 6})
        self.assertEqual(record["block_table"]["slots"], 190)
        self.assertEqual(record["block_table"]["inherited"], 162)
        for name, roots, count, before, after in (("profile", 5, 13, 156, 24), ("storage", 8, 23, 609, 88)):
            first, last = record["before"][name], record["after"][name]
            self.assertEqual(len(record["roots"][name]), roots)
            self.assertEqual(len(last["closure"]), count)
            self.assertEqual(first["closure"], last["closure"])
            self.assertEqual((first["uses"], last["uses"]), (before, after))
            self.assertNotEqual(first["matcher"], last["matcher"])
            for row in (first, last):
                self.assertFalse(row["candidate_written"] or row["runtime_qualified"] or
                                 row["generated_stubs"] or row["mapping_complete"])
                self.assertEqual(row["uses"], sum(t["uses"] for t in row["owners"].values()))
        storage = record["after"]["storage"]
        self.assertEqual(storage["targets"], 32)
        self.assertEqual(len(storage["owners"]), 4)
        self.assertNotIn(imports26.STORAGE, storage["owners"])
        self.assertNotIn("com.apple.filesystems.apfs", storage["owners"])


class Calendar(unittest.TestCase):
    def test_exclusive_pl031_mapping(self):
        node = ("pl031@9010000", rtc.DEVICE, None, [(rtc.BASE, 4096)])
        adjacent = [(rtc.BASE - 65536, 4096), (rtc.BASE + 16384, 4096)]
        self.assertEqual(rtc.validate(rtc.VIRT, [node], adjacent), struct.pack("<QQ", 0x09010000, 4096))
        for other in ([(rtc.BASE, 4)], [(rtc.BASE + 4096, 4)], [(rtc.BASE + 16383, 3)],
                      [(rtc.BASE - 4, 8)], [(rtc.BASE - 4, 0)], [((1 << 64) - 1, 2)]):
            with self.assertRaises(ValueError):
                rtc.validate(rtc.VIRT, [node], other)

    def test_non_virt_or_malformed_pl031_rejected(self):
        node = ("pl031@9010000", rtc.DEVICE, None, [(rtc.BASE, rtc.SIZE)])
        for platform, nodes in ((b"other", [node]), (rtc.VIRT, []), (rtc.VIRT, [node, node])):
            with self.assertRaises(ValueError):
                rtc.validate(platform, nodes, [])
        for i, val in ((0, "rtc"), (1, b"arm,pl061"), (2, b"disabled\0"),
                       (3, [(rtc.BASE, 16384)]), (3, [(rtc.BASE + 4, 4096)]),
                       (3, [(rtc.BASE, rtc.SIZE)] * 2)):
            wrong = list(node)
            wrong[i] = val
            with self.assertRaises(ValueError):
                rtc.validate(rtc.VIRT, [wrong], [])

    def setUp(self):
        self.data = dict(armdt_platform_clock_floor=1000, clock_boottime=2001, clock_boottime_usec=0,
                         has_monotonic_clock=0, _ZL10gClockRead=1, _ZL9gClockSet=0, ticks_per_sec=62500000,
                         madrid_rtc_first=2001, madrid_rtc_registered=1, madrid_rtc_error=0, madrid_rtc_reads=1)

    def sample(self, enabled=True, **extra):
        data = self.data | extra
        return rtc.calendar(lambda v, n: v.to_bytes(n, "little"), data, 2000, 2004, enabled)

    def test_rtc_sample_and_platform_lower_bound(self):
        result = self.sample()
        self.assertEqual((result["source"], result["sleep_clock"]), ("pl031", 0))
        below = self.sample(armdt_platform_clock_floor=2010, clock_boottime=2010)
        self.assertEqual(below["source"], "platform_floor")
        self.assertEqual(below["first"], 2001)
        old = self.sample(False, _ZL10gClockRead=0, clock_boottime=1000)
        self.assertNotIn("first", old)
        self.assertEqual(old["source"], "platform_floor")
        with self.assertRaises(ValueError):
            self.sample(False)

    def test_bad_clock_is_never_counted_as_verified(self):
        for key, value in (("madrid_rtc_first", 1996), ("madrid_rtc_first", 2012), ("madrid_rtc_reads", 0),
                           ("madrid_rtc_registered", 0), ("madrid_rtc_error", 5), ("_ZL9gClockSet", 1),
                           ("_ZL10gClockRead", 0), ("ticks_per_sec", 100), ("clock_boottime", 1000),
                           ("clock_boottime_usec", 1), ("has_monotonic_clock", 22)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.sample(**{key: value})
        with self.assertRaises(ValueError):
            rtc.calendar(lambda key, size: b"", self.data, 2000, 2004, True)


if __name__ == "__main__":
    unittest.main()

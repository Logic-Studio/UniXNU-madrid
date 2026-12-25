"""Host-only regression checks. No stock files needed for CI."""
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import runtime
from extract import PARTS, assemble, extract, message, sha
from inventory import memory, nodes
from trees import FDT, overlay, split_vendor

ROOT = Path(__file__).resolve().parents[1]


def evidence(name):
    return json.loads((ROOT / "evidence" / (name + ".json")).read_bytes())


class OfficialBootTests(unittest.TestCase):
    def setUp(self):
        import official_boot
        self.boot = official_boot
        self.log = """UNIXNU: config: loaded
DARWINBOOT: loader v2 installed EL1
UNIXNU: menu: shown 1 entries
UNIXNU: boot: entry 'madrid-ios27'
UNIXNU: xnu: handing off 0 staged kext(s) to loader
DARWINBOOT: ARM64 va=0x1000 pa=0x4000 args=0x6000 entry=0x5000 owned=0x20000000
DARWINBOOT: inputs validated; exiting boot services"""

    def test_resolved_sources(self):
        pins = tomllib.loads((ROOT / "unixnu.lock").read_text("utf8"))["source"]
        profile = tomllib.loads((ROOT / "os-profiles" / self.boot.PROFILE / "profile.toml").read_text("utf8"))
        feed, = tomllib.loads((ROOT / "feeds.toml").read_text("utf8"))["source"]
        self.assertEqual(pins["xnu"]["commit"], profile["os"]["xnu_revision"])
        self.assertEqual(pins[feed["name"]]["commit"], feed["commit"])

    def test_entry_evidence(self):
        records = evidence("official-boot")["results"]
        self.assertEqual({r["page"] for r in records}, {4096, 16384})
        for record in records:
            virt = record["virtual"]
            physical, mapped = record["trace"]
            self.assertEqual(physical["pc"], record["physical_entry"])
            self.assertEqual(physical["x0"], record["boot_args"])
            self.assertEqual(mapped["pc"], virt["_arm_init"])
            self.assertEqual(record["stop_pc"], virt["_PE_init_platform"])
            self.assertEqual(int(mapped["x0"], 16) - int(physical["x0"], 16),
                             int(virt["entry"], 16) - int(physical["pc"], 16))

    def test_esp_configuration(self):
        config = tomllib.loads(self.boot.CONFIG)
        entry, = config["entry"]
        self.assertEqual(config["boot"]["default"], entry["id"])
        self.assertEqual((entry["type"], entry["path"]), ("xnu", "Payloads/kernel.macho"))
        self.assertEqual(config["driver"], [{"path": "Payloads/DarwinBoot.efi"}])
        self.assertFalse(config["kits"]["autoload"])

    def test_darwinboot_relocation(self):
        self.assertEqual(self.boot.handoff(self.log, 0x1000, 0x2000), (0x4000, 0x6000, 0x5000))
        for field in ["va=0x1000", "entry=0x5000", "args=0x6000", "owned=0x20000000"]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.boot.handoff(self.log.replace(field, field.split("=")[0] + "=0x0"), 0x1000, 0x2000)

    def test_incomplete_or_synthetic_boot(self):
        for value in [self.log.split("inputs validated")[0], self.log.replace("madrid-ios27", "hello"),
                      self.log + "\nDARWINBOOT-FIXTURE: PASS", self.log + "\nDARWINBOOT: boot refused",
                      self.log.replace("menu: shown", "missing"), self.log + "\nASSERT"]:
            with self.assertRaises(ValueError):
                self.boot.handoff(value, 0x1000, 0x2000)


class StorageAbiTests(unittest.TestCase):
    def test_qemu_aes_dispatch(self):
        from qemu_storage.software_aes import METHODS, verify_attrs
        self.assertEqual(sorted(METHODS), list(range(173, 181)))
        for count in (180, 181, 182):
            with self.assertRaises(ValueError):
                verify_attrs([(1, 0, 0, 1)] * count)

    def test_qemu_storage_page_mode(self):
        from qemu_storage.build import build_page
        with tempfile.TemporaryDirectory() as tmp:
            for config, page, mode in (("madrid_ios27", 16384, "1"), ("madrid_ios27_4k", 4096, "0")):
                work = Path(tmp) / config
                stamp = work / "tree/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/.page-size-mode"
                stamp.parent.mkdir(parents=True)
                stamp.write_text(mode + "\n", encoding="ascii")
                self.assertEqual(build_page(work), page)
                for other in ("0", "1", "", "16", "true"):
                    if other != mode:
                        stamp.write_text(other, encoding="ascii")
                        with self.assertRaises(ValueError):
                            build_page(work)

    def test_storage_link_configuration(self):
        from official_boot import PROFILE
        from storage_link import configuration
        for name, page in (("madrid_ios27", 16384), ("madrid_ios27_4k", 4096)):
            status = dict(configuration=name + "_defconfig", output=f"/out/madrid/{PROFILE}/{name}")
            self.assertEqual(configuration(status), (name, page))
            for bad in (dict(configuration=name), dict(configuration="../" + name + "_defconfig"),
                        dict(output=status["output"] + "_other"), dict(configuration="other_defconfig")):
                with self.assertRaises(ValueError):
                    configuration(status | bad)

    def test_storage_link_manifest(self):
        from storage_link import archive_build
        data = evidence("kernel-runtime")
        legacy = data["storage_link"]["manifest"]
        self.assertEqual(archive_build(dict(page=4096), legacy, 4096, data), {})
        for page in (16384, 4096):
            info = dict(page=page, compile_record="a" * 64)
            manifest = dict(info, attributes_sha256=data["storage_contract"]["attributes_sha256"])
            self.assertEqual(archive_build(manifest, "b" * 64, page, data), info)
            for bad in (dict(page=4096 if page == 16384 else 16384), dict(compile_record=None), dict(compile_record="x" * 64),
                        dict(compile_record="0" * 63), dict(attributes_sha256="c" * 64)):
                with self.assertRaises(ValueError):
                    archive_build(manifest | bad, "b" * 64, page, data)
            with self.assertRaises(ValueError):
                archive_build(dict(page=page), legacy if page == 16384 else "b" * 64, page, data)

    def test_qemu_source_storage_stage(self):
        from qemu_storage.build import RECIPE, prepare
        original = tomllib.loads((ROOT / "board.toml").read_text("utf8"))
        series = (ROOT / "patches/xnu/series").read_text("utf8").splitlines()
        self.assertNotIn("VirtioMmioBlock", original["components"]["include"])
        self.assertNotIn("madrid-qemu-storage.patch", series)
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "device"
            prepare(dest)
            board = tomllib.loads((dest / "board.toml").read_text("utf8"))
            self.assertEqual(board["kernel"]["archives"].pop(), RECIPE)
            self.assertEqual(board["kernel"]["archives"].pop(), "component:VirtioMmioBlock")
            self.assertEqual(board["components"]["include"].pop(), "VirtioMmioBlock")
            self.assertEqual(board, original)
            selected = (dest / "patches/xnu/series").read_text("utf8").splitlines()
            self.assertEqual(selected, series + ["madrid-qemu-storage.patch"])
            self.assertEqual((dest / "patches/xnu" / selected[-1]).read_bytes(),
                             (ROOT / "tools/qemu_storage/start.patch").read_bytes())

    def test_linked_storage_methods(self):
        from storage_link import methods
        table = 0x10000
        names = {f"method{i}": [0x40000 + 4 * i] for i in range(190)}
        slots = [(key, 11) for key in names]
        attributes = [[1, 0, i, 1] for i in range(190)]
        fixups = {table + 16 + 8 * i: (pc, *attributes[i]) for i, (pc,) in enumerate(names.values())}
        methods(table, fixups, names, slots, attributes)
        first = table + 16
        target = fixups[first][0]
        for changes in ({first: (target + 4, *attributes[0])}, {first: (target, *attributes[1])},
                        {first + 190 * 8: fixups[first]}, {first: (target, 0, 0, 0, 1)}):
            with self.assertRaises(ValueError):
                methods(table, fixups | changes, names, slots, attributes)
        with self.assertRaises(ValueError):
            methods(table, fixups, names | {"method0": [target, 0x50000]}, slots, attributes)

    def test_storage_direct_calls(self):
        from storage_link import call_sites
        calls = [(8, 100, True), (20, 120, True)]
        names = {"init": [100], "publish": [120]}
        order = ("init", "publish")
        self.assertEqual(call_sites(calls, names, order), [8, 20])
        for edges in (calls[:1], calls + [calls[1]], [(8, 100, False), calls[1]], [(24, 100, True), calls[1]]):
            with self.assertRaises(ValueError):
                call_sites(edges, names, order)
        with self.assertRaises(ValueError):
            call_sites(calls, names | {"init": [100, 140]}, order)

    def test_storage_constructor_isolation(self):
        from storage_link import automatic
        first = dict(name="__mod_init_func", va=0x1000, size=8)
        second = first | {"va": 0x3000}
        kernel = Mock(sections=[first, second])
        fixups = {0x1000: (10,), 0x3000: (20,)}
        self.assertEqual(automatic(kernel, fixups, {30, 40}), 2)
        for sections in ([], [second, second], [first, second | {"size": 7}], [first, {"name": "__init_offsets"}]):
            with self.assertRaises(ValueError):
                automatic(Mock(sections=sections), fixups, {30})
        with self.assertRaisesRegex(ValueError, "automatically"):
            automatic(kernel, fixups, {20})
        with self.assertRaises(ValueError):
            automatic(kernel, {0x1000: (10,)}, {30})

    def test_storage_link_record(self):
        data = evidence("kernel-runtime")
        record = data["storage_link"]
        linked = record["linked"]
        inventory = data["storage_import_check"]
        self.assertEqual(record["objects"], inventory["source_comparison"]["report_sha256"])
        self.assertEqual(len(inventory["storage_imports"]), 11)
        self.assertEqual(linked["unique_import_names"], inventory["import_count"])
        self.assertEqual(linked["methods_per_table"], 190)
        self.assertEqual(linked["automatic_initializers"], 101)
        self.assertEqual(linked["bsd_init_offsets"], [0x488, 0x48c])
        self.assertEqual(linked["registration_offsets"], [44, 328, 456, 468, 472, 480, 500])
        self.assertEqual(linked["add_drivers_offset"], 0x1fc)
        self.assertEqual(linked["read_checkpoint_offset"], 0x234)
        self.assertEqual(record["patches"], 104)
        for key in ("native", "manifest", "archive", "status", "objects"):
            self.assertRegex(record[key], r"^[0-9a-f]{64}$")
        self.assertFalse(record["runtime_verified"])

    def test_storage_import_inventory(self):
        import hashlib
        from storage_contract import compare_imports
        attributes = [[1, 0, i, 1] for i in range(190)]
        expected = {"attributes_sha256": hashlib.sha256(json.dumps(attributes).encode()).hexdigest()}
        local = "__ZN20IOBlockStorageDevice4testEv"
        imports = sorted([local, "_present", "_absent", "_ambiguous"])
        probe = dict(base_attributes=attributes, driver_attributes=attributes, driver_imports=imports,
                     driver=[[local, 11], ["_present", 11], ["_override", 11]], overrides=[2])
        labels = {1: ["_present"], 2: ["_ambiguous"], 3: ["_ambiguous"]}
        verified = compare_imports(probe, expected, labels)
        self.assertEqual(verified["unique_kernel_labels"], 1)
        self.assertEqual(verified["local_method_slots"], [0])
        self.assertEqual(verified["other_unconfirmed"], ["_absent", "_ambiguous"])
        forbidden = sorted(imports + ["__ZN20IOBlockStorageDeviceD1Ev"])
        for change in (dict(driver_imports=imports + imports), dict(driver_imports=forbidden),
                       dict(driver_imports=["_present"]), dict(base_attributes=attributes[::-1]),
                       dict(driver_attributes=attributes[:-1])):
            with self.assertRaises(ValueError):
                compare_imports(probe | change, expected, labels)

    def test_probe_profile(self):
        from storage_abi import COMPONENT, stage
        original = (ROOT / "board.toml").read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            probe = Path(tmp) / "probe"
            stage(probe)
            board = tomllib.loads((probe / "board.toml").read_text("utf8"))
            self.assertEqual(board["components"]["include"].pop(), COMPONENT)
            self.assertEqual(board["kernel"]["archives"].pop(), "component:" + COMPONENT)
            self.assertEqual(board, tomllib.loads(original.decode()))
            self.assertEqual((ROOT / "board.toml").read_bytes(), original)

    def test_storage_relocations(self):
        from storage_abi import object_info
        # One vtable address point and two external 8-byte method relocations.
        data = bytearray(400)
        struct.pack_into("<6I", data, 0, 0xfeedfacf, 0x100000c, 2, 1, 3, 200)
        struct.pack_into("<II", data, 32, 0x19, 152)
        struct.pack_into("<I", data, 96, 1)
        struct.pack_into("<QQ4I", data, 136, 0x80, 32, 232, 3, 264, 2)
        struct.pack_into("<6I", data, 184, 2, 24, 280, 3, 328, 72)
        struct.pack_into("<6I", data, 208, 0x32, 24, 2, 27 << 16, 0, 0)
        struct.pack_into("<4I", data, 264, 24, 0xbe000002, 16, 0x0e000001)
        for i, (ix, name) in enumerate(((1, b"__ZTV4Disk"), (16, b"first"), (32, b"second"))):
            struct.pack_into("<IBBHQ", data, 280 + i * 16, ix, 15 if not i else 1, 1 if not i else 0, 0, 0 if i else 0x80)
            data[328 + ix:328 + ix + len(name)] = name
        struct.pack_into("<Q", data, 256, 0x8003123400000000)
        rows, metadata, imports = object_info(data, "Disk")
        self.assertEqual(rows, [("first", 0), ("second", 11)])
        self.assertEqual(metadata, [(0, None, None, None), (1, 1, 0x1234, 1)])
        self.assertEqual(imports, ["first", "second"])
        for offset, value in ((8, 0), (220, 17 << 16), (268, 0xbe000003), (272, 24),
                              (248, 1), (256, 4), (260, 0x80080000), (260, 0)):
            invalid = data.copy()
            struct.pack_into("<I", invalid, offset, value)
            with self.assertRaises(ValueError):
                object_info(invalid, "Disk")

    def test_storage_overrides(self):
        from storage_abi import compare, PURE
        base = [("___cxa_pure_virtual" if i in PURE else "__ZN9IOService4testEv", 11) for i in range(190)]
        driver = [("__ZN17NativeVirtioBlock4testEv", 11) if i in PURE or i == 5 else base[i] for i in range(190)]
        names = {"__ZN9IOService4testEv": "IOService::test()",
                 "__ZN17NativeVirtioBlock4testEv": "NativeVirtioBlock::test()"}
        self.assertEqual(compare(base, driver, lambda _: names), [5, *PURE])
        for index, change in ((5, (driver[5][0], 0)), (PURE[0], base[PURE[0]])):
            invalid = driver.copy()
            invalid[index] = change
            with self.assertRaises(ValueError):
                compare(base, invalid, lambda _: names)
        names["__ZN17NativeVirtioBlock4testEv"] = "NativeVirtioBlock::test(int)"
        with self.assertRaises(ValueError):
            compare(base, driver, lambda _: names)

    def test_storage_object_evidence(self):
        from storage_contract import PURE
        data = evidence("kernel-runtime")
        obj, contract = data["storage_objects"], data["storage_contract"]
        self.assertEqual(obj["page"], 4096)
        self.assertEqual(obj["relocation_kind"], 11)
        self.assertFalse(obj["linked"] or obj["runtime_verified"])
        self.assertEqual(obj["inherited_and_pure_sha256"], contract["methods_sha256"])
        self.assertEqual(obj["upstream"], data["rebuild_4k"]["candidate"]["upstream"])
        self.assertNotEqual(obj["native"], data["rebuild_4k"]["candidate"]["native"])
        self.assertEqual(len(obj["local_declarations"]), len(contract["local_slots"]))
        self.assertTrue(all("20IOBlockStorageDevice" in name for name in obj["local_declarations"]))
        self.assertEqual(len(set(obj["overrides"])), 25)
        self.assertTrue(set(PURE) <= set(obj["overrides"]))

    def test_d93ap_storage_imports(self):
        data = evidence("kernel-runtime")
        report = data["storage_import_check"]
        compiled = report["source_comparison"]
        for key in ("base_source", "driver_source", "source", "upstream", "overrides", "local_declarations"):
            self.assertEqual(compiled[key], data["storage_objects"][key])
        self.assertFalse(compiled["linked"] or compiled["runtime_verified"])
        self.assertEqual(report["attributes_sha256"], data["storage_contract"]["attributes_sha256"])
        self.assertEqual(report["import_count"], 202)
        self.assertEqual(report["unique_kernel_labels"], 191)
        self.assertFalse(report["other_unconfirmed"])
        slots = dict(zip(data["storage_contract"]["local_slots"], compiled["local_declarations"], strict=True))
        self.assertEqual(set(report["storage_imports"]), {
            "__ZN20IOBlockStorageDeviceC2EPK11OSMetaClass", "__ZN20IOBlockStorageDeviceD2Ev",
            "__ZN20IOBlockStorageDevice10gMetaClassE", "__ZTV20IOBlockStorageDevice",
            *(slots[i] for i in report["local_method_slots"])})
        self.assertEqual(report["local_method_slots"], [21, 33, 44, 185, 186, 187, 189])

    def test_compare_source_contract(self):
        import hashlib
        from storage_contract import compare_source, PURE
        contract = evidence("kernel-runtime")["storage_contract"]
        local = contract["local_slots"]
        names = ["___cxa_pure_virtual" if i in PURE else None if i in local else "parent" for i in range(190)]
        test = contract | {"methods_sha256": hashlib.sha256(json.dumps(names).encode()).hexdigest()}
        base = [(n or "__ZN20IOBlockStorageDevice4testEv", 11) for n in names]
        driver = [("__ZN17NativeVirtioBlock4testEv", 11) if i in PURE else b for i, b in enumerate(base)]
        report = evidence("kernel-runtime")["storage_objects"] | dict(base=base, driver=driver, overrides=PURE)
        self.assertEqual(compare_source(report, test)["overrides"], PURE)
        for delta in (dict(linked=True), dict(runtime_verified=True), dict(page=16384), dict(overrides=[]),
                      dict(base=base[:-1]), dict(driver=[(base[0][0], 0)] + driver[1:])):
            with self.assertRaises(ValueError):
                compare_source(report | delta, test)
        for i in (0, 9, PURE[0]):
            wrong, concrete = base.copy(), driver.copy()
            wrong[i] = ("different", 11)
            if i not in PURE:
                concrete[i] = wrong[i]
            with self.assertRaises(ValueError):
                compare_source(report | dict(base=wrong, driver=concrete), test)


class TimerTimelineTests(unittest.TestCase):
    def test_interleaved_headers_and_first_stop(self):
        from timer_timeline import ORDER, WRITE, parse

        def header(cpu, pc):
            return f"Trace {cpu}: 123 [0/{pc:x}/0/0]\n"

        def dump(pc):
            fields = [f"{name}={pc if name == 'PC' else 0:016x}" for name in ORDER]
            return " " + "\n".join(" ".join(fields[i:i+3]) for i in range(0, 33, 3)) + "\nPSTATE=0 EL1t\n"

        addresses = {4: WRITE, 8: "_panic", 12: "_unixnu_fileset_unmapped"}
        leading = header(0, 4) + header(1, 4) + dump(4)*2
        stop = header(0, 8) + dump(8)
        events, values, overlaps = parse(leading + stop + header(1, 4), addresses)
        self.assertEqual(events, [(0, WRITE), (1, WRITE), (0, "_panic")])
        self.assertEqual(values[2]["PC"], 8)
        self.assertEqual(overlaps, [(0, 1)])
        block = header(0, 4) + dump(4)
        marker = "Stopped execution of TB chain before 123 [0000000000000004] \n"
        counts = [0, 0]
        labels = addresses | {4: "after_msr"}
        valid = block + marker + block + stop
        self.assertEqual(len(parse(valid, labels, retries=counts)[0]), 2)
        self.assertEqual(counts, [1, 0])
        for wrong in (block + marker + stop, valid.replace("before 123", "before 456"),
                      block + marker + block.replace("EL1t", "EL1h") + stop):
            with self.assertRaises(ValueError):
                parse(wrong, labels, retries=[0, 0])
        for text in (leading, stop.replace(" EL1", " EL0"), stop.replace("X30", "X29"),
                     header(2, 8) + dump(8), header(0, 4) + stop, header(0, 12) + dump(12) + stop,
                     header(0, 16) + dump(16), header(0, 8) + dump(4), header(0, 8) + stop):
            with self.assertRaises(ValueError):
                parse(text, addresses)

    def test_virtual_timer_path(self):
        from timer_timeline import WRITE, WRITE_PATH, write_proof, write_sites
        image = Mock()
        fields = {(28, 8): (0xf9404110, 0xb4000110),
                  (64, 16): (0x2a0003e8, 0xd51be308, 0xa8c17bfd, 0xd65f0fff), (128, 4): (0xaa1303e0,)}
        image.read.side_effect = lambda a, size: struct.pack(f"<{size//4}I", *fields[a, size])
        self.assertEqual(write_sites(image, 0, 128), {36: "callback", 64: "direct", 72: "after_msr", 128: "resume"})
        fields[64, 16] = (0x2a0003e8, 0xd503201f, 0xa8c17bfd, 0xd65f0fff)
        with self.assertRaises(ValueError):
            write_sites(image, 0, 128)

        events, regs = [], {}
        for cpu in (0, 1, 0, 1):
            for symbol in (WRITE, *WRITE_PATH):
                regs[len(events)] = dict(X20=cpu+1, X16=0, X00=10, X08=cpu+1 if symbol == "direct" else 10,
                                         SP=48 if symbol in ("direct", "after_msr") else 64)
                events.append((cpu, symbol))
        self.assertEqual(write_proof(events, regs, [], 0, 8)["windows"], [[1, 1], [1, 1]])
        for i, change in [(1, dict(X16=1)), (2, dict(X08=12)), (3, dict(X20=2)), (3, dict(SP=60))]:
            with self.assertRaises(ValueError):
                write_proof(events, regs | {i: regs[i] | change}, [], 0, 8)
        terminal = events[:-1] + [(0, "_panic")]
        self.assertEqual(write_proof(terminal, regs, [], 0, 8)["pending_return"], [0, 1])
        with self.assertRaises(ValueError):
            write_proof(events[:-1] + [(1, "_panic")], regs, [], 0, 8)
        for bad in (events[:-1], events + [(1, "callback")], [events[0], events[2], events[1], *events[3:]]):
            with self.assertRaises(ValueError):
                write_proof(bad, regs, [], 0, 8)

    def test_timer_capture_settings(self):
        from timer_timeline import BACKEND_FLAGS, check_backend_flags
        check_backend_flags({}, True, False)
        check_backend_flags({"backend_flags": BACKEND_FLAGS}, True, True)
        check_backend_flags({"backend_flags": []}, False, True)
        for params, backend, capturing in (({}, True, True), ({"backend_flags": []}, True, False),
                                           ({"backend_flags": BACKEND_FLAGS}, False, False),
                                           ({"backend_flags": BACKEND_FLAGS[:2]}, True, True)):
            with self.assertRaises(ValueError):
                check_backend_flags(params, backend, capturing)

    def test_gic_backend_boundaries(self):
        from timer_timeline import backend_trace, TIMER, WRITE
        labels = {4: WRITE, 8: TIMER, 12: "_panic"}

        def edge(cpu, level):
            return f"gicv3_redist_set_irq GICv3 redistributor 0x{cpu} interrupt 27 level changed to {level}"

        entries = [edge(1, 1), "Trace 0: 1 [0/4/0/0]", "arm_gt_tval_write gt_tval_write: timer 1 value 0xa",
                   edge(0, 1), edge(0, 0), edge(0, 1), "Trace 0: 2 [0/8/0/0]", edge(0, 0),
                   edge(1, 1), edge(1, 0), "Trace 0: 3 [0/c/0/0]", edge(0, 1)]
        raw = "\n".join(entries)
        text, values, lanes = backend_trace(raw, labels)
        self.assertEqual(values, {10: 1})
        self.assertEqual(len(text.splitlines()), 3)
        self.assertEqual((lanes[0]["early_pulses"], lanes[0]["handled"], lanes[1]["no_handler"]), (1, 1, 1))
        for bad in (raw.replace("timer 1", "timer 0"), raw.replace(edge(0, 0), edge(0, 1)),
                    raw.replace(edge(1, 0), ""), raw.replace("interrupt 27", "interrupt 28")):
            with self.assertRaises(ValueError):
                backend_trace(bad, labels)

    def test_virtual_timer_records(self):
        from scheduler_trace import TIMER, check_windows
        data = evidence("kernel-runtime")
        rows = data["timer_writes"]
        self.assertEqual([r["page"] for r in rows], [4096, 16384]*2)
        self.assertEqual(len({r["trace"] for r in rows}), 4)
        for i, row in enumerate(rows):
            source = data["timer_timeline"][i % 2]
            for key in ("page", "kernel", "adt", "failure"):
                self.assertEqual(row[key], source[key])
            check_windows(row["windows"])
            self.assertIsNone(row["window_rejection"])
            self.assertFalse(row["qualified"])
            self.assertNotEqual(row["trace"], source["trace"])
            proof = row["writes"]
            self.assertEqual(proof["windows"], [[t["requests"] for t in group] for group in row["timing"]])
            self.assertEqual(proof["callback_hits"], 0)
            self.assertEqual(proof["pending_return"], [0, int(i == 2)])
            count = sum(proof["before_first_irq"]) + sum(map(sum, proof["windows"]))
            self.assertEqual(count, (1172, 1162, 1168, 1157)[i])
            if i < 2:
                self.assertNotIn("backend", row)
                self.assertEqual(row["timing"][0][0]["due_without_irq"], 1)
                continue
            self.assertEqual(row["backend"]["tval_writes"], count)
            for cpu, lane in enumerate(row["backend"]["ppi27"]):
                self.assertEqual(lane["early_pulses"], ([32, 0], [31, 0])[i-2][cpu])
                self.assertEqual(lane["rises"], lane["handled"] + lane["early_pulses"])
                self.assertEqual(lane["handled"], sum(w[TIMER][cpu] for w in row["windows"]))
                self.assertEqual((lane["no_handler"], lane["multiple"], lane["handler_while_low"]), (0, 0, 0))

    def test_cpu_assignment(self):
        from timer_timeline import WRITE, assign_decrementers
        events = [(0, WRITE), (1, WRITE)] * 3
        frames = {i: {"X20": p} for i, p in enumerate((11, 22, 11, 22, 22, 11))}
        ordered, touched, info = assign_decrementers(events, frames, [(4, 5)])
        self.assertEqual(info, dict(isolated=[2, 2], concurrent=1, reordered=1))
        self.assertEqual(touched, {4, 5})
        self.assertEqual([ordered[i]["X20"] for i in range(6)], [11, 22]*3)
        for idx, ptr in ((0, 0), (2, 22), (4, 11), (5, 99)):
            with self.assertRaises(ValueError):
                assign_decrementers(events, frames | {idx: {"X20": ptr}}, [(4, 5)])

    def test_deadline_boundaries(self):
        from timer_timeline import WRITE, TIMER, deadlines
        events = [(1, WRITE), (0, TIMER), (1, WRITE), (1, TIMER), (1, WRITE), (1, WRITE), (1, TIMER), (1, WRITE)]
        regs = {i: {"X00": 10, "X08": target} for i, target in ((0, 20), (2, 25), (4, 35), (5, 46), (7, 48))}
        self.assertEqual(deadlines(events, regs, {2}, 1, 0, 8), dict(requests=5, earlier=2, due=2,
                         concurrent_pairs=2, earlier_with_irq=1, due_without_irq=1))
        self.assertEqual(deadlines(events, regs, set(), 1, 4, 6)["due"], 1)
        for delay, target in ((0, 15), (11, 10), (10, 19), (0x80000000, 0x80000001)):
            with self.assertRaises(ValueError):
                deadlines(events, regs | {2: {"X00": delay, "X08": target}}, set(), 1, 0, 8)

    def test_timeline_records(self):
        from scheduler_trace import TIMER, check_windows
        data = evidence("kernel-runtime")
        runs = data["timer_timeline"]
        self.assertEqual([row["page"] for row in runs], [4096, 16384])
        for row, original in zip(runs, data["no_disk_stop"]):
            for key in ("page", "kernel", "adt", "failure"):
                self.assertEqual(row[key], original[key])
            self.assertFalse(row["qualified"])
            self.assertLess(row["root_index"], row["first_stop"])
            self.assertLess(row["first_timer"], row["midpoint"])
            self.assertLess(row["midpoint"], row["first_stop"])
            self.assertRegex(row["trace"], r"^[a-f0-9]{64}$")
            self.assertGreater(min(row["assignment"]["isolated"]), 0)
            self.assertEqual(len(row["timing"]), 2)
            for group in row["timing"]:
                self.assertEqual(len(group), 2)
                for cpu in group:
                    self.assertEqual(cpu["requests"] - 1, cpu["earlier"] + cpu["due"])
                    self.assertEqual((cpu["earlier_with_irq"], cpu["due_without_irq"]), (0, 0))
        check_windows(runs[0]["windows"])
        self.assertIsNone(runs[0]["window_rejection"])
        with self.assertRaisesRegex(ValueError, TIMER):
            check_windows(runs[1]["windows"])
        self.assertIn(TIMER, runs[1]["window_rejection"])
        self.assertEqual(runs[1]["windows"][1][TIMER], [7, 0])
        self.assertEqual(runs[1]["timing"][1][1]["earlier"], 206)
        self.assertEqual(runs[1]["assignment"]["reordered"], 1)


class SystemServiceTests(unittest.TestCase):
    def test_dual_volume_service_record(self):
        data, previous = evidence("system-services"), evidence("image4-comparison")
        self.assertEqual((data["upstream"], data["page"]), (previous["upstream"], 16384))
        self.assertEqual(data["adt_differences"], ["/chosen/random-seed"])
        self.assertEqual(set(data["disks"]), {"OS", "SystemOS"})
        self.assertEqual(data["cases"].keys(), previous["cases"].keys())
        reports = set()
        for label, case in data["cases"].items():
            root = label == "apple_image4"
            self.assertEqual(case["kernel"], previous["cases"][label]["kernel"])
            self.assertTrue(case["client"]["started"])
            trace = case["trace"]
            self.assertTrue(trace["same_dictionary"] and trace["returned_native_aes"])
            self.assertTrue({"legacy_register", "v2_register", "native_start", "client_start", "dictionary",
                             "wait", "service", "root_lookup"} <= set(trace["first_hits"]))
            self.assertEqual("mountroot" in trace["first_hits"], root)
            self.assertNotIn("load_init", trace["first_hits"])
            self.assertEqual(case["panic"], dict(file="bsd_init.c", line=1107) if root else
                             dict(file="IOKit.cpp", line=45, status=7, console_agrees=True))
            for name in ("baseline", "trace", "client"):
                report = case[name]["report"]
                self.assertRegex(report, r"^[0-9a-f]{64}$")
                reports.add(report)
                if name == "client":
                    continue
                hit = case[name]
                self.assertEqual(hit["os_mounted"], root)
                self.assertEqual(hit["apple_root_errno"], 80 if root else None)
                self.assertFalse(hit["ignition_handler_entered"])
                self.assertIsNone(hit["ignition_blob_errno"])
                self.assertEqual((hit["read_failures"], hit["integrity_failures"]), (0, 0))
        self.assertEqual(len(reports), 6)

    def test_panic_stack_and_console(self):
        from system_services import MAGAZINE, ROOT as ROOT_PANIC, panic_site
        for fmt, source, line, index in [(MAGAZINE, b"IOKit.cpp\0", 45, 1),
                                         (ROOT_PANIC, b"bsd_init.c\0", 1107, 0)]:
            image = Mock()
            image.read.side_effect = lambda va, n: {0x100: fmt.encode() + b"\0", 0x200: source}[va][:n]
            stack = (struct.pack("<Q", 7) if index else b"") + struct.pack("<QQ", 0x200, line)
            pointer = dict(address="0x200", bytes=source.hex())
            report = dict(argument_memory={"x0": fmt}, stack_bytes=stack.hex(), sp="0x80", x0="0x100",
                          stack_pointer_memory={str(index): pointer})
            site = panic_site(report, image, None)
            self.assertEqual((site["file"], site["line"]), (source[:-1].decode(), line))
            if index:
                self.assertIsNone(site["console_agrees"])
                self.assertEqual(site["status"], 7)
                self.assertTrue(panic_site(report, image, 7)["console_agrees"])
                with self.assertRaisesRegex(ValueError, "conflicting"):
                    panic_site(report, image, 6)
            else:
                self.assertNotIn("status", site)
            for change in [dict(stack_bytes=stack[:-1].hex()), dict(sp="0x88"), dict(x0="0x200"),
                           dict(stack_pointer_memory={str(index): pointer | {"address": "0x201"}}),
                           dict(stack_pointer_memory={str(index): pointer | {"bytes": source[:-1].hex()}})]:
                with self.assertRaises(ValueError):
                    panic_site(report | change, image, None)
            self.assertIsNone(panic_site(report | {"argument_memory": {"x0": fmt + "?"}}, image, None))

    def test_first_hits_require_the_same_native_aes_object(self):
        from system_services import first_hits
        keys = ["client_start", "dictionary", "wait", "native_start", "root_lookup", "service"]
        probes = dict(zip(keys, range(1, 7)))
        obj, dictionary = "0xfffffff000001000", "0xfffffff000004000"
        events = [dict(pc=hex(i), x0=v, x1="0xffffffffffffffff", lr="0x80")
                  for i, v in enumerate(["0x30", dictionary, dictionary, obj, "0x0", obj], 1)]
        candidate = range(0x70, 0x90)
        self.assertEqual(first_hits(events, probes, candidate),
                         dict(first_hits=keys, same_dictionary=True, returned_native_aes=True))
        for changed in [events[:-1], events + events[:1], events + [{"pc": "0x70"}],
                        events[:1] + events[2:3] + events[1:2] + events[3:],
                        events[:3] + events[4:] + events[3:4]]:
            with self.assertRaises(ValueError):
                first_hits(changed, probes, candidate)
        for index, change in [(0, dict(lr="0x90")), (1, dict(x0=obj)), (2, dict(x1="0x1")),
                              (3, dict(x0="0xfffffff000001008")), (5, dict(x0="0x0"))]:
            wrong = events.copy()
            wrong[index] = wrong[index] | change
            with self.assertRaises(ValueError):
                first_hits(wrong, probes, candidate)

    def test_service_trace_does_not_finish_an_unrelated_function(self):
        from image4_registration import STATE
        from system_root import capture, TRAP
        names = {"_msgbuf": 0x40, TRAP: 0x50, "_panic": 0x60, STATE: 0x88}
        with tempfile.TemporaryDirectory() as tmp, patch("system_root.run") as run:
            for mode, probes in (("capture", None), ("services", {"site": 0x100})):
                capture("observer", Path(tmp) / mode, Path(tmp), names, 0x70, ("os", "system"), {}, probes=probes)
                args = run.call_args.args
                self.assertEqual("--finish-function" in args, probes is None)
                self.assertEqual("--trace-address" in args, probes is not None)
                self.assertEqual("88:8" in args, probes is not None)


class QemuRootMediaTests(unittest.TestCase):
    def test_system_volume_identity(self):
        from hashlib import sha384
        from types import SimpleNamespace
        from system_volume import component
        # Only a host-side type/identity fixture. No guest or firmware required.
        member = "example.dmg.aea"
        path = "Firmware/" + member + ".root_hash"
        windows = {"OS": dict(member=member, component="OS")}
        sample = b"\x30\x81\xe2\x16\x04IM4P\x16\x04isys".ljust(229, b"\0")

        def row(variant, behavior):
            info = dict(DeviceClass="d93ap", Variant=variant, RestoreBehavior=behavior)
            entry = dict(Info=dict(Path=path, Personalize=True), Digest=sha384(sample).digest())
            return dict(Info=info, ApBoardID="0x0C", ApChipID="0x8140",
                        Manifest=dict(OS=dict(Info=dict(Path=member)), SystemVolume=entry))

        erase = row("Customer Erase Install (IPSW)", "Erase")
        update = row("Customer Upgrade Install (IPSW)", "Update")
        recovery = row("Recovery Customer Install", "Erase")
        archive = SimpleNamespace(zip=Mock(), identity=erase,
                                  manifest={"BuildIdentities": [erase, update, recovery]})
        archive.zip.getinfo.return_value.file_size = len(sample)
        archive.zip.read.return_value = sample

        def read(tag=b"isys"):
            return component(archive, windows, "OS", "SystemVolume", tag)

        self.assertEqual(read()[0], sample)
        archive.zip.read.assert_called_once_with(path)
        with self.assertRaises(ValueError):
            read(b"cssy")
        archive.identity = recovery
        with self.assertRaises(ValueError):
            read()
        archive.identity = erase
        with patch.dict(update["Manifest"]["SystemVolume"], Digest=bytes(48)), self.assertRaises(ValueError):
            read()
        with patch.dict(erase["Manifest"]["OS"]["Info"], Path="wrong"), self.assertRaises(ValueError):
            read()
        archive.zip.read.return_value = sample[:-1] + b"!"
        with self.assertRaises(ValueError):
            read()

    def test_pinned_apfs_volume_map(self):
        import io
        from system_volume import inspect_apfs
        window = dict(blocks=4, uuid="12345678-1234-5678-90AB-123456789ABC")
        nx, omap, root, volume = (bytearray(4096) for _ in range(4))
        struct.pack_into("<Q", nx, 16, 8)
        struct.pack_into("<4sIQ", nx, 32, b"NXSB", 4096, 4)
        struct.pack_into("<Q", nx, 160, 1)
        struct.pack_into("<Q", nx, 184, 1026)
        struct.pack_into("<QQQ", omap, 8, 1, 8, 0x4000000b)
        struct.pack_into("<Q", omap, 48, 2)
        struct.pack_into("<QQIIHHIHH", root, 8, 2, 8, 0x40000002, 11, 7, 0, 1, 0, 448)
        struct.pack_into("<HH", root, 56, 0, 16)
        struct.pack_into("<QQ", root, 504, 1026, 8)
        struct.pack_into("<IIQ", root, 4040, 0, 4096, 3)
        struct.pack_into("<QQQ4s", volume, 8, 1026, 8, 13, b"APSB")
        volume[240:256] = bytes.fromhex(window["uuid"].replace("-", ""))

        def inspect():
            return inspect_apfs(io.BytesIO(nx + omap + root + volume), window)

        self.assertFalse(inspect()["sealed_flag"])
        volume[56], volume[216], volume[1024] = 0x28, 3, 7
        self.assertEqual(inspect(), dict(uuid=window["uuid"], xid=8, incompatible_features="0x28",
                                        sealed_flag=True, snapshots=3, integrity_meta_oid=7))
        for block, offset, wrong in ((root, 4048, 4), (root, 58, 0), (root, 512, 2),
                                     (volume, 16, 1), (volume, 240, 0), (nx, 192, 1)):
            old, block[offset] = block[offset], wrong
            with self.assertRaises(ValueError):
                inspect()
            block[offset] = old

    def test_system_volume_esp_comparison(self):
        from system_root import KERNEL, check_tree
        base = evidence("system-root")["result"]
        pair = evidence("system-volume")
        self.assertEqual((pair["kernel"], pair["upstream"]), (base["esp"][KERNEL], base["upstream"]))
        for name, disk in base["windows"].items():
            self.assertEqual(pair["apfs"][name]["uuid"], disk["uuid"])
        for name, code in (("control", 81), ("system_volume", 2)):
            case = pair["cases"][name]
            boot = case["boot"]
            self.assertEqual(case["forwarded_system_volume"], name == "system_volume")
            self.assertEqual(boot["root_hash_extract_error"], name == "control")
            self.assertEqual(boot["snapshot_lookup_errno"], code)
            self.assertTrue(boot["os_mounted"] and boot["root_auth_panic"])
            self.assertEqual(case["counters"]["_native_owner_root_apple_autherr"], 80)
            self.assertFalse(boot["ignition_handler_entered"])
            self.assertIsNone(case["ignition_blob_errno"])
        # A different blob or a foreign blob on the control ESP fails readback.
        for expected in (None, b"os"):
            tree = {"/device-tree/chosen": {"system-volume-auth-blob": b"other"}}
            with patch("system_root.unpack_adt", return_value=tree), self.assertRaisesRegex(ValueError, "OS root hash"):
                check_tree(Mock(), Mock(), "uuid", expected)

    def test_qemu_virtio_memory_protection(self):
        compiler = os.environ.get("CXX") or shutil.which("c++")
        if not compiler:
            self.skipTest("Set CXX to a C++ compiler or Zig to test the VM adapter")
        command = [compiler]
        if Path(compiler).stem == "zig":
            command.extend(["c++", "-nostdlib++", "-fno-rtti", "-fno-exceptions"])
        header = ROOT / "tools/qemu_root/VirtioVm.h"
        with tempfile.TemporaryDirectory() as tmp:
            for path in ("IOKit/IOService.h", "IOKit/IOLib.h", "vm/vm_kern.h", "vm/vm_map.h",
                         "vm/vm_kern_xnu.h", "mach/mach_vm.h"):
                file = Path(tmp) / path
                file.parent.mkdir(exist_ok=True)
                file.touch()
            source = Path(tmp) / "vm.cpp"
            source.write_text("""
using kern_return_t = int;
using vm_map_t = void *;
using vm_offset_t = unsigned long long;
using vm_prot_t = int;
using boolean_t = int;
constexpr int KERN_INVALID_ARGUMENT = 4, VM_PROT_READ = 1;
static int calls;
static int mach_vm_protect(void *map, vm_offset_t start, vm_offset_t length, int maximum, int prot) {
    ++calls;
    return map == &calls && start == 0x100004000ull && length == 0x28000 && maximum == 1 && prot == 1 ? 17 : 18;
}
#include "VirtioVm.h"
int main() {
    if (vm_map_protect(&calls, 0x100004000ull, 0x10002c000ull, 1, 1) != 17) return 1;
    if (vm_map_protect(&calls, 1, 1, 1, 1) != 4 || vm_map_protect(&calls, 2, 1, 1, 1) != 4) return 2;
    if (vm_map_protect(&calls, 1, 2, 3, 1) != 4 || vm_map_protect(&calls, 1, 2, 1, 0) != 4) return 3;
    return calls != 1;
}
""")
            exe = Path(tmp) / ("vm-test.exe" if os.name == "nt" else "vm-test")
            subprocess.run([*command, "-std=c++17", "-I", tmp, "-I", str(header.parent),
                            str(source), "-o", str(exe)], check=True)
            subprocess.run([str(exe)], check=True)

    def test_real_root_selection(self):
        from system_root import menu
        raw = b'[[entry]]\nargs = "-v"\n'
        data, command = menu(raw, "-v")
        self.assertEqual(command, "-v madrid-qemu-block=1 madrid-qemu-aes=1")
        self.assertEqual(tomllib.loads(data.decode()), {"entry": [dict(args=command)]})
        for opt in ("rd=md0", "rootdev=foo", "boot-uuid=test", "madrid-qemu-block=0", "madrid-qemu-aes=1"):
            args = "-v " + opt
            with self.assertRaises(ValueError):
                menu(raw.replace(b"-v", args.encode()), args)
        with self.assertRaises(ValueError):
            menu(raw + b'initrd = "restore.raw"\n', "-v")

    def test_profile_binds_both_volumes(self):
        from qemu_root.media import check_profile, PROFILE
        board = tomllib.loads(PROFILE.read_text("utf8"))
        record = dict(ipsw=board["ipsw"]["sha256"], windows={})
        for item, count in zip(board["userdata"]["windows"], (2499072, 1470464), strict=True):
            name = item["name"]
            record["windows"][name] = dict(component=item["component"], size=4096 * count, blocks=count,
                                           sha256=board["root"][name.lower() + "_image_sha256"],
                                           uuid=board["root"][name.lower() + "_volume_uuid"])
        check_profile(record)
        windows = record["windows"]
        for key in ("uuid", "sha256", "component", "size", "blocks"):
            wrong = windows["SystemOS"] | {key: windows["OS"][key]}
            with self.assertRaises(ValueError):
                check_profile(record | {"windows": windows | {"SystemOS": wrong}})
        for wrong in ({"OS": windows["OS"]}, dict(reversed(windows.items()))):
            with self.assertRaises(ValueError):
                check_profile(record | {"windows": wrong})

    def test_root_observed_before_image4(self):
        from system_root import boot_state, capture, TRAP
        names = {"_msgbuf": 0x40, TRAP: 0x50, "_panic": 0x60, "_verified_root_policy_count": 0x80}
        with tempfile.TemporaryDirectory() as tmp, patch("system_root.run") as run:
            capture("observer", Path(tmp) / "capture", Path(tmp), names, 0x70, ("os", "system"),
                    {"_verified_root_policy_count": 8})
        options = run.call_args.args
        self.assertIn("80:8", options)
        self.assertEqual(options.count("--read-indirect"), 8)
        self.assertEqual(options.count("--read-memory"), 2)
        log = ("BSD root: disk3s1, major 1\n disk3s1 vol-uuid: ABC block size: 4096\n"
               " disk3s1 mount-complete volume Rave24A446.D93OS, requested by: kernel_task\n"
               "could not retrieve system-volume-auth-blob from device tree")
        report = {"argument_memory": {"x0": "rootvp not authenticated after mounting @%s:%d"}}
        state = boot_state(log, report, "ABC", "panic", 0x70)
        self.assertTrue(state["os_mounted"] and state["auth_blob_missing"] and state["root_auth_panic"])
        self.assertFalse(state["ignition_handler_entered"])
        self.assertFalse(boot_state(log, report, "XYZ", "panic", 0x70)["os_mounted"])
        self.assertFalse(boot_state(log.replace("disk3s1 mount-", "disk2s1 mount-"),
                                    report, "ABC", "panic", 0x70)["os_mounted"])
        errors = (" importing root hash (basesystem ? 0)...\n"
                  " apfs_extract_root_hash_and_manifest failed with error: No such file or directory (2)\n"
                  " disk2s1 failed to find named root snapshot: Need authenticator (81)\n"
                  " disk3s1 failed to find named root snapshot: No such file or directory (2)\n"
                  " disk3s1 Release kext, booting xid: 0\n")
        state = boot_state(errors + log, report, "ABC", "panic", 0x70)
        self.assertEqual((state["snapshot_lookup_errno"], state["boot_xid"]), (2, 0))
        self.assertTrue(state["root_hash_import_attempted"] and state["root_hash_extract_error"])
        self.assertIsNone(boot_state(errors, report, "ABC", "panic", 0x70)["snapshot_lookup_errno"])

    def test_image4_magazine_stop_is_not_a_root_rejection(self):
        from system_root import boot_state
        log = "AppleImage4: magazine[zine]: magazine write failed; may be expected: 30\n"
        status = "Image4: magazine status: 7\n"
        report = {"argument_memory": {"x0": '"Image4: unable to initialize magazine: %u" @%s:%d'}}
        state = boot_state(log + status, report, "ABC", "panic", 0x70)
        self.assertTrue(state["image4_magazine_panic"])
        self.assertEqual(state["image4_magazine_status"], 7)
        self.assertFalse(state["root_auth_panic"] or state["os_mounted"] or state["ignition_handler_entered"])
        for lines in (log, status + status):
            self.assertIsNone(boot_state(lines, report, "ABC", "panic", 0x70)["image4_magazine_status"])
        for stop, capture in (("timeout", report), ("panic", {})):
            other = boot_state(log + status, capture, "ABC", stop, 0x70)
            self.assertFalse(other["image4_magazine_panic"])
            self.assertIsNone(other["image4_magazine_status"])

    def test_distinguish_ignition_return(self):
        from system_root import classify, TRAP
        names, points = {TRAP: 1, "_panic": 2}, dict(oid=3, handler=4)
        report = dict(bounded_timeout_interrupted=False, stop="T05", pc="0x5", x0="0x0",
                      finished_function_entry="0x4", function_return_stack_matched=True, function_return_target="0x5",
                      sp="0x6", function_entry_stack="0x6", function_entry_arguments=["0x3"])
        self.assertEqual(classify(report, names, points), ("returned", 0))
        self.assertEqual(classify(report | {"x0": "0x50"}, names, points), ("returned", 80))
        self.assertEqual(classify(report | {"bounded_timeout_interrupted": True}, names, points), ("timeout", None))
        for pc, label in (("0x1", "unbound"), ("0x2", "panic")):
            self.assertEqual(classify(report | {"pc": pc}, names, points), (label, None))
        for change in ({"function_entry_arguments": ["0x8"]}, {"sp": "0x9"}, {"function_return_stack_matched": False}):
            with self.assertRaises(ValueError):
                classify(report | change, names, points)

    def test_volume_selection(self):
        from qemu_root.media import volume_uuid
        expected = "2E08283A-3723-42E3-A3D3-68C54EFBC1BA"
        volume = dict(APFSVolumeUUID=expected, Roles=["System"])
        root = dict(PhysicalStores=[dict(DeviceIdentifier="disk7s1")], Volumes=[volume, dict(Roles=["Preboot"])])
        other = dict(PhysicalStores=[dict(DeviceIdentifier="disk0")], Volumes=[volume])
        self.assertEqual(volume_uuid({"disk7s1"}, [root, other]), expected)
        for items in ([other], [root, root], [root | {"Volumes": []}]):
            with self.assertRaises(ValueError):
                volume_uuid({"disk7s1"}, items)

    def test_full_policy_offsets(self):
        from qemu_root.media import pack
        import struct
        a, b = b"VROOT01\0" + bytes(568), b"VROOT01\0" + bytes(600)
        data = pack([a, b])
        self.assertEqual(struct.unpack_from("<8s7Q", data), (b"VROOTB01", 1, 2, len(data), 64, len(a),
                                                            64 + len(a), len(b)))
        self.assertEqual(data[64:], a + b)
        for bad in ([a], [a, b[:544]], [a, bytes(576)]):
            with self.assertRaises(ValueError):
                pack(bad)


class Image4ServiceTests(unittest.TestCase):
    def test_image4_v2_identity(self):
        from image4_registration import V2
        from storage_prelink import image4_match
        rule = dict(CFBundleIdentifier=V2, IOClass="Image4", IOMatchCategory="Image4",
                    IONameMatch="defaults", IOPersonalityPublisher=V2,
                    IOProviderClass="IOPlatformDevice", IOUserClientClass="Image4UserClient")
        row = dict(CFBundleIdentifier=V2, IOKitPersonalities={"Image4": rule})
        self.assertEqual(image4_match([row], v2=True),
                         "f8189fc0878bfd12faf85eb4d72b7f1407a91fed14712434b9de490f414322a3")
        with self.assertRaises(ValueError):
            image4_match([row])
        for rows in ([], [row, row], [dict(CFBundleIdentifier=V2)]):
            with self.assertRaises(ValueError):
                image4_match(rows, v2=True)
        rule["IOClass"] = "AppleImage4"
        with self.assertRaises(ValueError):
            image4_match([row], v2=True)

    def test_original_personality(self):
        from image4_registration import LEGACY
        from storage_prelink import image4_match
        rule = dict(CFBundleIdentifier=LEGACY, IOClass="AppleImage4", IOMatchCategory="AppleImage4",
                    IONameMatch="defaults", IOPersonalityPublisher=LEGACY,
                    IOProviderClass="IOPlatformDevice", IOUserClientClass="AppleImage4UserClient")
        row = dict(CFBundleIdentifier=LEGACY, IOKitPersonalities={"AppleImage4": rule})
        self.assertEqual(image4_match([row]), "6bb29543c926eec9671205b51cc40daa9ec6827babdadbb895d50214991eb354")
        for rows in ([], [row, row], [dict(CFBundleIdentifier=LEGACY)]):
            with self.assertRaises(ValueError):
                image4_match(rows)
        rule["IOProviderClass"] = "IOResources"
        with self.assertRaises(ValueError):
            image4_match([row])

    def test_software_provider(self):
        from image4_service import FIELDS, driver_state
        names = {n: 0x1000 + 4*i for i, n in enumerate(FIELDS)}
        state = (6, 0, 1, 1, 1, 0)
        memory = {f"{names[n]:x}:4": v.to_bytes(4, "little").hex() for n, v in zip(FIELDS, state)}
        self.assertEqual(list(driver_state({"memory": memory}, names).values()), list(state))
        for key in memory:
            with self.assertRaises(ValueError):
                driver_state({"memory": memory | {key: "02000000"}}, names)

    def test_service_return(self):
        from image4_service import MATCH, WAIT, returned
        names = {MATCH: 0x100, WAIT: 0x200}
        points = dict(pairs={0x404: 0x410, 0x604: 0x610}, service=0x300, oid=0x700, handler=0x800)
        event = dict(value="IOAESAccelerator", handler="0x100", caller="0x404", argument="0x300")
        report = dict(cstring_events=[event], primary_start_event=dict(pc="0x404"),
                      cstring_log_exhausted=False, bounded_timeout_interrupted=False,
                      function_entry_arguments=["0xfffffff000010000", "0xffffffffffffffff"],
                      finished_function_entry="0x200", function_return_stack_matched=True,
                      pc="0x410", function_return_target="0x410", sp="0x20", function_entry_stack="0x20",
                      x0="0xfffffff001000000")
        self.assertTrue(returned(report, names, points, False)["returned_service"])
        for change in (dict(x0="0x0"), dict(sp="0x28"), dict(cstring_events=[]),
                       dict(bounded_timeout_interrupted=True), dict(cstring_log_exhausted=True),
                       dict(function_entry_arguments=["0x1", "0x0"]), dict(x0="0xffffffffffffffff"),
                       dict(cstring_events=[event | {"caller": "0x604"}]),
                       dict(primary_start_event=dict(pc="0x604")), dict(function_return_stack_matched=False)):
            with self.assertRaises(ValueError):
                returned(report | change, names, points, False)
        query = report | dict(finished_function_entry="0x800", function_entry_arguments=["0x700"], x0="0x2")
        self.assertEqual(returned(query, names, points, True), {"errno": 2})
        with self.assertRaises(ValueError):
            returned(query | dict(function_entry_arguments=["0x708"]), names, points, True)

    def test_original_image4_start_must_return_true_to_iokit(self):
        from image4_service import client_return
        points = dict(clients={0x404: 0x900}, candidate=range(0x500, 0x700))
        report = dict(bounded_timeout_interrupted=False, finished_function_entry="0x900",
                      function_entry_arguments=["0x1000", "0x2000"], function_return_stack_matched=True,
                      pc="0x600", function_return_target="0x600", sp="0x20", function_entry_stack="0x20", x0="0x1")
        self.assertTrue(client_return(report, points, 0x404)["started"])
        for change in (dict(x0="0x0"), dict(x0="0x2"), dict(sp="0x28"),
                       dict(finished_function_entry="0x904"), dict(bounded_timeout_interrupted=True),
                       dict(pc="0x700", function_return_target="0x700"),
                       dict(function_entry_arguments=["0x2000", "0x2000"])):
            with self.assertRaises(ValueError):
                client_return(report | change, points, 0x404)

    def test_ignition_sleep_is_not_a_response(self):
        from image4_service import sleep_return
        points = dict(handler=0x400, sleep=0x500, oid=0x300)
        events = [dict(pc="0x400", x0="0x300"), dict(pc="0x500", x0="0x1")]
        report = dict(pc="0x504", trace_events=events, bounded_timeout_interrupted=False)
        self.assertEqual(sleep_return(report, points), dict(handler="0x400", sleep_ms=1))
        for change in (dict(bounded_timeout_interrupted=True), dict(pc="0x500"),
                       dict(trace_events=events[::-1]), dict(trace_events=events[:1]),
                       dict(trace_events=[events[0] | {"x0": "0x308"}, events[1]]),
                       dict(trace_events=[events[0], events[1] | {"x0": "0"}])):
            with self.assertRaises(ValueError):
                sleep_return(report | change, points)

    def test_restore_option(self):
        from restore_root import arguments
        self.assertEqual(arguments("-v", False), "-v rd=md0")
        self.assertEqual(arguments("-v", True), "-v rd=md0 madrid-qemu-aes=1")
        with self.assertRaises(ValueError):
            arguments("-v madrid-qemu-aes=0", True)


class RestoreRootTests(unittest.TestCase):
    def test_restore_menu_preserves_both_variants(self):
        from official_boot import CONFIG
        from restore_root import INITRD, menu
        for suffix in ("", " use_contiguous_hint=0"):
            command = "serial=3 madrid-log-args=1" + suffix
            data = CONFIG
            original = tomllib.loads(data)["entry"][0]["args"]
            data = data.replace(original, command)
            entry, = tomllib.loads(menu(data.encode(), command).decode())["entry"]
            self.assertEqual((entry["args"], entry["initrd"]), (command + " rd=md0", INITRD))
            for extra in (" rd=disk0", " rootdev=md1", " boot-uuid=other"):
                with self.assertRaises(ValueError):
                    menu(data.replace(command, command + extra).encode(), command + extra)
            with self.assertRaises(ValueError):
                menu(menu(data.encode(), command), command + " rd=md0")

    def test_restore_bounds_and_wrong_payload(self):
        from restore_root import layout, unpack
        image = Mock(base=0x4000, segments=[{"va": 0x4000, "size": 0x4001}])
        self.assertEqual(layout(image, 11032), (0xc000, 0x14000))
        with self.assertRaises(ValueError):
            layout(image, 1 << 30)
        with self.assertRaises(ValueError):
            unpack(Path(__file__))

    def test_restore_requires_mounted_container(self):
        from restore_root import mounted
        log = ("Added memory device md0/rmd0 (03000000/11000000) at FFFFFFF00C964000 for 000000000E800000\n"
               "BSD root: md0, major 3, minor 0\nmd0 device_handle block size 512 block count 475136 features 0\n"
               "md0s1 mounting volume ramdisk, requested by: kernel_task\n"
               "md0s1 vol-uuid: A21BAD53-1478-4E76-8EB4-19970D00EE06 block size: 4096 block count: 59392 (unencrypted)\n"
               "md0s1 mount-complete volume ramdisk, requested by: kernel_task")
        mounted(log, 0xfffffff00c964000, 3 << 24)
        for field in ("03000000", "C964000", "E800000", "major 3", "475136", "A21BAD53", "59392", "mount-complete"):
            with self.assertRaises(ValueError):
                mounted(log.replace(field, "other"), 0xfffffff00c964000, 3 << 24)
        with self.assertRaises(ValueError):
            mounted("cannot mount root\n" + log, 0xfffffff00c964000, 3 << 24)

    def test_restore_requires_four_user_steps(self):
        from restore_root import ENTRY, user_entry
        steps = [dict(pc=hex(0x10000 + 4 * i), pstate="0x1000", bytes=bytes(range(4*i, 4*i+16)).hex())
                 for i in range(5)]
        entry = dict(observed=True, argument=1, kernel_entry="0x1234", user_entry=steps[0]["pc"],
                     entry_bytes=steps[0]["bytes"], pstate="0x1000", steps=steps[1:])
        report = dict(followed_user_entry=entry, pc=steps[-1]["pc"])
        self.assertEqual(user_entry(report, {ENTRY: 0x1234})["steps"], 4)
        for change in (dict(pstate="0x1005"), dict(pc="0x10008"), dict(bytes="00"*16)):
            invalid = entry | {"steps": [steps[1] | change, *steps[2:]]}
            with self.assertRaises(ValueError):
                user_entry(report | {"followed_user_entry": invalid}, {ENTRY: 0x1234})


class RootStopTests(unittest.TestCase):
    def test_no_disk_contract(self):
        from root_stop import TRACE, calls, media_check
        ok = dict(boot_path="uefi-unixnu-darwinboot", qemu_accelerator="tcg",
                  qemu_cpu_model="cortex-a710", qemu_memory_mib=1024,
                  bounded_timeout_interrupted=False, skipped_target_hits=0, stop="T05thread:01;")
        media_check(ok)
        for change in (dict(virtio_block_input={}), dict(virtio_extra_block_input={}),
                       dict(qemu_memory_mib=512), dict(qemu_cpu_model="max"),
                       dict(boot_path="fixture"), dict(qemu_accelerator="hvf"), dict(skipped_target_hits=1),
                       dict(bounded_timeout_interrupted=True), dict(stop="S05")):
            with self.assertRaises(ValueError):
                media_check(ok | change)
        names = {symbol: 4*i for i, symbol in enumerate(TRACE)}
        events = [dict(pc=hex(names[symbol]), elapsed_seconds=names[symbol]) for symbol in TRACE]
        self.assertEqual(calls(events, names), list(TRACE))
        self.assertEqual(calls(events[:-1], names), list(TRACE[:-1]))
        for wrong in (events[1:], events[::-1], events + events[:1], events + [dict(pc="0x100000", elapsed_seconds=50)]):
            with self.assertRaises(ValueError):
                calls(wrong, names)

    def test_terminal_timer_counts(self):
        from root_stop import FIELDS, counters
        names = {name: 8*i for i, name in enumerate(FIELDS)}

        def sample(**changes):
            values = dict.fromkeys(FIELDS, 0) | dict(_armcpu_timer_interrupts=22, _armcpu_irq_id=1023,
                _armcpu_irq_drain_most=1, _armcpu_gic_ready=1, _armcpu_registered=1, _processor_avail_count=2,
                _armcpu_core_timer=18 + (4 << 32), _sched_tick=483) | changes
            return {f"{names[k]:x}:{n:x}": values[k].to_bytes(n, "little").hex() for k, n in FIELDS.items()}

        self.assertEqual(counters(sample(), names)[1], [18, 4])
        for change in (dict(_armcpu_irq_id=27), dict(_armcpu_irq_phase=2), dict(_armcpu_core_timer=22),
                       dict(_armcpu_timer_interrupts=21), dict(_processor_avail_count=1), dict(_sched_tick=1)):
            with self.assertRaises(ValueError):
                counters(sample(**change), names)
        with self.assertRaises(ValueError):
            counters(sample() | {"0:8": "ff"}, names)

    def test_no_disk_record(self):
        from root_stop import TRACE
        data = evidence("kernel-runtime")
        controls = data["no_disk_stop"]
        self.assertEqual([r["page"] for r in controls], [4096, 16384])
        self.assertEqual(len({r["observer_sha256"] for r in controls}), 1)
        for control, key in zip(controls, ("source_storage", "source_storage16")):
            self.assertEqual(control["kernel"], data[key]["collection"])
            failure = control["failure"]
            self.assertEqual(failure["kernel"], control["kernel"])
            self.assertEqual(failure["caller"], "_IOFindBSDRoot.cold.6")
            self.assertEqual(failure["reason"], "Failed to mount root device")
            self.assertEqual(control["counters"]["_armcpu_timer_interrupts"], sum(control["timer_counts"]))
            self.assertGreater(min(control["timer_counts"]), 0)
            self.assertEqual(control["counters"]["_armcpu_irq_phase"], 0)
            self.assertLessEqual(set(TRACE[:-1]), set(control["events"]))
            self.assertEqual(control["root_wait"]["content"], "Apple_HFS")
            self.assertGreaterEqual(control["root_wait"]["waited_us"], 60_000_000)
            for field in ("report", "uart", "adt", "observer_sha256"):
                self.assertRegex(control[field], r"^[a-f0-9]{64}$")


class StoragePrelinkTests(unittest.TestCase):
    def test_storage_replay_rejects_incomplete_evidence(self):
        from storage_prelink import check_strict, IMAGE4, TRAPS
        expected = {IMAGE4: TRAPS[IMAGE4]}
        report = dict(stubbed={}, stub_symbol=None, loadable=False, runtime_qualified=False, mapping_complete=False,
                      missing=expected, collection_slide="0x0")
        check_strict(report, expected)
        for change in (dict(stubbed=expected), dict(stub_symbol="_report"), dict(loadable=True),
                       dict(runtime_qualified=True), dict(mapping_complete=True), dict(missing={}),
                       dict(collection_slide="0x1000"), dict(missing=expected | {"other": {"0x100": 1}})):
            with self.assertRaises(ValueError):
                check_strict(report | change, expected)

    def test_apfs_smr_alias(self):
        from storage_prelink import verify_clock, SMR
        image = Mock()
        image.read.return_value = struct.pack("<QQ", 2, 2)
        names = {SMR: 0x80, "__vfs_smr": 0x80, "_vfs_smr": 0x100}
        pointers = {0x100: (0x80,)}
        verify_clock(image, names, pointers)
        image.read.assert_called_once_with(0x80, 16)
        for bad in ({SMR: 0x100}, {"__vfs_smr": 0x100}, {"_vfs_smr": 0x80}):
            with self.assertRaises(ValueError):
                verify_clock(image, names | bad, pointers)
        with self.assertRaises(ValueError):
            verify_clock(image, names, {0x100: (0x108,)})
        image.read.return_value = bytes(16)
        with self.assertRaises(ValueError):
            verify_clock(image, names, pointers)

    def test_storage_thread_fields(self):
        from storage_prelink import verify_short
        for name, code, field in [
                ("_thread_tid", [0xd503245f, 0xb4000040, 0xf9427400, 0xd65f03c0], 0xf9427800),
                ("_throttle_lowpri_window", [0xd503245f, 0xd538d088, 0x395cc508, 0x12000100, 0xd65f03c0], 0x395d0508)]:
            peer = code[:2] + [field] + code[3:]
            verify_short(name, code, peer)
            for index in range(len(code)):
                bad = code.copy()
                bad[index] ^= 1
                with self.assertRaises(ValueError):
                    verify_short(name, bad, peer)
            with self.assertRaises(ValueError):
                verify_short(name, code, code)

    def test_storage_reference_binding(self):
        from storage_prelink import reference_binding
        row = dict(name="_cluster_max_io_size", native="0x2000", how="reference-order", addend=0)
        def matched(entry, data=None):
            return reference_binding(dict(functions=entry, data=data or {}), 0x1000, row["name"], 0x2000)

        self.assertFalse(matched({}))
        self.assertTrue(matched({"0x1000": row}))
        for change in (dict(name="_other"), dict(native="0x2010"), dict(how="shape"), dict(addend=8)):
            with self.assertRaises(ValueError):
                matched({"0x1000": row | change})
        with self.assertRaises(ValueError):
            matched({}, {"0x1000": row})

    def test_storage_mapping_delta(self):
        from storage_prelink import APFS, WATCHDOG, IMAGE4, TRAPS, SITES
        data = evidence("kernel-runtime")
        report = data["storage_prelink"]
        self.assertEqual((report["page"], report["kernel"]), (4096, data["partition_control"]["kernel"]))
        self.assertEqual(report["native"], data["storage_link"]["native"])
        self.assertEqual(report["added"], sorted([APFS, WATCHDOG, "com.apple.driver.AppleEffaceableStorage"]))
        self.assertEqual(report["before"], {IMAGE4: 4, APFS: 8, WATCHDOG: 1})
        self.assertEqual(report["remaining"], {IMAGE4: TRAPS[IMAGE4]})
        self.assertFalse(report["mapping_complete"] or report["runtime_verified"])
        for field in ("matcher", "fixture", "release"):
            self.assertRegex(report[field], r"^[a-f0-9]{64}$")
        sites = {(owner, int(off, 16)): name for owner, rows in report["sites"].items() for off, name in rows.items()}
        self.assertEqual(sites, {(o, off): v[0] for (o, _, off), v in SITES.items()})
        self.assertEqual((len(sites), len(set(sites.values()))), (9, 8))

    def test_default_storage_replay(self):
        from storage_prelink import APFS, WATCHDOG, IMAGE4, TRAPS
        data = evidence("kernel-runtime")
        report = data["storage_prelink16"]
        self.assertEqual(report["page"], 16384)
        self.assertEqual(report["native"], data["storage_link16"]["native"])
        self.assertEqual(report["reference_bindings"], ["_cluster_max_io_size"])
        self.assertEqual(report["sites"], data["storage_prelink"]["sites"])
        self.assertEqual(report["before"], {IMAGE4: 4, APFS: 7, WATCHDOG: 1})
        self.assertEqual(report["remaining"], {IMAGE4: TRAPS[IMAGE4]})
        self.assertFalse(report["mapping_complete"] or report["runtime_verified"])

    def test_reject_dropped_personalities(self):
        from storage_prelink import storage_matches, APFS, FAMILY, WATCHDOG, EFFACEABLE
        from storage_partition import APFS_TYPE
        import copy

        def bundle(owner, entries):
            for match in entries.values():
                match.update(CFBundleIdentifier=owner, IOPersonalityPublisher=owner)
            return dict(CFBundleIdentifier=owner, OSBundleRequired="Local-Root", IOKitPersonalities=entries)

        scheme = "AppleAPFSContainerScheme"
        items = {}
        for name, value in ((scheme, APFS_TYPE), ("AppleAPFSContainer", "container"), ("AppleAPFSRecovery", "recovery"),
                            (scheme + "WholeDisk", None)):
            items[name] = dict(IOClass=name if name == "AppleAPFSContainer" else scheme,
                               IOProviderClass="IOMedia", IOMatchCategory="IOStorage",
                               IOPropertyMatch=[{"Content Hint": value} if value else {"Whole": True}])
        for name in ("AppleAPFSMedia", "AppleAPFSVolume"):
            items[name + "BSDClient"] = dict(IOProviderClass=name, IOResourceMatch="IOBSD")
        items[APFS] = dict(IOProviderClass="IOResources", IOResourceMatch="IOBSD")
        rows = [bundle(APFS, items), bundle(FAMILY, {str(i): {} for i in range(5)}),
                bundle(WATCHDOG, {}), bundle(EFFACEABLE, {})]
        self.assertTrue(storage_matches(rows, rows)["whole_disk"])
        for wrong in (rows[:-1], rows + rows[:1], [bundle(APFS, {}), *rows[1:]],
                      [*rows[:2], bundle(WATCHDOG, {"wdt": {}}), rows[-1]]):
            with self.assertRaises(ValueError):
                storage_matches(rows, wrong)
        changed = copy.deepcopy(rows)
        changed[0]["IOKitPersonalities"][scheme + "WholeDisk"]["IOPropertyMatch"] = [{"Whole": 1}]
        with self.assertRaises(ValueError):
            storage_matches(rows, changed)
        with self.assertRaises(ValueError):
            storage_matches(changed, changed)

    def test_apfs_media_evidence(self):
        from storage_prelink import APFS, FAMILY
        from storage_partition import APFS_TYPE, BASIC_DATA, PART_ID
        data = evidence("kernel-runtime")
        rows = data["apfs_type_control"]
        self.assertEqual([row["page"] for row in rows], [4096, 16384])
        self.assertEqual(data["storage_prelink"]["matches"], data["storage_prelink16"]["matches"])
        for record, suffix in zip(rows, ("", "16")):
            link = data["storage_prelink" + suffix]
            previous = data["partition_control" + suffix]
            self.assertEqual(record["kernel"], link["kernel"])
            for key in ("page", "kernel", "esp", "fdt", "boot_args"):
                self.assertEqual(previous[key], record[key])
            self.assertEqual(record["basic_report"], previous["gpt"]["report"])
            self.assertFalse(record["apfs_in_collection"])
            for name, count in ((FAMILY, 5), (APFS, 7)):
                owner = link["matches"]["personalities"][name]
                self.assertEqual(owner["count"], count)
                self.assertRegex(owner["sha256"], r"^[0-9a-f]{64}$")
            hints = link["matches"]["content_hints"]
            self.assertTrue(link["matches"]["whole_disk"])
            self.assertEqual(hints["AppleAPFSContainerScheme"], APFS_TYPE)
            self.assertEqual(len(set(hints.values())), 3)
            self.assertNotIn(BASIC_DATA, hints.values())
            test = record["apfs_type"]
            self.assertEqual((test["reads"], test["failures"]), (7, 0))
            self.assertEqual(test["media"]["disk0s1"], {"BSD Name": "disk0s1", "UUID": PART_ID,
                                                      "Content": APFS_TYPE, "Content Hint": APFS_TYPE})
            self.assertNotEqual(test["disk"], previous["gpt"]["disk"])
            self.assertEqual(test["sector"], previous["gpt"]["sector"])
            self.assertEqual(test["root_wait"]["content"], "Apple_HFS")
            self.assertFalse(test["root_wait"]["boot_uuid"] or test["root_wait"]["root_matching"])
            self.assertGreaterEqual(test["root_wait"]["waited_us"], 60_000_000)
            self.assertEqual(test["failure"]["caller"], "_IOFindBSDRoot.cold.6")
            self.assertEqual(test["failure"]["reason"], "Failed to mount root device")

    def test_failed_default_timer_windows(self):
        from scheduler_trace import check_windows, SCHEDULER, TIMER
        data = evidence("kernel-runtime")
        row = data["scheduler_failure16"]
        self.assertEqual(row["kernel"], data["storage_prelink16"]["kernel"])
        self.assertEqual(row["first_stop"], "_panic")
        self.assertLess(row["root_index"], row["stop_index"])
        self.assertLess(row["stop_index"], row["trace_events"])
        self.assertFalse(row["qualified"])
        self.assertEqual(sum(row["gdb_core_timers"]), 17)
        first, second = row["pre_stop_halves"]
        for key in SCHEDULER:
            self.assertEqual(row["before_stop"][key], [a+b for a, b in zip(first[key], second[key])])
        self.assertEqual(second[TIMER][1], 0)
        with self.assertRaises(ValueError):
            check_windows(row["pre_stop_halves"])

    def test_default_storage_link_record(self):
        data = evidence("kernel-runtime")
        current, old = data["storage_link16"], data["storage_link"]
        self.assertEqual(current["page"], 16384)
        self.assertEqual(current["patches"], 104)
        self.assertEqual(current["objects"], old["objects"])
        self.assertFalse(current["runtime_verified"])
        for field in ("native", "manifest", "archive", "status", "compile_record"):
            self.assertRegex(current[field], r"^[a-f0-9]{64}$")
            self.assertNotEqual(current[field], old.get(field))
        self.assertNotEqual(current["linked"]["data_const_offsets"], old["linked"]["data_const_offsets"])
        for key in ("methods_per_table", "unique_import_names", "automatic_initializers", "bsd_init_offsets",
                    "registration_offsets", "add_drivers_offset", "read_checkpoint_offset"):
            self.assertEqual(current["linked"][key], old["linked"][key])


class StoragePartitionTests(unittest.TestCase):
    def test_apfs_type_only(self):
        import storage_partition as part
        import uuid
        import zlib

        plain = part.test_disk(True)
        typed = part.test_disk(True, part.APFS_TYPE)
        last = part.SECTORS - 1
        self.assertEqual(typed[34*512:(last-32)*512], bytes((last-32-34)*512))
        self.assertEqual(typed[:512], plain[:512])
        for lba, start in ((1, 2), (last, last-32)):
            header = bytearray(typed[lba*512:lba*512+92])
            crc, = struct.unpack_from("<I", header, 16)
            header[16:20] = bytes(4)
            self.assertEqual(zlib.crc32(header), crc)
            block = slice(start*512, (start+32)*512)
            table = typed[block]
            self.assertEqual(table[:16], uuid.UUID(part.APFS_TYPE).bytes_le)
            self.assertEqual(table[16:], plain[block][16:])
            self.assertEqual(struct.unpack_from("<I", header, 88), (zlib.crc32(table),))
        for flag, kind in ((False, part.APFS_TYPE), (True, part.PART_ID)):
            with self.assertRaises(ValueError):
                part.test_disk(flag, kind)

    def test_gpt_layout(self):
        import uuid
        import zlib
        import storage_partition as part
        disk = part.test_disk(True)
        last = len(disk) // 512 - 1
        self.assertEqual((len(disk), disk[450], disk[510:512]), (16 << 20, 0xee, b"\x55\xaa"))
        self.assertEqual(struct.unpack_from("<II", disk, 454), (1, last))
        self.assertFalse(any(disk[2048*512:30720*512]))
        tables = []
        for lba, alternate, start in ((1, last, 2), (last, 1, last - 32)):
            header = bytearray(disk[512*lba:512*lba + 92])
            self.assertEqual(header[:8], b"EFI PART")
            crc, = struct.unpack_from("<I", header, 16)
            header[16:20] = bytes(4)
            self.assertEqual(zlib.crc32(header), crc)
            self.assertEqual(struct.unpack_from("<4Q", header, 24), (lba, alternate, 34, last - 33))
            self.assertEqual(header[56:72], uuid.UUID(part.DISK_ID).bytes_le)
            table = disk[512*start:512*(start + 32)]
            self.assertEqual(struct.unpack_from("<QIII", header, 72), (start, 128, 128, zlib.crc32(table)))
            self.assertEqual(table[:32], uuid.UUID(part.BASIC_DATA).bytes_le + uuid.UUID(part.PART_ID).bytes_le)
            self.assertEqual(struct.unpack_from("<QQ", table, 32), (2048, 30719))
            self.assertFalse(any(table[128:]))
            tables.append(table)
        self.assertEqual(*tables)

    def test_partition_publication(self):
        import storage_partition as part
        def prop(entry, key, value):
            return dict(entry=hex(0xfffffff000000000 + entry), caller="0x1004", key=key, value=value)

        events = [prop(1, "Content", "GUID_partition_scheme"), prop(2, "UUID", part.DISK_ID),
                  prop(3, "UUID", part.PART_ID), prop(3, "Content", part.BASIC_DATA),
                  prop(3, "Content Hint", part.BASIC_DATA), prop(1, "BSD Name", "disk0"),
                  prop(3, "BSD Name", "disk0s1")]
        def inspect(items, exhausted=False):
            report = dict(registry_string_events=items, registry_string_log_exhausted=exhausted)
            return part.publication(report, 0x1000, 0x2000, True)

        self.assertEqual(inspect(events)["disk0s1"]["UUID"], part.PART_ID)
        for i in range(len(events)):
            with self.assertRaises(ValueError):
                inspect(events[:i] + events[i+1:])
        for change in (dict(entry=events[1]["entry"]), dict(caller="0x1000"), dict(value="disk0")):
            with self.assertRaises(ValueError):
                inspect(events[:-1] + [events[-1] | change])
        with self.assertRaises(ValueError):
            inspect(events, exhausted=True)

    def test_root_log(self):
        from storage_partition import root_wait
        args = "-v serial=3"
        prefix = "[    8.532689]: XNU boot arguments: " + args
        request = ('[   10.013511]: Waiting on <dict ID="0"><key>IOProviderClass</key>'
                   '<string ID="1">IOMedia</string><key>Content</key><string ID="2">Apple_HFS</string></dict>')
        retry = "[   70.019445]: Still waiting for root device"
        log = "\n".join((prefix, request, retry))
        media = {"disk0": {"Content": "GUID_partition_scheme"}}
        row = root_wait(log, args, media)
        self.assertEqual((row["provider"], row["content"], row["waited_us"]), ("IOMedia", "Apple_HFS", 60005934))
        for bad in (request + "\n" + retry, prefix + "\n" + request, log.replace("70.", "09."),
                    log.replace("Waiting on", "firmware: Waiting on"), log + "\n" + retry,
                    log.replace("IOMedia", "IOService"), log.replace("Content", "UUID")):
            with self.assertRaises(ValueError):
                root_wait(bad, args, media)
        for bad in ({}, media | {"disk0s1": {"Content": "Apple_HFS"}}):
            with self.assertRaises(ValueError):
                root_wait(log, args, bad)

    def test_gpt_root_lookup(self):
        data = evidence("kernel-runtime")
        row = data["root_lookup_gpt"]
        previous = data["partition_control"]["gpt"]
        for key in ("disk", "sector", "reads", "failures", "media", "failure"):
            self.assertEqual(row[key], previous[key])
        self.assertNotEqual(row["report"], previous["report"])
        event = row["root_wait"]
        self.assertEqual(event["adt"], data["source_storage"]["enabled"]["adt_sha256"])
        self.assertFalse(event["root_matching"] or event["boot_uuid"])
        self.assertEqual((event["provider"], event["content"]), ("IOMedia", "Apple_HFS"))
        self.assertNotIn(event["content"], [r["Content"] for r in row["media"].values()])
        self.assertEqual(event["waited_us"], event["retry_us"] - event["request_us"])
        self.assertGreaterEqual(event["waited_us"], 60_000_000)

    def test_default_partition_record(self):
        data = evidence("kernel-runtime")
        report = data["partition_control16"]
        self.assertEqual(report["page"], 16384)
        self.assertEqual(report["kernel"], data["source_storage16"]["collection"])
        self.assertFalse(report["apfs_in_collection"])
        for label in ("blank", "gpt"):
            row = report[label]
            reference = data["partition_control"][label]
            for key in ("disk", "sector", "media", "reads", "failures"):
                self.assertEqual(row[key], reference[key])
            self.assertEqual(row["failure"]["kernel"], report["kernel"])
            self.assertEqual(row["failure"]["reason"], "Failed to mount root device")
            self.assertEqual(row["instances"]["IOMediaBSDClient"], len(row["media"]))
            self.assertEqual(row["instances"]["IOMedia"], len(row["media"]))
            wait = row["root_wait"]
            self.assertEqual(wait["adt"], report["esp"]["EFI/UniXNU/Payloads/kernel.macho.adt"])
            self.assertEqual((wait["provider"], wait["content"]), ("IOMedia", "Apple_HFS"))
            self.assertFalse(wait["root_matching"] or wait["boot_uuid"])
            self.assertEqual(wait["waited_us"], wait["retry_us"] - wait["request_us"])
            self.assertGreaterEqual(wait["waited_us"], 60_000_000)

    def test_partition_record(self):
        import hashlib
        import storage_partition as part
        data = evidence("kernel-runtime")
        result = data["partition_control"]
        self.assertEqual(result["kernel"], data["source_storage"]["collection"])
        self.assertEqual(result["esp"][part.KERNEL], result["kernel"])
        self.assertEqual(result["esp"][part.CONFIG], data["source_storage"]["enabled"]["menu_sha256"])
        self.assertEqual(result["page"], 4096)
        self.assertFalse(result["apfs_in_collection"])
        for key, reads in (("blank", 5), ("gpt", 7)):
            row = result[key]
            disk = part.test_disk(key == "gpt")
            self.assertEqual(row["disk"], hashlib.sha256(disk).hexdigest())
            self.assertEqual(row["sector"], hashlib.sha256(disk[:512]).hexdigest())
            self.assertEqual((row["reads"], row["failures"]), (reads, 0))
            self.assertEqual(row["failure"]["reason"], "Failed to mount root device")
            self.assertEqual(row["failure"]["kernel"], result["kernel"])
            self.assertEqual(row["failure"]["caller"], "_IOFindBSDRoot.cold.6")
            self.assertEqual(row["instances"]["IOMedia"], len(row["media"]))
            self.assertEqual(row["instances"]["IOMediaBSDClient"], len(row["media"]))
            self.assertEqual(sorted(row["media"]), ["disk0", "disk0s1"] if key == "gpt" else ["disk0"])
            for field in ("report", "uart"):
                self.assertRegex(row[field], r"^[0-9a-f]{64}$")
        self.assertEqual(result["gpt"]["media"]["disk0s1"]["UUID"], part.PART_ID)
        self.assertEqual(result["gpt"]["media"]["disk0s1"]["Content"], part.BASIC_DATA)


class StorageReadTests(unittest.TestCase):
    def test_source_menu(self):
        from storage_read import CONFIG, configure
        with tempfile.TemporaryDirectory() as tmp:
            esp = Path(tmp)
            menu = esp / CONFIG
            menu.parent.mkdir(parents=True)
            original = b'[[entry]]\nargs = "-v smp=1"\n'
            menu.write_bytes(original)
            self.assertEqual(configure(esp, "-v smp=1", False), "-v smp=1")
            self.assertEqual(menu.read_bytes(), original)
            args = configure(esp, "-v smp=1", True)
            self.assertEqual(args, "-v smp=1 madrid-qemu-block=1")
            self.assertEqual(menu.read_bytes(), original.replace(b"-v smp=1", args.encode()))
            with self.assertRaises(ValueError):
                configure(esp, args, True)

    @staticmethod
    def observations(enabled):
        import hashlib
        import storage_read as sr
        control = "-v" + (" madrid-qemu-block=1" if enabled else "")
        stops = ("prelaunch", "entry", "_arm_init", *(sr.STAGES if enabled else (sr.START,)),
                 sr.ROOT, "_panic")
        raw, counts = {}, []
        for index, label in enumerate(stops):
            ready = enabled and index >= stops.index(sr.READ)
            state = dict.fromkeys(sr.FIELDS, 0)
            state[sr.DIGEST] = "00" * 32
            if ready:
                state.update({sr.READY: 1, sr.PHASE: 6, sr.REQUESTS: 1, sr.CAPACITY: sr.SECTORS,
                              sr.ADDRESS: 0xa003e00, sr.DIGEST: hashlib.sha256(bytes(512)).hexdigest()})
            counts.append(0 if not index else 22 + int(ready))
            disk = dict(device_id=2, version=2, sectors=sr.SECTORS, status=15 if ready else 0, address="0xa003e00")
            raw[label] = dict(driver=state, x0="0x20", x1="0x0", x2="0x200", mmio={sr.SLOT: disk})
        raw["entry"]["args"] = control
        if enabled:
            raw[sr.DRIVER_START]["x1"] = "0x10"
        raw[sr.ROOT]["catalogue"] = dict(platform_nubs=dict(slot_31_nub="0x10"))
        raw["_panic"]["catalogue"] = dict(providers={"IOPlatformDevice": ["NativeVirtioBlock"] if enabled else []},
                                           instance_counts={"IOMedia": int(enabled)})
        reads = {"offline-block": dict(rd_operations=counts, rd_bytes=[512 * n for n in counts])}
        return raw, reads, control

    def test_source_reads(self):
        import storage_read as sr
        for enabled in (True, False):
            raw, counters, command = self.observations(enabled)
            result = sr.qualify(raw, counters, command)
            self.assertEqual((result["first_read"], result["guest_bytes"]), (enabled, 512 * int(enabled)))
        raw[sr.ROOT]["driver"][sr.PHASE] = 1
        with self.assertRaises(ValueError):
            sr.qualify(raw, counters, command)

    def test_paired_source_read_record(self):
        import hashlib
        import storage_read as sr
        from storage_metadata import KERNEL
        data = evidence("kernel-runtime")
        result = data["source_storage"]
        self.assertEqual(result["page"], 4096)
        self.assertEqual(result["native"], data["storage_link"]["native"])
        self.assertEqual(result["collection"], result["registration"]["kernel"])
        self.assertEqual(result["collection"], result["original_esp"][KERNEL])
        self.assertFalse(result["strict_mapping_complete"])
        self.assertFalse(result["registration"]["monitor_services_verified"])
        self.assertEqual(result["slots"], {"0x18b18": 0, "0x3140": 1, "0x3148": 1, "0x3150": 1, "0x3158": 1})
        self.assertEqual(result["disk_sha256"], data["read_only_empty_disk"]["disk_sha256"])
        self.assertEqual(result["runtime"]["core_timers"], [15, 2])
        on, off = result["enabled"], result["disabled"]
        self.assertEqual(on["entry_io"], [22, 17408])
        self.assertEqual(on["first_sector_io"], [23, 17920])
        self.assertEqual(on["final_io"], [27, 19968])
        self.assertEqual(on["driver_final"][sr.REQUESTS], 5)
        self.assertEqual(on["driver_final"][sr.FAILURES], 0)
        self.assertEqual(on["status"], [0, 11, 15])
        self.assertEqual(off["status"], [0, 0, 0])
        self.assertEqual(off["final_io"], off["entry_io"])
        self.assertEqual(off["menu_sha256"], result["original_esp"][sr.CONFIG])
        self.assertNotEqual(on["menu_sha256"], off["menu_sha256"])
        self.assertIn("NativeVirtioBlock", on["drivers"])
        self.assertNotIn("NativeVirtioBlock", off["drivers"])
        self.assertEqual(on["failure"], off["failure"])
        self.assertEqual(on["failure"]["caller"], "_IOFindBSDRoot.cold.6")
        self.assertEqual(on["failure"]["kernel"], result["collection"])
        reports = (on, off, *result["independent_checks"])
        self.assertEqual(len({r["qmp_sha256"] for r in reports}), 4)
        for row, enabled in zip(reports, (True, False, True, False), strict=True):
            self.assertEqual(row["first_read"], enabled)
            self.assertEqual(row["guest_reads"], 5 if enabled else 0)
            self.assertEqual(row["guest_bytes"], 512 * row["guest_reads"])
            for cls in ("IOBlockStorageDevice", "IOBlockStorageDriver", "IOMedia", "IOMediaBSDClient"):
                self.assertEqual(row["final_instances"][cls], int(enabled))
            if enabled:
                self.assertEqual(row["sector_sha256"], hashlib.sha256(bytes(512)).hexdigest())
                self.assertNotEqual(row["device"], row["slot_31_nub"])

    def test_default_source_read(self):
        import storage_read as sr
        from scheduler_trace import check_windows
        from storage_metadata import KERNEL
        from platform_init import check_progress
        data = evidence("kernel-runtime")
        report = data["source_storage16"]
        self.assertEqual(report["page"], 16384)
        self.assertEqual(report["native"], data["storage_link16"]["native"])
        self.assertEqual(report["collection"], data["storage_prelink16"]["kernel"])
        self.assertEqual(report["reference"], data["storage_prelink16"]["release"])
        self.assertEqual(report["registration"]["kernel"], report["collection"])
        self.assertEqual(report["original_esp"][KERNEL], report["collection"])
        self.assertFalse(report["registration"]["monitor_services_verified"] or report["strict_mapping_complete"])
        self.assertEqual(report["slots"], data["source_storage"]["slots"])
        run = report["runtime"]
        self.assertTrue(run["command_printed"])
        self.assertEqual(run["model"], "iPhone17,1")
        self.assertEqual(check_progress(run["counters"]), run["core_timers"])
        check_windows(run["scheduler"]["windows"])
        self.assertNotEqual(run["scheduler"]["trace_sha256"], data["scheduler_failure16"]["trace"])
        self.assertEqual(len(run["scheduler"]["translations"]), 5)
        on, off = report["enabled"], report["disabled"]
        self.assertTrue(on["first_read"])
        self.assertFalse(off["first_read"])
        self.assertEqual(on["first_sector_io"], [on["entry_io"][0]+1, on["entry_io"][1]+512])
        self.assertEqual(off["entry_io"], off["final_io"])
        self.assertEqual(off["menu_sha256"], report["original_esp"][sr.CONFIG])
        self.assertNotEqual(on["menu_sha256"], off["menu_sha256"])
        for row, reads in ((on, 5), (off, 0)):
            self.assertEqual(row["guest_reads"], reads)
            self.assertEqual(row["guest_bytes"], reads*512)
            self.assertEqual(row["driver_final"][sr.REQUESTS], reads)
            self.assertEqual(row["driver_final"][sr.FAILURES], 0)
            self.assertEqual(row["final_instances"]["IOMedia"], int(reads > 0))
            self.assertEqual(row["final_instances"]["IOMediaBSDClient"], int(reads > 0))
            self.assertEqual(row["failure"]["reason"], "Failed to mount root device")
            self.assertEqual(row["failure"]["kernel"], report["collection"])

    def test_reject_false_first_read(self):
        import storage_read as sr
        for key, value in ((sr.DIGEST, "00" * 32), (sr.READY, 0), (sr.PHASE, 4), (sr.ERROR, 1),
                           (sr.FAILURES, 1), (sr.CAPACITY, 1), (sr.ADDRESS, 0), (sr.REQUESTS, 0)):
            raw, counters, command = self.observations(True)
            raw[sr.READ]["driver"][key] = value
            with self.assertRaises(ValueError):
                sr.qualify(raw, counters, command)
        for stop, field in ((sr.DRIVER_START, "x1"), (sr.SECTOR, "x1"), (sr.SECTOR, "x2"), (sr.READ, "x0")):
            raw, counters, command = self.observations(True)
            raw[stop][field] = "0x1"
            with self.assertRaises(ValueError):
                sr.qualify(raw, counters, command)
        raw, counters, command = self.observations(True)
        counters["offline-block"]["rd_bytes"][list(raw).index(sr.READ)] -= 512
        with self.assertRaisesRegex(ValueError, "first QMP read"):
            sr.qualify(raw, counters, command)


class PlatformInitTests(unittest.TestCase):
    def test_runtime_failure(self):
        from platform_init import failure_record, TRAP
        symbols = {"_panic": 0x10, TRAP: 0x20, "_IOFindBSDRoot.cold.6": 0x1000}
        d = dict(pc="0x10", x30="0x1068", x0="0x123", kernel_sha256="kernel", skipped_target_hits=16)
        kernel = Mock()
        kernel.read.return_value = b"Failed to mount root device @%s:%d\0"
        self.assertEqual(failure_record(d, symbols, kernel)["reason"], "Failed to mount root device")
        self.assertEqual(failure_record({**d, "pc": "0x20"}, symbols, kernel)["reason"], "reporting trap")
        self.assertEqual(failure_record({**d, "x30": "0x2000"}, symbols, kernel)["reason"], "panic")
        kernel.read.return_value = b"Different panic"
        self.assertEqual(failure_record(d, symbols, kernel)["reason"], "panic")
        self.assertIsNone(failure_record({**d, "pc": "0x30"}, symbols, kernel))

    def test_rpc_relocation(self):
        from kernel_platform import linked_rpc, RPC, RPC_SLOT
        native, linked, image = Mock(), Mock(), Mock()
        for k, start in ((native, 0x1000), (linked, 0x8000)):
            k.symbols.return_value = {start + 4: [RPC]}
            k.function_starts.return_value = {start + 4}
            k.segments = [dict(name="__TEXT_EXEC", va=start, size=64)]
        image.entries = {"com.apple.kernel": (0, 256)}
        image.fixups.return_value = {RPC_SLOT: (0x8004, 1, 0, 0, 1)}
        with patch.dict(sys.modules, kc_image=Mock(Image=Mock(return_value=linked))):
            self.assertEqual(linked_rpc(native, image), 0x8004)
            for target in ((0x1004, 1, 0, 0, 1), (0x8004, 0, 0, 0, 1)):
                image.fixups.return_value = {RPC_SLOT: target}
                with self.assertRaisesRegex(ValueError, "fixup"):
                    linked_rpc(native, image)
            linked.segments[0]["va"] -= 4
            with self.assertRaisesRegex(ValueError, "moved RPC"):
                linked_rpc(native, image)
            linked.symbols.return_value = {}
            with self.assertRaisesRegex(ValueError, "missing or ambiguous"):
                linked_rpc(native, image)

    def test_recorded_runtime(self):
        from platform_init import check_frequency, check_progress, printed_args
        from scheduler_trace import check_windows
        data = evidence("kernel-runtime")
        self.assertEqual(data["target"], "iPhone17,1")
        self.assertEqual([r["page"] for r in data["controls"]], [16384, 4096])
        self.assertEqual([s["offset"] for s in data["slots"]], ["0x18b18", "0x3140", "0x3148", "0x3150", "0x3158"])
        self.assertTrue(all(s["same_masked_code"] for s in data["slots"]))
        candidates = [*data["candidates"], data["rebuild_4k"]["candidate"]]
        for negative, rows in ((True, data["controls"]), (False, candidates)):
            for r in rows:
                runtime = r["runtime"]
                check_frequency(runtime["adt_hz"], r["counter_hz"])
                self.assertEqual(check_progress(runtime["counters"]), runtime["core_timers"])
                check_windows(runtime["scheduler"]["windows"])
                self.assertEqual(runtime["model"], data["target"])
                self.assertEqual(runtime["command_printed"], not negative)
                lines = r["kernel_argument_records"]
                self.assertEqual(len(lines), 0 if negative else 2)
                for line in lines:
                    self.assertTrue(printed_args(line, r["boot_args"]))
                if not negative:
                    sites = runtime["scheduler"]["translations"]
                    self.assertEqual(set(sites), {"_arm_init", "_PE_init_platform", "_thread_dispatch",
                                                  "_rtclock_intr", "_BootArgs"})
                    self.assertEqual(len({int(m["va"], 16) - int(m["pa"], 16) for m in sites.values()}), 1)
                self.assertEqual(runtime["rpc"] is None, negative)
                self.assertEqual("0x18b18" in r["unresolved"], negative)
                self.assertEqual(len(r["unresolved"]), r["reporting_slots"])
                self.assertEqual(r["strict_mapping_complete"], not r["unresolved"])

    def test_default_and_4k_runtime_pairs(self):
        from image4_registration import PAYLOAD
        data = evidence("kernel-runtime")
        self.assertEqual([r["page"] for r in data["candidates"]], [16384, 4096])
        default = data["candidates"][0]
        small = data["rebuild_4k"]["candidate"]
        self.assertEqual(small["page"], 4096)
        for key in ("upstream", "counter_hz", "platform", "unresolved"):
            self.assertEqual(default[key], small[key])
        self.assertNotIn("use_contiguous_hint", default["boot_args"])
        self.assertEqual(small["boot_args"], default["boot_args"] + " use_contiguous_hint=0")
        for key in ("native", "reference", "physical_entry", "pe_returns"):
            self.assertNotEqual(default[key], small[key])
        self.assertNotEqual(default["runtime"]["rpc"], small["runtime"]["rpc"])
        self.assertEqual(default["sha256"].keys(), small["sha256"].keys())
        changed = {key for key, value in default["sha256"].items() if small["sha256"][key] != value}
        self.assertEqual(changed, {PAYLOAD, PAYLOAD + ".adt", "EFI/UniXNU/unixnu.toml"})
        reg, = [r for r in data["image4_registrations"] if r["page"] == 16384 and not r["control"]]
        self.assertEqual(reg["upstream"], default["upstream"])
        self.assertEqual(reg["kernel"], default["sha256"][PAYLOAD])

    def test_independent_4k_pair(self):
        from image4_registration import PAYLOAD
        data = evidence("kernel-runtime")
        base, = [r for r in data["candidates"] if r["page"] == 4096]
        record, reg = (data["rebuild_4k"][key] for key in ("candidate", "registration"))
        self.assertEqual(record["page"], 4096)
        self.assertEqual(record["upstream"], reg["upstream"])
        self.assertEqual(record["sha256"][PAYLOAD], reg["kernel"])
        self.assertEqual(reg["page"], record["page"])
        self.assertFalse(reg["control"])
        self.assertEqual(record["unresolved"], base["unresolved"])
        for key in ("native", "reference"):
            self.assertNotEqual(record[key], base[key])
        self.assertNotEqual(record["sha256"][PAYLOAD], base["sha256"][PAYLOAD])
        self.assertEqual(record["sha256"].keys(), base["sha256"].keys())
        for key in base["sha256"].keys() - {PAYLOAD, PAYLOAD + ".adt"}:
            self.assertEqual(record["sha256"][key], base["sha256"][key])

    def test_empty_disk_control(self):
        import hashlib
        data = evidence("kernel-runtime")
        probe = data["read_only_empty_disk"]
        candidate, = [r for r in data["candidates"] if r["page"] == 4096]
        self.assertEqual(probe["disk"]["bytes"], 16 << 20)
        self.assertTrue(probe["disk"]["read_only"] and probe["disk"]["device_attached"])
        self.assertEqual(probe["disk_sha256"], hashlib.sha256(bytes(16 << 20)).hexdigest())
        self.assertEqual((probe["original_mmio"], probe["probe_mmio"]), (0, 32))
        self.assertTrue(probe["lookup"] and probe["storage_family"])
        self.assertFalse(probe["first_read_verified"])
        self.assertEqual(probe["failure"]["reason"], "Failed to mount root device")
        self.assertEqual(probe["failure"]["kernel"], candidate["sha256"]["EFI/UniXNU/Payloads/kernel.macho"])
        self.assertEqual([n for n, value in candidate["sha256"].items() if probe["esp"][n] != value],
                         ["EFI/UniXNU/Payloads/kernel.macho.adt"])

    def test_storage_metadata(self):
        from storage_metadata import KERNEL, PURE, observe
        data = evidence("kernel-runtime")
        probe = data["storage_metadata"]
        candidate, = [r for r in data["candidates"] if r["page"] == 4096]
        self.assertEqual(probe["kernel"], candidate["sha256"][KERNEL])
        self.assertEqual((probe["authenticated_slots"], probe["pure_slots"]), (190, PURE))
        self.assertFalse(probe["transport_verified"] or probe["first_read_verified"])
        meta, parent, stop = (int(probe[k], 16) for k in ("metaclass", "parent", "root_lookup"))
        block, base = bytearray(80), bytearray(80)
        struct.pack_into("<Q8xI", block, 16, parent, 144)
        struct.pack_into("<I", base, 32, 136)
        report = dict(kernel_sha256=probe["kernel"], pc=hex(stop), qemu_accelerator="tcg",
                      boot_path="uefi-unixnu-darwinboot", bounded_timeout_interrupted=False,
                      system_registers=dict(TCR_EL1="80000000", TTBR0_EL1="1000", TTBR1_EL1="2000",
                                            SCTLR_EL1="1", CNTFRQ_EL0="3b9aca0"),
                      memory={f"{meta:x}:50": block.hex(), f"{parent:x}:50": base.hex()})
        args = (probe["kernel"], stop, meta, parent)
        self.assertEqual(observe(report, *args), probe["live_sizes"])
        for change in (dict(pc="0"), dict(bounded_timeout_interrupted=True), dict(kernel_sha256=""),
                       dict(boot_path="fixture"), dict(qemu_accelerator="hvf")):
            with self.assertRaises(ValueError):
                observe(report | change, *args)
        for address, original, offset in ((meta, block, 16), (meta, block, 32), (parent, base, 32)):
            damaged = original.copy()
            damaged[offset] ^= 1
            memory = report["memory"] | {f"{address:x}:50": damaged.hex()}
            with self.assertRaises(ValueError):
                observe(report | dict(memory=memory), *args)

    def test_block_backends(self):
        from block_activity import FIELDS, sample
        disk = Path("empty.raw")
        devices, stats = [], []
        for label, name, front in (("offline-block", "", "mmio"), ("#17", "esp", "pci")):
            media = {"node-name": label, "ro": True, "drv": "raw", "file": str(disk),
                     "image": {"virtual-size": 16 << 20}}
            devices.append(dict(qdev=front, device=name, inserted=media))
            stats.append({"node-name": label, "qdev": front, "device": name,
                          "stats": dict.fromkeys(FIELDS, 0) | dict(account_failed=True, account_invalid=True)})
        result = sample(devices, stats[::-1], disk)
        self.assertEqual(result["offline-block"]["frontend"], "mmio")
        self.assertEqual(result["esp"]["node"], "#17")
        for broken in (stats[:1], stats + stats, [stats[0] | dict(qdev="pci"), stats[1]],
                       [stats[0] | dict(stats=stats[0]["stats"] | dict(account_failed=False)), stats[1]]):
            with self.assertRaises(ValueError):
                sample(devices, broken, disk)
        with self.assertRaises(ValueError):
            sample(devices, stats, Path("other.raw"))
        devices[0]["inserted"]["ro"] = False
        with self.assertRaises(ValueError):
            sample(devices, stats, disk)

    def test_block_interval(self):
        from block_activity import CHECKPOINTS, FIELDS, summarize
        samples = {}
        for i, stage in enumerate(CHECKPOINTS):
            samples[stage] = {}
            for label in ("esp", "offline-block"):
                reads = (0 if i == 0 else 2) + int(label == "offline-block" and i >= 3)
                values = dict.fromkeys(FIELDS, 0) | dict(rd_operations=reads, rd_bytes=512 * reads)
                samples[stage][label] = dict(node=label, frontend=label, counters=values)
        self.assertEqual(summarize(samples)["offline-block"]["rd_operations"], [0, 2, 2, 3, 3])
        with self.assertRaises(ValueError):
            summarize(dict(reversed(list(samples.items()))))
        final = samples["_panic"]["offline-block"]
        for field in ("wr_bytes", "failed_rd_operations", "invalid_rd_operations", "rd_operations"):
            original = final["counters"][field]
            final["counters"][field] = 1
            with self.assertRaises(ValueError):
                summarize(samples)
            final["counters"][field] = original
        final["node"] = "changed"
        with self.assertRaises(ValueError):
            summarize(samples)

    def test_block_inheritance(self):
        from storage_contract import inheritance, OVERRIDES, PURE
        parent = [(i, 1, 0, i, 1) for i in range(168)]
        symbols = {i: [f"method_{i}"] for i in range(168)}
        symbols[200] = ["___cxa_pure_virtual"]
        local = [*OVERRIDES, 171, 182, 183, 185, 186, 187, 188, 189]
        starts = {300 + i for i in local}
        rows = [(200 if i in PURE else 300 + i if i in local else i, 1, 0, i, 1) for i in range(190)]
        methods, found = inheritance(rows, parent, symbols, starts)
        self.assertEqual(found, local)
        self.assertEqual(methods.count(None), 14)
        self.assertEqual(methods.count("___cxa_pure_virtual"), 14)
        for index, target in ((0, 0), (10, 11), (168, 11), (171, 299)):
            wrong = rows.copy()
            wrong[index] = (target, *wrong[index][1:])
            with self.assertRaises(ValueError):
                inheritance(wrong, parent, symbols, starts)
        wrong = rows.copy()
        wrong[20] = (20, 1, 0, 21, 1)
        with self.assertRaises(ValueError):
            inheritance(wrong, parent, symbols, starts)

    def test_child_destructor_calls(self):
        from storage_contract import child_destructor
        complete = [(10, 21, False)]
        deleting = [(30, 21, True), (40, 50, False)]
        self.assertEqual(child_destructor(complete, deleting), 21)
        for wrong in (deleting[:1], [(30, 22, True), deleting[1]], [(30, 21, False), deleting[1]],
                      [deleting[0], (40, 21, False)]):
            with self.assertRaises(ValueError):
                child_destructor(complete, wrong)

    def test_recorded_block_contract(self):
        from storage_contract import OVERRIDES, PURE
        from storage_metadata import KERNEL
        data = evidence("kernel-runtime")
        record = data["storage_contract"]
        profile = tomllib.loads((ROOT / "os-profiles/ios-27.0.1-24A446/profile.toml").read_text("utf8"))
        self.assertEqual(record["stock"], profile["kernel"]["prelink"]["kernelcache_sha256"])
        inputs = [*data["controls"], *data["candidates"], data["rebuild_4k"]["candidate"]]
        self.assertEqual(record["inputs"], {row["sha256"][KERNEL]: row["page"] for row in inputs})
        self.assertEqual(record["block_table"], data["storage_metadata"]["vtable"])
        self.assertEqual(record["overrides"], list(OVERRIDES))
        self.assertEqual(record["pure_slots"], PURE)
        self.assertEqual(record["inherited"] + len(record["local_slots"]) + len(PURE), 190)
        self.assertEqual(len({record[key] for key in ("base_ctor", "base_dtor", "child_ctor",
                                                     "child_complete", "child_deleting")}), 5)

    def test_virtio_windows(self):
        from block_activity import virtio_windows
        from storage_metadata import check_control_tree
        root = "/device-tree"
        bus = root + "/arm-io"
        nodes = {root: dict(compatible=b"linux,dummy-virt\0", model=b"iPhone17,1\0"),
                 bus: dict(ranges=struct.pack("<QQQ", 0, 0x08000000, 0x04000000))}
        for index in range(32):
            path = f"{bus}/virtio-mmio-{index}"
            nodes[path] = {"compatible": b"virtio,mmio\0", "dma-coherent": b"",
                           "reg": struct.pack("<QQ", 0x02000000 + 512 * index, 512)}
        self.assertEqual(virtio_windows(nodes)[path], 0x0a003e00)
        for key, value in (("dma-coherent", None), ("compatible", b"virtio,mmio"), ("reg", bytes(16))):
            with self.assertRaises(ValueError):
                virtio_windows(nodes | {path: nodes[path] | {key: value}})
        with self.assertRaises(ValueError):
            virtio_windows(nodes | {bus: dict(ranges=bytes(24))})
        chosen = root + "/chosen"
        cells = {name: struct.pack("<I", 2) for name in ("#address-cells", "#size-cells")}
        original = {root: nodes[root], bus: nodes[bus], chosen: {"random-seed": bytes(256)}}
        control = {root: nodes[root] | cells, bus: nodes[bus] | cells, chosen: {"random-seed": b"A" * 256}}
        for key in nodes.keys() - {root, bus}:
            nodes[key]["name"] = key.rsplit("/", 1)[1].encode() + b"\0"
        control = nodes | control
        check_control_tree(original, control)
        for extra in ({root: nodes[root]}, {chosen: {"random-seed": bytes(255)}}, {"/extra": {}},
                      {path: nodes[path] | {"name": b"wrong\0"}}, {path: nodes[path] | {"other": b""}}):
            with self.assertRaises(ValueError):
                check_control_tree(original, control | extra)

    def test_virtio_registers(self):
        from block_activity import virtio_registers
        seen = []
        regs = {0: 0x74726976, 4: 2, 8: 2, 0x70: 0, 0xfc: 1, 0x100: 32768, 0x104: 0}

        def packet(query):
            seen.append(query)
            if query == "qqemu.PhyMemMode":
                return "0"
            if query in ("Qqemu.PhyMemMode:0", "Qqemu.PhyMemMode:1"):
                return "OK"
            self.assertRegex(query, r"^m[0-9a-f]+,4$")
            return struct.pack("<I", regs[int(query[1:-2], 16) - 0x0a000000]).hex()

        windows = {"slot": 0x0a000000}
        self.assertEqual(virtio_registers(packet, windows, 16 << 20, {})["sectors"], 32768)
        for reg, value in ((0, 0), (4, 1), (8, 0), (8, 1), (0x100, 0), (0x104, 1)):
            seen.clear()
            original, regs[reg] = regs[reg], value
            with self.assertRaises(ValueError):
                virtio_registers(packet, windows, 16 << 20, {})
            self.assertEqual(seen[-1], "Qqemu.PhyMemMode:0")
            regs[reg] = original

    def test_recorded_block_activity(self):
        from block_activity import CHECKPOINTS
        from storage_metadata import KERNEL
        data = evidence("kernel-runtime")
        sample, disk = data["block_activity"], data["read_only_empty_disk"]
        runtime, = [r for r in data["candidates"] if r["page"] == 4096]
        self.assertEqual(sample["checkpoints"], list(CHECKPOINTS))
        self.assertEqual(sample["stops"]["entry"], runtime["physical_entry"])
        self.assertEqual(sample["stops"]["_IOFindBSDRoot"], data["storage_metadata"]["root_lookup"])
        self.assertEqual(sample["stops"]["_panic"], disk["failure"]["pc"])
        self.assertEqual(sample["failure"], disk["failure"])
        self.assertEqual(sample["kernel"], runtime["sha256"][KERNEL])
        self.assertEqual(sample["disk_sha256"], disk["disk_sha256"])
        self.assertEqual(sample["adt_sha256"], disk["esp"][KERNEL + ".adt"])
        mmio = sample["virtio_mmio"]
        self.assertEqual(set(mmio), {"entry", "_IOFindBSDRoot", "_panic"})
        for row in mmio.values():
            self.assertEqual(row["path"], "/device-tree/arm-io/virtio-mmio-31")
            self.assertEqual(int(row["address"], 16), 0x0a003e00)
            self.assertEqual((row["magic"], row["version"], row["device_id"]), ("0x74726976", 2, 2))
            self.assertEqual(row["sectors"] * 512, disk["disk"]["bytes"])
            self.assertEqual(row["status"], 0)
        for backend in ("offline-block", "esp"):
            for field in ("rd_operations", "rd_bytes"):
                values = sample["counters"][backend][field]
                self.assertGreater(values[1], 0)
                self.assertEqual(values, [0] + [values[1]] * 4)

    def test_live_storage_counts(self):
        from storage_metadata import CLASSES, counts
        addresses = {name: 0x1000 + i * 0x100 for i, name in enumerate(["IOService", *CLASSES])}
        memory = {}
        for name, addr in addresses.items():
            parent, size = CLASSES.get(name, (None, 136))
            raw = bytearray(80)
            struct.pack_into("<QQII", raw, 16, addresses.get(parent, 0), 0x7777, size,
                             {"IOService": 15, "IOMedia": 3}.get(name, 0))
            memory[f"{addr:x}:50"] = raw.hex()
        report = dict(memory=memory)
        self.assertEqual(counts(report, addresses)["IOMedia"], 3)
        for name, offset in (("IOBlockStorageDriver", 16), ("IOMedia", 24),
                             ("IOMediaBSDClient", 32), ("IOService", 36)):
            key = f"{addresses[name]:x}:50"
            damaged = bytearray.fromhex(memory[key])
            damaged[offset:offset + 4] = bytes(4)
            with self.assertRaises(ValueError):
                counts(dict(memory=memory | {key: damaged.hex()}), addresses)

    def test_recorded_storage_counts(self):
        from storage_metadata import CLASSES, KERNEL
        data = evidence("kernel-runtime")
        original, disk = data["storage_metadata"], data["read_only_empty_disk"]
        pair = data["empty_disk_counts"]
        self.assertEqual(original["stop"], original["root_lookup"])
        self.assertEqual(pair["lookup"]["stop"], original["root_lookup"])
        self.assertEqual(pair["panic"]["stop"], disk["failure"]["pc"])
        self.assertEqual(len({r["gdb_sha256"] for r in [original, *pair.values()]}), 3)
        for row in pair.values():
            self.assertEqual(row["kernel"], original["kernel"])
            self.assertEqual(row["disk_sha256"], disk["disk_sha256"])
            self.assertEqual(row["adt_sha256"], disk["esp"][KERNEL + ".adt"])
        for row in [original, *pair.values()]:
            inst = row["instance_counts"]
            self.assertGreater(inst["IOService"], 0)
            self.assertEqual({key: inst[key] for key in CLASSES}, dict.fromkeys(CLASSES, 0))

    def test_storage_publication(self):
        from storage_metadata import publication
        table = b"({'IOClass'=ArmDTPlatform;},{'IOClass'=ArmCpu;},{'IOClass'=NativeVirtioBlock;})\0"
        ranges = {"10:8": struct.pack("<Q", 32), "text": table, "stats": None}
        raw = struct.pack("<7I", 1, 11, 2, 1, 1, 1, 35)
        memory = {key: (value or raw).hex() for key, value in ranges.items()}
        result = publication(memory, ranges)
        self.assertEqual(result["builtin_classes"], ["ArmDTPlatform", "ArmCpu", "NativeVirtioBlock"])
        self.assertEqual(result["armdt_platform"]["device_count"], 35)
        for key, value in (("10:8", bytes(8)), ("text", table[:-1]), ("stats", raw[:-4]), ("stats", bytes(28))):
            with self.assertRaises(ValueError):
                publication(memory | {key: value.hex()}, ranges)
        for changed in (table.replace(b"ArmCpu", b"Other"), table.replace(b"=Native", b"='Native")):
            with self.assertRaises(ValueError):
                publication(memory | {"text": changed.hex()}, ranges | {"text": changed})

    def test_recorded_storage_publication(self):
        from storage_metadata import KERNEL
        data = evidence("kernel-runtime")
        runtime, = [r for r in data["candidates"] if r["page"] == 4096]
        pair, disk = data["storage_publication"], data["read_only_empty_disk"]
        self.assertNotIn("disk_sha256", pair["base"])
        self.assertEqual(pair["disk"]["disk_sha256"], disk["disk_sha256"])
        self.assertEqual(pair["disk"]["adt_sha256"], disk["esp"][KERNEL + ".adt"])
        self.assertNotEqual(pair["base"]["gdb_sha256"], pair["disk"]["gdb_sha256"])
        for row in pair.values():
            self.assertEqual(row["kernel"], runtime["sha256"][KERNEL])
            self.assertEqual(row["native_sha256"], runtime["native"])
            self.assertEqual(row["upstream"], runtime["upstream"])
            self.assertEqual(row["stop"], data["storage_metadata"]["root_lookup"])
            self.assertEqual(row["instance_counts"], data["storage_metadata"]["instance_counts"])
        first, second = (pair[name]["publication"] for name in ("base", "disk"))
        self.assertEqual(first["builtin_classes"], ["ArmCpu", "ArmVirtPlatform", "ArmDTPlatform",
                                                    "IOPanicPlatform", "IOExclaveProxy"])
        platform = first["armdt_platform"]
        self.assertEqual(platform["device_count"], 3)
        count = platform["device_count"] + disk["probe_mmio"] - disk["original_mmio"]
        self.assertEqual(second, first | {"armdt_platform": platform | {"device_count": count}})

    def test_catalogue_register(self):
        from storage_catalogue import tcr_el1
        replies = {"qXfer:features:read:target.xml:0,1000": 'l<target><xi:include href="sys"/></target>',
                   "qXfer:features:read:sys:0,1000": 'l<feature><reg name="TCR_EL1" regnum="90"/></feature>',
                   "p5a": "1a251aa502080000"}
        self.assertEqual(tcr_el1(replies.__getitem__), 0x802a51a251a)
        replies["p5a"] = "00"
        with self.assertRaises(ValueError):
            tcr_el1(replies.__getitem__)

    @staticmethod
    def registry_fixture():
        symbols, memory = {}, {}

        def alloc(data):
            addr = 0xfffffff000000000 + 256 * len(memory)
            memory[addr] = data
            return addr

        def table(cls):
            return symbols.setdefault(f"__ZTV{len(cls)}{cls}", 0xfffffff010000000 + len(symbols) * 256) + 16

        def string(text):
            raw = text.encode() + b"\0"
            return alloc(struct.pack("<Q4xIQ", table("OSSymbol"), len(raw) << 14, alloc(raw)))

        def collection(cls, items):
            data = b"".join(struct.pack("<" + "Q" * len(item), *item) for item in items)
            return alloc(struct.pack("<Q12xII4xQ", table(cls), len(items), len(items), alloc(data)))

        return symbols, memory, alloc, table, string, collection

    def test_platform_nubs(self):
        from storage_catalogue import platform_nubs
        symbols, memory, alloc, table, string, collection = self.registry_fixture()

        def fields(**values):
            return collection("OSDictionary", [(string(key), value) for key, value in values.items()])

        def links(*items):
            return collection("OSArray", [(value,) for value in items])

        def data(value):
            return alloc(struct.pack("<Q4xI8xQ", table("OSData"), len(value), alloc(value)))

        def node(cls, registry, props=0):
            return struct.pack("<Q16xQQ", table(cls), registry, props)

        platform = alloc(None)
        parent = links(platform)
        connection = fields(IOServiceParentLinks=parent, IODeviceTreeParentLinks=links(platform))
        compat = data(b"virtio,mmio\0")
        regs, nubs = [], []
        for index in range(32):
            regs.append(data(struct.pack("<QQ", 0x02000000 + index * 0x200, 0x200)))
            props = fields(compatible=compat, reg=regs[-1], **{"dma-coherent": data(b"")})
            nubs.append(alloc(node("IOPlatformDevice", connection, props)))
        memory[platform] = node("ArmDTPlatform", fields(IOServiceChildLinks=links(*nubs)))
        expert = alloc(node("IOPlatformExpertDevice", fields(IOServiceChildLinks=links(platform)),
                            fields(compatible=data(b"linux,dummy-virt\0"))))
        root = alloc(node("IORegistryEntry", fields(IODeviceTreeChildLinks=links(expert),
                                                   IOServiceChildLinks=links(expert))))
        symbols["__ZL13gRegistryRoot"] = alloc(struct.pack("<Q", root))

        def check():
            return platform_nubs(lambda a, n: memory[a][:n], symbols, 0x80022a51a251a, 4096)

        self.assertEqual(check()["slot_31_nub"], hex(nubs[-1]))
        for address, replacement in ((regs[-1], memory[regs[0]]), (regs[0], memory[data(bytes(8))]),
                                     (compat, memory[data(b"virtio,mmio")]), (parent, memory[links(root)])):
            saved = memory[address]
            memory[address] = replacement
            with self.assertRaises(ValueError):
                check()
            memory[address] = saved

    def test_catalogue_providers(self):
        from storage_catalogue import providers
        symbols, memory, alloc, table, string, collection = self.registry_fixture()
        tcr = 0x80022a51a251a

        key, provider = string("IOClass"), string("IOProviderClass")
        symbols["_gIOClassKey"] = alloc(struct.pack("<Q", key))
        symbols["_gIOProviderClassKey"] = alloc(struct.pack("<Q", provider))
        groups = []
        for label, driver in (("IOPlatformDevice", "ArmCpu"), ("IOPlatformExpertDevice", "ArmDTPlatform")):
            name = string(label)
            props = collection("OSDictionary", [(key, string(driver)), (provider, name)])
            groups.append((name, collection("OSArray", [(props,)])))
        root = collection("OSDictionary", groups)
        catalog = alloc(struct.pack("<Q16xI4xQ", table("IOCatalogue"), 2, root))
        symbols["_gIOCatalogue"] = alloc(struct.pack("<Q", catalog))

        def read(addr, size):
            self.assertEqual(len(memory[addr]), size)
            return memory[addr]

        actual = providers(read, symbols, tcr)["providers"]
        self.assertEqual(actual["IOPlatformDevice"], ["ArmCpu"])
        default = 0x800226519a511
        self.assertEqual(providers(read, symbols, default, 16384)["providers"], actual)
        for value, page in ((default, 4096), (tcr, 16384), (default ^ 1 << 16, 16384),
                            (default ^ 1 << 14, 16384), (tcr ^ 1 << 30, 4096), (default, 8192)):
            with self.assertRaisesRegex(ValueError, "TCR"):
                providers(read, symbols, value, page)
        with self.assertRaises(ValueError):
            providers(read, symbols, 0)
        saved = memory[root]
        for offset, value in ((0, bytes(8)), (20, struct.pack("<I", 3))):
            memory[root] = saved[:offset] + value + saved[offset + len(value):]
            with self.assertRaises(ValueError):
                providers(read, symbols, tcr)
        memory[root] = saved
        entries, = struct.unpack_from("<Q", memory[props], 32)
        memory[entries] = memory[entries][:-8] + struct.pack("<Q", groups[0][0])
        with self.assertRaises(ValueError):
            providers(read, symbols, tcr)

    def test_recorded_catalogue(self):
        activity = evidence("kernel-runtime")["block_activity"]
        first, last = (activity["catalogue"][key] for key in ("_IOFindBSDRoot", "_panic"))
        self.assertEqual(first, last)
        self.assertEqual(first["generation"], 2)
        groups = first["providers"]
        self.assertEqual((len(groups), sum(map(len, groups.values()))), (6, 11))
        self.assertEqual(groups["IOPlatformDevice"], ["ArmCpu"])
        self.assertEqual(groups["IOBlockStorageDevice"], ["IOBlockStorageDriver"])
        self.assertIn("IOMediaBSDClient", groups["IOMedia"])
        self.assertFalse(any("NativeVirtioBlock" in items for items in groups.values()))

    def test_paired_block_activity(self):
        from storage_metadata import CLASSES, KERNEL
        data = evidence("kernel-runtime")
        original = data["block_activity"]
        default, small = data["paired_block_activity"]
        self.assertEqual(default["fdt_sha256"], small["fdt_sha256"])
        self.assertEqual(len({r["qmp_sha256"] for r in (original, default, small)}), 3)
        for probe, runtime in ((default, data["candidates"][0]), (small, data["rebuild_4k"]["candidate"])):
            self.assertEqual(probe["kernel"], runtime["sha256"][KERNEL])
            self.assertEqual(probe["page"], runtime["page"])
            self.assertEqual(probe["upstream"], runtime["upstream"])
            self.assertEqual(probe["stops"]["entry"], runtime["physical_entry"])
            self.assertEqual(probe["esp"], runtime["sha256"] | {KERNEL + ".adt": probe["adt_sha256"]})
            self.assertNotEqual(probe["adt_sha256"], runtime["sha256"][KERNEL + ".adt"])
            for key in ("disk_sha256", "checkpoints", "virtio_mmio", "counters"):
                self.assertEqual(probe[key], original[key])
            self.assertEqual(probe["failure"]["kernel"], probe["kernel"])
            self.assertEqual(probe["failure"]["caller"], "_IOFindBSDRoot.cold.6")
            self.assertEqual(probe["failure"]["pc"], probe["stops"]["_panic"])
            for stop, count in (("_IOFindBSDRoot", 21), ("_panic", 22)):
                state = probe["catalogue"][stop]
                self.assertEqual(state["providers"], original["catalogue"][stop]["providers"])
                self.assertEqual(state["instance_counts"], dict.fromkeys(CLASSES, 0) | {"IOService": count})
                tcr = int(state["tcr_el1"], 16)
                self.assertEqual((64 - (tcr >> 16 & 63), tcr >> 14 & 3, tcr >> 30 & 3),
                                 (39, 2, 1) if probe["page"] == 16384 else (38, 0, 2))

    def test_recorded_platform_nubs(self):
        data = evidence("kernel-runtime")
        rows = data["platform_nubs"]
        self.assertEqual([item["page"] for item in rows], [16384, 4096])
        for row, control in zip(rows, data["paired_block_activity"], strict=True):
            for key in ("page", "kernel", "disk_sha256", "fdt_sha256", "upstream", "failure", "stops"):
                self.assertEqual(row[key], control[key])
            for key in ("qmp_sha256", "uart_sha256", "adt_sha256"):
                self.assertRegex(row[key], r"^[0-9a-f]{64}$")
            self.assertNotEqual(row["qmp_sha256"], control["qmp_sha256"])
            self.assertEqual(row["disk"], control["virtio_mmio"]["_IOFindBSDRoot"])
            self.assertTrue(row["disk"]["path"].endswith("/virtio-mmio-31"))
            self.assertEqual(row["counts"], control["counters"]["offline-block"])
            state = row["lookup"].copy()
            nubs = state.pop("platform_nubs")
            self.assertEqual(state, control["catalogue"]["_IOFindBSDRoot"])
            self.assertEqual((nubs["platform_children"], nubs["platform_devices"], nubs["virtio_devices"]),
                             (46, 44, 32))
            addresses = {nubs[key] for key in ("expert", "platform", "slot_31_nub")}
            self.assertEqual(len(addresses), 3)
            for value in addresses:
                self.assertRegex(value, r"^0xfffffff[0-9a-f]{9}$")

    def test_storage_translation(self):
        from storage_metadata import physical_address
        probe = evidence("kernel-runtime")["storage_metadata"]
        self.assertEqual(set(probe["physical"]), {probe["metaclass"], probe["parent"]})
        for key, value in probe["physical"].items():
            va, pa = int(key, 16), int(value, 16)
            slide = 0xfffffff007004000 - 0x49004000
            walk = [
                dict(level=1, descriptor_pa=hex(0x1000 + 8 * (va >> 30 & 255)), descriptor="2003"),
                dict(level=2, descriptor_pa=hex(0x2000 + 8 * (va >> 21 & 511)), descriptor="3003"),
                dict(level=3, descriptor_pa=hex(0x3000 + 8 * (va >> 12 & 511)),
                     descriptor=hex((pa & ~4095) | 0x60000000000603)),
            ]
            page = dict(virtual_address=hex(va & ~4095), physical_address=hex(pa & ~4095),
                        accessed=True, pxn=True, uxn=True, leaf_bytes=4096, leaf_level=3, walk=walk)
            span = dict(address=key, bytes=80, pages=[page])
            report = dict(kernel_range_translations={f"{va:x}:50": span},
                          system_registers={"TTBR1_EL1": "1000", "TCR_EL1": "1a0000"})
            self.assertEqual(physical_address(report, va, slide), value)
            with self.assertRaises(ValueError):
                physical_address(report, va, slide + 4096)
            for i in range(3):
                broken = walk.copy()
                broken[i] = walk[i] | dict(descriptor_pa="0")
                span["pages"] = [page | dict(walk=broken)]
                with self.assertRaises(ValueError):
                    physical_address(report, va, slide)
            for change in (dict(accessed=False), dict(pxn=False), dict(leaf_bytes=16384),
                           dict(walk=[dict(descriptor="0")]), dict(virtual_address="0")):
                span["pages"] = [page | change]
                with self.assertRaises(ValueError):
                    physical_address(report, va, slide)

    def test_storage_dispatch(self):
        from storage_metadata import PURE, dispatch
        family = Mock()
        family.read.return_value = bytes(16)
        family.segments = [dict(name="__DATA_CONST", va=0, filesize=4096),
                           dict(name="__TEXT_EXEC", va=0x4000, filesize=4096)]
        symbols = {0x8000: ["___cxa_pure_virtual"], 0x8004: ["inherited"]}
        rows = {16 + 8 * i: (0x4000 if i < 14 else 0x8000 if i in PURE else 0x8004, 1)
                for i in range(190)}
        self.assertEqual(dispatch(family, rows, symbols), (0, 0x4000))
        for change in ({16: (0x4000, 0)}, {16: (0x8004, 1)}, {16 + 8 * 168: (0x8004, 1)},
                       {16 + 8 * 190: (0x4000, 1)}, {a + 2048: r for a, r in rows.items()}):
            with self.assertRaises(ValueError):
                dispatch(family, rows | change, symbols)

    def test_platform_rpc(self):
        compiler = os.environ.get("CXX") or shutil.which("c++")
        if not compiler:
            self.skipTest("Set CXX to a C++ compiler or Zig to test the host RPC harness")
        command = [compiler]
        if Path(compiler).stem == "zig":
            command.extend(["c++", "-nostdlib++", "-fno-rtti", "-fno-exceptions"])
        patch_path = ROOT / "os-profiles/ios-27.0.1-24A446/patches/xnu/madrid-platform-rpc.patch"
        body = [s[1:] for s in patch_path.read_text().splitlines() if s.startswith("+") and not s.startswith("+++")]
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "rpc.inc").write_text("\n".join(body) + "\n")
            exe = Path(tmp) / ("rpc.exe" if os.name == "nt" else "rpc")
            subprocess.run([*command, "-std=c++17", "-I", tmp, str(ROOT / "tools/test_platform_rpc.cpp"),
                            "-o", str(exe)], check=True)
            subprocess.run([str(exe)], check=True)

    def test_runtime_console(self):
        from platform_init import printed_args, console
        cmd = "-v madrid-log-args=1"
        line = "[    9.000145]: XNU boot arguments: " + cmd
        self.assertTrue(printed_args("other\n" + line + "\n", cmd))
        for bad in (line[:-1], line + " extra", line.replace("9.000145", "EFI"),
                    "DARWINBOOT: command line: " + cmd, cmd):
            self.assertFalse(printed_args(bad, cmd))
        msg = (line + "\nkprintf initialized\nDarwin Kernel Version 25.5.0:\n"
               "Serial mode specified: 00000003\ncpu_start() cpu: 0\n").encode()

        def read(magic=0x63061, used=len(msg), pointer=0x100, buf=msg):
            header = struct.pack("<IIIIQ", magic, 256, used, 0, pointer)
            return console(dict(memory={"10:18": header.hex()}, indirect_memory={
                "20:0:1000": dict(address="0x100", bytes=buf.hex())}), 16)

        self.assertEqual(read(), msg.decode())
        for changes in (dict(magic=1), dict(used=256), dict(used=0), dict(pointer=0x1100), dict(buf=msg[:-1])):
            with self.assertRaises(ValueError):
                read(**changes)

    def test_runtime_timer(self):
        from platform_init import check_frequency, check_progress
        hz = 62500000
        check_frequency(dict(cpu0=hz, cpu1=hz), hz)
        for bad in (dict(cpu0=hz), dict(cpu0=hz, cpu1=hz - 1), dict(cpu0=0, cpu1=0)):
            with self.assertRaises(ValueError):
                check_frequency(bad, hz)
        good = dict(_armcpu_registered=1, _armcpu_gic_ready=1, _armcpu_timer_interrupts=17,
                    _armcpu_irq_id=27, _armcpu_irq_phase=2, _processor_avail_count=2,
                    _armcpu_core_timer=(2 << 32) + 15, _sched_tick=418)
        self.assertEqual(check_progress(good), [15, 2])
        for changes in (dict(_armcpu_core_timer=17), dict(_processor_avail_count=1),
                        dict(_armcpu_timer_interrupts=18), dict(_sched_tick=1)):
            with self.assertRaises(ValueError):
                check_progress({**good, **changes})

    def test_scheduler_windows(self):
        from scheduler_trace import progress, check_windows, SCHEDULER, ROOT, STOP
        names = dict(enumerate((*SCHEDULER, ROOT, *STOP)))

        def event(cpu, name):
            return f"Trace {cpu}: 123 [00005104/{name:x}/00000031/ff028200]\n"

        both = "".join(event(cpu, i) for cpu in range(2) for i in (1, 2, 3))
        early = event(0, 0) * 7 + event(1, 0) + both + event(0, 4) + event(0, 0)
        late = both + event(0, 0) * 7 + event(1, 0)
        groups = progress(early + late, names)
        check_windows(groups)
        for index in (0, 1):
            for key in SCHEDULER:
                frozen = groups.copy()
                frozen[index] = {**groups[index], key: [17, 0]}
                with self.assertRaises(ValueError):
                    check_windows(frozen)
        self.assertIsNone(progress(early + late.replace("Trace 1", "Trace 0"), names))
        self.assertIsNone(progress(early, names))
        for bad in (event(0, 5), event(1, 6), event(2, 0), event(0, 7), "Trace ???"):
            with self.assertRaises(ValueError):
                progress(early + late + bad, names)

    def test_active_translations(self):
        from io import StringIO
        from scheduler_trace import translations
        names = ["_arm_init", "_PE_init_platform", "_thread_dispatch", "_rtclock_intr", "_BootArgs"]
        symbols = {name: 0x10000 + n * 16 for n, name in enumerate(names)}

        def query(start):
            replies = [{"QMP": {}}, {"event": "RESUME"}, {"return": {}}]
            replies.extend({"return": f"gpa: {start+n*16:#x}\r\n"} for n in range(len(names)))
            guest = Mock(stdin=StringIO(), stdout=StringIO("\n".join(map(json.dumps, replies))))
            return translations(guest, symbols, 0x10000, 0x2000)

        self.assertEqual(query(0x2000)["_BootArgs"], dict(va="0x10040", pa="0x2040"))
        with self.assertRaisesRegex(ValueError, "translation mismatch"):
            query(0x3000)

    def test_image4_kpi(self):
        import plistlib
        from binding_audit import compare_image4_kpi, image4_kpi
        from image4_registration import REGISTER

        def kernel(names):
            image = Mock()
            blob = plistlib.dumps({"SymbolsSets": [dict(CFBundleIdentifier="com.apple.kpi.private",
                                  CFBundleVersion="27.0.0", Symbols=[dict(SymbolName=n) for n in names])]},
                                  fmt=plistlib.FMT_BINARY)
            image.sections = [dict(segment="__LINKINFO", name="__symbolsets", va=0x1050, size=len(blob))]
            image.read.return_value = blob
            image.symbols.return_value = {0x2000: [REGISTER]}
            return image

        other = "_image4_v2_evaluate"
        stock, source = kernel([REGISTER, other]), kernel([REGISTER])
        result = compare_image4_kpi(stock, stock, source, source)
        self.assertEqual(result["absent_definitions"], [other])
        stock.read.assert_called_with(0x1050, stock.sections[0]["size"])
        for bad in (kernel([REGISTER, REGISTER]), kernel([other])):
            with self.assertRaises(ValueError):
                image4_kpi(bad)
        for inputs in ((stock, source, source, source), (stock, stock, source, stock)):
            with self.assertRaises(ValueError):
                compare_image4_kpi(*inputs)
        source.symbols.return_value = {}
        with self.assertRaises(ValueError):
            compare_image4_kpi(stock, stock, source, source)

    def test_image4_observation(self):
        from image4_registration import LEGACY, REGISTER, STATE, V2, registration
        modules = {LEGACY: Mock(), V2: Mock()}
        for i, module in enumerate(modules.values(), 1):
            regions = {i * 256: dict(segment="__TEXT_EXEC", name="__text"),
                       i * 256 + 64: dict(segment="__DATA_CONST", name="__const")}
            module.section.side_effect = regions.get
        symbols = {"_IOFindBSDRoot": 0x600, "_img4_interface_register": 0x300, REGISTER: 0x400, STATE: 0x500}
        events = [dict(pc="0x300", lr="0x104", x0="0x140"), dict(pc="0x400", lr="0x204", x0="0x240")]
        report = dict(boot_path="uefi-unixnu-darwinboot", qemu_accelerator="tcg", pc="0x600",
                      bounded_timeout_interrupted=False, trace_events=events,
                      memory={"500:8": struct.pack("<Q", 0x240).hex()})
        self.assertEqual(registration(report, symbols, modules)["stored_v2"], "0x240")
        for change in (dict(bounded_timeout_interrupted=True), dict(pc="0x400"),
                       dict(trace_events=events[:1]), dict(trace_events=[events[0]] * 2),
                       dict(trace_events=[events[0], events[1] | dict(lr="0x104")]),
                       dict(trace_events=[events[0], events[1] | dict(x0="0x140")]),
                       dict(memory={"500:8": struct.pack("<Q", 0x140).hex()})):
            with self.assertRaises(ValueError):
                registration(report | change, symbols, modules)

    def test_recorded_image4(self):
        from image4_registration import LEGACY, PAYLOAD, REGISTER, V2
        data = evidence("kernel-runtime")
        kpi = data["image4_kpi"]
        self.assertEqual(kpi["defined"], [REGISTER])
        self.assertEqual(set(kpi["source"]["declarations"]), {REGISTER})
        self.assertEqual(set(kpi["stock"]["declarations"]), {REGISTER, *kpi["absent_definitions"]})
        self.assertEqual(len(kpi["absent_definitions"]), 5)
        rows = data["image4_registrations"]
        expected = {(neg, r["page"]): r["sha256"][PAYLOAD]
                    for neg, inputs in ((True, data["controls"]), (False, data["candidates"])) for r in inputs}
        self.assertEqual({(r["control"], r["page"]): r["kernel"] for r in rows}, expected)
        all_rows = [*rows, data["rebuild_4k"]["registration"]]
        self.assertEqual(len({r["gdb_sha256"] for r in all_rows}), len(all_rows))
        for row in all_rows:
            self.assertFalse(row["monitor_services_verified"])
            self.assertEqual(row["stored_v2"], row["registrations"][V2]["argument"])
            self.assertNotEqual(row["stored_v2"], row["registrations"][LEGACY]["argument"])
            self.assertNotEqual(int(row["stored_v2"], 16), 0)

    def test_strict_replay(self):
        from binding_audit import check_replay
        from platform_init import TRAPS
        common = dict(inputs={}, reference_sha256="a", page_size=4096, closure=[], early_security_init={},
                      collection_slide="0x0", matcher_signature="sig")
        meta = dict(common, missing={}, stubbed=TRAPS)
        strict = dict(common, missing=TRAPS, stubbed={}, stub_symbol=None, mapping_complete=False)
        check_replay(meta, strict)
        for changes in ([{key: None} for key in common] +
                        [dict(missing={}), dict(stubbed=TRAPS), dict(stub_symbol="other"), dict(mapping_complete=True)]):
            with self.assertRaises(ValueError):
                check_replay(meta, {**strict, **changes})
        wrong = {"stray": {"0x21": 1}}
        with self.assertRaises(ValueError):
            check_replay({**meta, "stubbed": wrong}, {**strict, "missing": wrong})

    def test_diagnostic_policy(self):
        from kernel_platform import diagnostic_policy
        from platform_init import TRAPS
        report = dict(mapping_complete=True, missing={}, stubbed=TRAPS, loadable=False,
                      runtime_qualified=False)
        diagnostic_policy(report, TRAPS)
        for changes in (dict(missing={"owner": {}}), dict(stubbed={"other": {"0x10": 1}}),
                        dict(loadable=True), dict(runtime_qualified=True)):
            with self.assertRaises(ValueError):
                diagnostic_policy({**report, **changes}, TRAPS)

    def test_clock_progress(self):
        from platform_init import check_ticks
        check_ticks([23, 54, 55])
        for ticks in ([1, 2], [0, 2, 3], [1, 2, 2], [1, 4, 2]):
            with self.assertRaises(ValueError):
                check_ticks(ticks)

    def test_irq_phase_and_return(self):
        from platform_init import check_irq
        values = dict(_armcpu_registered=1, _armcpu_gic_ready=1, _armcpu_timer_interrupts=3,
                      _armcpu_irq_id=27, _armcpu_irq_phase=2, _armcpu_irq_drain_most=1)
        check_irq(values, 3)
        with self.assertRaises(ValueError):
            check_irq(values, 1, returned=True)
        for key in values.keys() - {"_armcpu_irq_drain_most"}:
            with self.assertRaises(ValueError):
                check_irq({**values, key: 0}, 3)
        check_irq(dict(values, _armcpu_irq_id=1023, _armcpu_irq_phase=0), 1, returned=True)

    def test_function_return(self):
        from platform_init import check_return
        d = dict(finished_function_entry="0x10", function_return_stack_matched=True,
                 pc="0x20", sp="0x30", function_return_target="0x20", function_entry_stack="0x30")
        check_return(d, 16)
        for changes in (dict(pc="0x10"), dict(sp="0x31"), dict(function_return_stack_matched=False)):
            with self.assertRaises(ValueError):
                check_return({**d, **changes}, 16)

    def test_uefi_log_is_not_kernel_output(self):
        from platform_init import console
        buf = b"DARWINBOOT: hand-off to the kernel"
        header = struct.pack("<IIIIQ", 0x63061, 131072, len(buf), 0, 0x80)
        d = dict(memory={"10:18": header.hex()},
                 indirect_memory={"20:0:1000": {"address": "0x80", "bytes": buf.hex()}})
        with self.assertRaisesRegex(ValueError, "kernel console"):
            console(d, 16)

    def test_platform_evidence(self):
        from platform_init import check_irq, check_ticks
        rows = evidence("platform-init")["results"]
        self.assertEqual([r["page"] for r in rows], [16384, 4096])
        for r in rows:
            check_ticks(r["ticks"])
            check_irq(r["first"], 1)
            check_irq(r["drained"], 1, returned=True)
            check_irq(r["third"], 3)
            self.assertEqual(r["counter_hz"], 62500000)
            self.assertEqual(r["native"], r["control"]["sha256"])
            self.assertEqual(int(r["control"]["far"], 16), int(r["control"]["x10"], 16) + 8)
            self.assertTrue(all(r["ipi"]["_armcpu_core_sgi"]))
            self.assertNotEqual(*r["pe_returns"])
            self.assertIn("Darwin Kernel Version 25.5.0", r["version"])


class LargeDiskTests(unittest.TestCase):
    def test_large_disk_panic_diagnostic(self):
        from qemu_entry import panic_reason
        class Guest:
            def read(self, address, length):
                return b"kmem_range_init: vm_map_store_lookup_hole() failing for claim"
        self.assertEqual(panic_reason(Guest(), 1), "kmem range allocation failed")

    def test_large_disk_capacity_and_adt(self):
        from qemu_disk import check_container, memory_bytes
        from qemu_entry import memory_disk
        size = 5244977152
        self.assertEqual(size & 0xffffffff, 950009856)
        header = bytes(32) + struct.pack("<4sIQ", b"NXSB", 4096, size // 4096)
        check_container(header, size)
        for bad in (size & 0xffffffff, size + 4096, 0):
            with self.assertRaises(ValueError):
                check_container(header, bad)
        adt = bytearray(struct.pack("<32sIQQ", b"RAMDisk", 16, 0, 0))
        start = 0x50000000
        self.assertEqual(memory_disk(adt, start, start + memory_bytes(size), size), start + size)
        self.assertEqual(struct.unpack_from("<QQ", adt, 36), (start, size))
        with self.assertRaises(ValueError):
            memory_bytes(16 << 30)

    def test_os_memory_budget(self):
        from qemu_disk import memory_args
        for page in (4096, 16384):
            args = memory_args("OS", page)
            self.assertEqual(args, [b"vm_compression_limit=%d" % ((256 << 20) // page),
                                    b"memorystatus_critical_threshold_mb=64"])
            for control in ("RestoreRamDisk", "Cryptex1,SystemOS"):
                self.assertEqual(memory_args(control, page), [])
        with self.assertRaises(ValueError):
            memory_args("OS", 8192)

    def test_readonly_disk_transport(self):
        from qemu_disk import devices
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            disk = p / "simulated volume,1.dmg"
            disk.write_bytes(bytes(16384))
            with patch("qemu_disk.subprocess.run") as build:
                cmd = devices("clang", p, disk, 0x50000000, 16384)
                self.assertTrue(build.call_args.kwargs["check"])
                node = json.loads(cmd[cmd.index("-blockdev") + 1])
                self.assertTrue(node["read-only"] and node["file"]["read-only"])
                self.assertEqual(node["file"]["filename"], str(disk.resolve()))
                with self.assertRaises(ValueError):
                    devices("clang", p, disk, 0x50000001, 16384)

    def test_large_disk_rejects_wrong_digest(self):
        from qemu_disk import volume
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            f = p / "os.dmg"
            f.write_bytes(bytes(32) + struct.pack("<4sIQ", b"NXSB", 4096, 4))
            with self.assertRaisesRegex(ValueError, "digest"):
                volume(f, p)


class IgnitionTests(unittest.TestCase):
    def setUp(self):
        from qemu_ignition import Sites
        self.sites = Sites(oid=1, handler=2, frame_size=16, dispatch_return=3,
                           close=4, close_return=5, gate=6, gate_return=7,
                           service_name=8, match=9, service=10, pairs={11: 12, 13: 14})
        self.svc = ["Exception return from AArch64 EL1 to AArch64 EL0 PC 0x4",
                    "Taking exception 2 [SVC] on CPU 0", "...from EL0 to EL1"]

    @staticmethod
    def frame(pc, x0=0, x1=0, lr=0, sp=64):
        return [f" PC={pc:x} X00={x0:x} X01={x1:x}", f"X30={lr:x} SP={sp:x}"]

    def test_matching_dictionary_and_return(self):
        from qemu_ignition import observe
        f = self.frame
        match = f(9, 8, lr=11) + f(11, 55)
        for wrong in (f(10, 56, lr=12), f(10, 55, lr=14), f(10, 55, lr=12, sp=80)):
            self.assertIsNone(observe(match + wrong, self.sites)["ioaes_wait_svc"])
        waiting = match + f(10, 55, lr=12) + f(12, 3, sp=80)
        report = observe(waiting, self.sites)
        self.assertEqual(report["ioaes_wait_svc"], 0)
        self.assertIsNone(report["ioaes_return_nonnull"])
        for value in (0, 9):
            self.assertIs(observe(waiting + f(12, value), self.sites)["ioaes_return_nonnull"],
                          bool(value))

    def test_gate_and_handler_have_separate_returns(self):
        from qemu_ignition import observe
        f = self.frame
        waiting = (f(4, 10, 11, 5) + self.svc + f(2, 1, lr=3)
                   + f(6, 10, 11, 7, 48) + f(7, sp=64) + f(3, sp=48))
        report = observe(waiting, self.sites)
        self.assertEqual(report["ignition_svc"], 1)
        self.assertTrue(report["same_gate_wait"])
        self.assertFalse(report["gate_return"])
        self.assertIsNone(report["handler_errno"])
        done = observe(waiting + f(7, sp=48) + f(3, 13), self.sites)
        self.assertTrue(done["gate_return"])
        self.assertEqual(done["handler_errno"], 13)

    def test_reject_unrelated_sysctl_and_gate(self):
        from qemu_ignition import observe
        f = self.frame
        for entry in (f(2, 9, lr=3), f(2, 1, lr=9), f(2, 1, lr=3, sp=0)):
            self.assertIsNone(observe(self.svc + entry + f(3), self.sites)["handler_errno"])
        before = f(4, 10, 11, 5) + self.svc + f(2, 1, lr=3)
        for gate in (f(6, 10, 12, 7, 48), f(6, 12, 11, 7, 48), f(6, 10, 11, 8, 48),
                     f(6, 10, 11, 7, 32), f(6, 10, 11, 7, 48)[:1] + f(0)):
            self.assertFalse(observe(before + gate, self.sites)["same_gate_wait"])


class RegistrationTests(unittest.TestCase):
    def test_reviewed_offset_changes_only(self):
        from kernel_inputs import offset_match
        name = "_proc_parent"
        base = [0xb9400000, 0xb9400001]
        moved = [word + 1024 for word in base]
        self.assertTrue(offset_match(name, moved, base))
        self.assertFalse(offset_match("_unknown", moved, base))
        for changed in ([moved[0], moved[1] + 1024], [moved[0] + 1, moved[1]],
                        [moved[0], base[1]], moved + [0]):
            self.assertFalse(offset_match(name, changed, base))

    def test_kprintf_only_allows_one_store_offset(self):
        from kernel_inputs import offset_match
        base = [0xb9000000] * 100
        shifted = base.copy()
        shifted[10] += 1024
        self.assertTrue(offset_match("_kprintf", shifted, base))
        shifted[11] += 1024
        self.assertFalse(offset_match("_kprintf", shifted, base))
        shifted[10] = base[10]
        shifted[11] += 1
        self.assertFalse(offset_match("_kprintf", shifted, base))

    def test_registration_rejects_changed_control_flow(self):
        from kernel_registration import same_body
        self.assertTrue(same_body([0x39000400], [0x39000000]))
        self.assertFalse(same_body([0x94000400], [0x94000000]))
        self.assertFalse(same_body([0x39000401], [0x39000000]))
        self.assertFalse(same_body([0x39000400] * 4, [0x39000000] * 4))


class GuestTests(unittest.TestCase):
    def test_apple_phandle_alias(self):
        from qemu_entry import apple_handles
        parent = struct.pack("<II", 0, 1)
        child = struct.pack("<II32sII", 1, 0, b"phandle", 4, 17)
        data = apple_handles(parent + child)
        self.assertEqual(data[8:12], struct.pack("<I", 2))
        self.assertTrue(data.endswith(struct.pack("<32sII", b"AAPL,phandle", 4, 17)))
        self.assertEqual(apple_handles(data), data)
        with self.assertRaises(ValueError):
            apple_handles(data + b"x")

    def test_guest_trace_exact_entry_and_stop(self):
        from qemu_entry import trace
        from unittest.mock import Mock
        image = Mock()
        image.read.return_value = b"image4 interface not available @%s:%d"
        log = ["0x18:", " PC=15 X00=0", " PC=14 X00=0", " PC=14 X00=0",
               " PC=18 X00=ff", " PC=1c X00=22"]
        points = {20: "_arm_init", 24: "_panic", 28: "_arm_vm_init"}
        self.assertEqual(trace(log, points, image),
                         (["_arm_init", "_panic"], "image4 interface not available"))
        image.read.assert_called_once_with(255, 64)
        image.read.return_value = b"private guest text"
        self.assertEqual(trace(log, points, image)[1], "unknown")

    def test_watchpoints_require_unique_symbols(self):
        from qemu_entry import MILESTONES, REGISTRATIONS, watchpoints
        layout = {"old": "10", "new": "20"}
        symbols = {i: [s] for i, s in enumerate(MILESTONES + REGISTRATIONS)}
        self.assertEqual(watchpoints(symbols, layout)[16], "_arm_init")
        symbols[99] = ["_panic"]
        with self.assertRaises(ValueError):
            watchpoints(symbols, layout)
        with self.assertRaises(ValueError):
            watchpoints({}, layout)

    def test_coretrust_before_trust_cache(self):
        from qemu_entry import MILESTONES, reached_coretrust
        self.assertFalse(reached_coretrust(MILESTONES))
        registration = "_coretrust_interface_register"
        self.assertTrue(reached_coretrust([*MILESTONES[:4], registration, *MILESTONES[4:]]))
        self.assertFalse(reached_coretrust([*MILESTONES, registration]))

    def test_registration_slot_requires_name_and_relocated_target(self):
        from qemu_dependencies import check_slots
        site = ("provider", 8, 0)
        functions = {"0x1": {"name": "_register", "native": "0x30"}}
        layout = {"old": "10", "new": "20"}
        expected = {"provider": "_register"}
        def check(after, names):
            return check_slots({site: 1}, after, functions, {48: names}, layout, expected)
        self.assertEqual(check({site: 64}, ["_register"]), expected)
        with self.assertRaises(ValueError):
            check({site: 48}, ["_register"])
        with self.assertRaises(ValueError):
            check({site: 64}, ["_other"])

    def test_apfs_registration_caller_and_disk_io(self):
        from qemu_entry import reached_apfs, trace
        points = {1: "_vfs_fsadd", 2: "_vfs_mountroot", 3: "_mdevopen", 4: "_mdevstrategy"}
        disk = ["PC=2 X00=0", "PC=3 X00=0", "PC=4 X00=0"]
        def observe(lines):
            return trace(lines, points, None, apfs_text=range(32, 64))[0]
        other = ["PC=1 X00=0", "X30=40"]
        self.assertFalse(reached_apfs(observe(other + disk), True))
        self.assertFalse(reached_apfs(observe(["PC=1 X00=0", *disk, "X30=20"]), True))
        seen = observe(other + ["PC=1 X00=0", "X30=20"] + disk)
        self.assertTrue(reached_apfs(seen, True))
        self.assertFalse(reached_apfs(seen[:-1], True))
        self.assertFalse(reached_apfs(seen + ["_panic"], True))

    def test_gate_abi_requires_second_argument(self):
        from kernel_providers import verify_gate_abi
        verify_gate_abi([0xb9401028, 0x52a000c9, 0x6a28013f], 0)
        with self.assertRaises(ValueError):
            verify_gate_abi([0xb9401008, 0x52a000c9, 0x6a28013f], 0)

    def test_mount_return_requires_caller_and_stack(self):
        from qemu_mount import mount_result
        points = {1: "_vfs_mountroot", 2: "vfs_mountroot return", 3: "_panic"}
        entry = [" PC=1 X00=00", "X30=2  SP=40"]
        self.assertIsNone(mount_result(entry + [" PC=3 X00=ff"], points))
        for status in (0, 19):
            lines = entry + [f" PC=2 X00={status:x}", "X30=1  SP=40"]
            self.assertEqual(mount_result(lines, points), status)
            for index, bad in [(1, "X30=4 SP=40"), (3, "X30=1 SP=50")]:
                with self.assertRaises(ValueError):
                    mount_result(lines[:index] + [bad] + lines[index+1:], points)

    def test_el0_supervisor_calls(self):
        from qemu_mount import user_calls
        svc = "Taking exception 2 [SVC] on CPU 0"
        ret = "Exception return from AArch64 EL1 to AArch64 EL0 PC 0x4"
        origin = "...from EL0 to EL1"
        self.assertEqual(user_calls([svc, origin, ret, svc, "...from EL1 to EL1"]), 0)
        self.assertEqual(user_calls([ret, svc, origin, ret, svc, origin]), 2)

    def test_free_import_wrapper(self):
        from kernel_providers import same_free_body
        for args in ([0xaa1603e1], [0xaa0103e0, 0xaa1603e1]):
            phone = [1, *args, 0x94000000, 2]
            reference = [1, 0xd503419f, *args, 0x94000000, 0xd503409f, 2]
            self.assertTrue(same_free_body(phone, reference))
            self.assertFalse(same_free_body(phone, reference[:-2] + [2]))
            self.assertFalse(same_free_body(phone, [0] + reference[1:]))
            self.assertFalse(same_free_body(phone, reference[:2] + [3] + reference[3:]))

    def test_unique_provider_interval(self):
        from kernel_providers import locate
        slots = {("driver", 64, i * 8): address for i, address in enumerate([10, 20, 30])}
        names = {10: "left", 30: "right"}
        self.assertEqual(locate(slots, names, "driver", "left", "right", 1),
                         [("driver", 64, 8)])
        with self.assertRaises(ValueError):
            locate(slots, names, "driver", "left", "other", 1)
        slots.update({("driver", 64, 32 + i * 8): a for i, a in enumerate([10, 40, 30])})
        with self.assertRaises(ValueError):
            locate(slots, names, "driver", "left", "right", 1)

    def test_amfi_requires_return_from_static_load(self):
        from qemu_entry import reached_amfi
        events = ["_coretrust_interface_register", "_img4_interface_register", "AMFI wrapper",
                  "_amfi_interface_register", "_amfi_core_entitlements_register",
                  "_trust_cache_runtime_init", "_load_static_trust_cache",
                  "_OSKextRemoveKextBootstrap", "_machine_lockdown"]
        self.assertTrue(reached_amfi(events))
        self.assertFalse(reached_amfi(events[:-1] + ["_panic"]))
        self.assertFalse(reached_amfi(events[:1] + events[2:]))
        events[2], events[3] = events[3], events[2]
        self.assertFalse(reached_amfi(events))

    def test_memory_disk_bounds(self):
        from qemu_entry import MD_BYTES, memory_disk
        tag = struct.pack("<32sI16x", b"RAMDisk", 16)
        adt = bytearray(tag)
        top = 0x8000
        end = top + MD_BYTES
        self.assertEqual(memory_disk(adt, top, end), end)
        self.assertEqual(struct.unpack_from("<QQ", adt, 36), (top, MD_BYTES))
        for data, start, limit in [(adt, top, end), (tag, top, end-1), (tag, top-1, end),
                                   (tag, 0, end), (tag*2, top, end), (b"", top, end)]:
            with self.assertRaises(ValueError):
                memory_disk(bytearray(data), start, limit)

    def test_memory_disk_trace(self):
        from qemu_entry import trace, reached_md0
        order = ["_IOFindBSDRoot", "_mdevadd", "_mdevlookup", "_vfs_mountroot", "_mdevopen"]
        points = dict(enumerate(order))
        log = ["PC=0 X00=0", "PC=1 X00=ffffffff X01=80", "X02=400 X03=0",
               "PC=2 X00=0", "PC=3 X00=0", "PC=4 X00=2000000"]
        seen, _ = trace(log, points, None, 0x80000)
        self.assertTrue(reached_md0(seen))
        self.assertFalse(reached_md0(seen[:-1]))
        self.assertFalse(reached_md0(seen + ["_panic"]))
        for index, bad in [(1, "PC=1 X00=ffffffff X01=81"), (2, "X02=100 X03=0"),
                           (3, "PC=2 X00=1")]:
            with self.assertRaises(ValueError):
                trace(log[:index] + [bad] + log[index+1:], points, None, 0x80000)

    def test_require_bsd_and_irq_paths(self):
        from qemu_entry import reached_root_search
        events = ["_machine_lockdown", "_PE_lockdown_iokit", "__ZN6ArmCpu6mapGicEv",
                  "_bsd_init", "_IOKitBSDInit", "_IOFindBSDRoot",
                  "__ZN6ArmCpu9enableGicEv", "__ZN6ArmCpu9interruptEv", "_rtclock_intr"]
        self.assertTrue(reached_root_search(events))
        self.assertTrue(reached_root_search(events[:3] + events[6:] + events[3:6]))
        self.assertFalse(reached_root_search(events + ["_panic"]))
        for i in range(len(events)):
            self.assertFalse(reached_root_search(events[:i] + events[i+1:]))
        events[3], events[4] = events[4], events[3]
        self.assertFalse(reached_root_search(events))

    def test_platform_policy(self):
        profile = ROOT / "profiles/os/ios-26.5-23F77/profile.toml"
        self.assertEqual(tomllib.loads(profile.read_text())["adt"]["chosen"]["u32"]["amfi-only-platform-code"], 1)
        for source in (profile, ROOT / "board.toml"):
            self.assertNotIn("vmm-present", source.read_text())

    def test_provider_targets_counted_once(self):
        from qemu_dependencies import counts
        gaps = {"a": {"x": 2}, "b": {"x": 1}, "c": {"y": 1}}
        self.assertEqual(counts(gaps, {"a", "b"}),
                         {"references": 3, "targets": 1, "owners": {"a": 2, "b": 1}})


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
        self.assertRegex(phone["ipsw"]["sha256"], r"^[0-9a-f]{64}$")

    def test_fileset_inputs(self):
        profile = ROOT / "profiles/os/ios-26.5-23F77/profile.toml"
        spec = tomllib.loads(profile.read_text(encoding="utf8"))["kernel"]["prelink"]
        self.assertEqual(spec["tool"], "kits/XnuPrelink/emit_prelink.py")
        self.assertEqual(spec["kernelcache_sha256"],
                         "68abc4f433d537034b1db928f2dc860bf9127c598f29b49020d49c61543db712")
        self.assertNotIn("slide", spec)
        self.assertNotIn("early_security_init", spec)
        self.assertNotIn("--allow-missing", spec["extra_args"])
        self.assertIn("--fileset-reference", spec["extra_args"])
        self.assertIn("com.apple.kec.Libm", spec["roots"])
        self.assertIn("com.apple.kext.CoreTrust", spec["roots"])
        self.assertIn("com.apple.security.AppleImage4", spec["roots"])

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

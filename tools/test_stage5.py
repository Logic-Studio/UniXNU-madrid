"""Regression tests for the Madrid QEMU evidence reader. No guest artifacts needed."""
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest

import stage5 as s


class Handoff(unittest.TestCase):
    def setUp(self):
        self.uart = f"""UNIXNU: config: loaded
UNIXNU: config: 1 entries, 1 drivers, 0 dt patches, 0 acpi tables, 0 slices, 0 kits loaded, 0 skipped
DARWINBOOT: loader v2 installed EL1
UNIXNU: menu: shown 1 entries
UNIXNU: menu: timeout, booting default 0
UNIXNU: boot: entry 'madrid'
DARWINBOOT: command line: {s.BOOT_ARGS}
DARWINBOOT: video base=0x46220000 display=1 row=3200 width=800 height=600 depth=32
DARWINBOOT: ARM64 va=0xfffffff007004000 pa=0x49004000 args=0x4a85c000 entry=0x4952d490 owned=0x20000000
DARWINBOOT: inputs validated
DARWINBOOT: hand-off to the kernel"""
        args = bytearray(0x480)
        struct.pack_into("<HH4xQQQ", args, 0, 2, 2, 0xfffffff007004000, 0x49004000, 512 << 20)
        struct.pack_into("<I", args, 104, 12552)
        args[108:108 + len(s.BOOT_ARGS)] = s.BOOT_ARGS.encode()
        self.entry = dict(x0=hex(0xfffffff007004000 + 0x4a85c000 - 0x49004000), pstate="0x3c4",
                          qemu_memory_mib=2048, qemu_cpu_model="cortex-a710", qemu_accelerator="tcg",
                          pc="0xfffffff007bec468", entry_regions={"0:0:480": {"bytes": args.hex()}},
                          system_registers=dict(TCR_EL1="0x800226519a511", SCTLR_EL1="0xfc54793d",
                                                TTBR0_EL1="0x491bc000", TTBR1_EL1="0x491c0000",
                                                CNTFRQ_EL0="0x3b9aca0"))

    def test_decode(self):
        self.assertEqual(s.check_entry(self.entry, self.uart, 12552)["clock_hz"], 62500000)

    def test_wrong_entry(self):
        for field in ["pstate", "x0"]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                s.check_entry({**self.entry, field: "0x8"}, self.uart, 12552)
        with self.assertRaises(ValueError):
            s.check_entry(self.entry, self.uart, 12551)

    def test_missing_transition(self):
        with self.assertRaises(ValueError):
            s.check_entry(self.entry, self.uart.replace("menu: timeout", "menu: cancelled"), 12552)

    def test_mmu_or_clock(self):
        for reg in self.entry["system_registers"]:
            changed = {**self.entry["system_registers"], reg: "0x0"}
            with self.subTest(reg=reg), self.assertRaises(ValueError):
                s.check_entry({**self.entry, "system_registers": changed}, self.uart, 12552)


class Artifacts(unittest.TestCase):
    def test_kernel_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            kernel = Path(tmp) / "kernel.macho"
            kernel.write_bytes(struct.pack("<IIII", 0xfeedfacf, 0x100000c, 2, 2))
            meta = dict(mode="native-only", format="MH_EXECUTE", prelink_skipped=True,
                        kernelcache_kexts_added=False, candidate_bytes=16,
                        candidate_sha256=s.sha(kernel), native_sha256=s.sha(kernel))
            kernel.with_suffix(".json").write_text(json.dumps(meta))
            s.check_native(kernel)
            kernel.write_bytes(bytes(16))
            with self.assertRaisesRegex(ValueError, "data mismatch"):
                s.check_native(kernel)

    def test_reference_provenance(self):
        from collection import check_reference
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kernel = root / "native"
            kernel.mkdir()
            ref = root / "mach.release.bcm2837.unstripped.noctf"
            ref.write_bytes(b"Reference")
            for name in ["device.txt", "upstream.txt", "modules.txt"]:
                (root / name).write_text(name)
                (kernel / name).write_text(name)
            manifest = "".join(f"{s.sha(path)}  {path.name}\n" for path in root.iterdir() if path.is_file())
            (root / "SHA256SUMS").write_text(manifest)
            check_reference(kernel, ref)
            (kernel / "device.txt").write_text("another commit")
            with self.assertRaisesRegex(ValueError, "mixed reference inputs"):
                check_reference(kernel, ref)
            (kernel / "device.txt").write_text("device.txt")
            ref.write_bytes(b"Modified")
            with self.assertRaisesRegex(ValueError, "wrong RELEASE file"):
                check_reference(kernel, ref)

    def test_reference_profile_pair(self):
        from collection import check_reference
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kernel = root / "native"
            kernel.mkdir()
            ref = root / "mach.release.bcm2837.unstripped.noctf"
            ref.write_bytes(b"RELEASE")
            for name in ("device.txt", "upstream.txt", "modules.txt"):
                for folder in (root, kernel):
                    (folder / name).write_bytes(name.encode())
            inputs = ("kernel.macho", "kernel.json", "status.json")
            for name in inputs:
                (kernel / name).write_bytes(name.encode())

            def record(folder):
                rows = [f"{s.sha(p)}  {p.name}\n" for p in folder.iterdir()
                        if p.is_file() and p.name != "SHA256SUMS"]
                (folder / "SHA256SUMS").write_text("".join(rows))

            pair = "native-inputs.sha256"
            for folder in (root, kernel):
                (folder / pair).write_text("".join(f"{s.sha(kernel / name)}  {name}\n" for name in inputs))
                record(folder)
            check_reference(kernel, ref)
            for name in inputs:
                with self.subTest(name=name):
                    (kernel / name).write_bytes(b"another build")
                    record(kernel)
                    with self.assertRaisesRegex(ValueError, "stale native"):
                        check_reference(kernel, ref)
                    (kernel / name).write_bytes(name.encode())
                    record(kernel)
            (root / pair).write_text("another OS")
            record(root)
            with self.assertRaisesRegex(ValueError, "mixed native"):
                check_reference(kernel, ref)
            (root / pair).unlink()
            record(root)
            with self.assertRaisesRegex(ValueError, "missing native"):
                check_reference(kernel, ref)

    def test_console(self):
        report = {"memory": {"10:18": struct.pack("<IIIIQ", 0x63061, 16384, 4, 0, 0x1200).hex()},
                  "indirect_memory": {"20:0:1000": {"address": "0x1200", "bytes": b"XNU\n".hex()}}}
        self.assertEqual(s.console(report, 16), "XNU\n")
        report["indirect_memory"]["20:0:1000"]["address"] = "0x100"
        with self.assertRaises(ValueError):
            s.console(report, 16)


class Platform(unittest.TestCase):
    def test_arm64_context_switch(self):
        names = {"rtclock_intr": 16, "machine_switch_context": 32}
        old, new = "0xfffffff400010000", "0xfffffff400020000"
        report = dict(primary_start_event={"pc": "0x10"}, pc="0x20", skipped_target_hits=0,
                      x0=old, x1="0x0", x2=new,
                      entry_regions={"0:0:10": {"address": old, "bytes": "00" * 16},
                                     "2:0:10": {"address": new, "bytes": "01" * 16}})
        self.assertEqual(s.context_switch(report, names)["argument_registers"], ["x0", "x2"])
        for case in [dict(x0="0x0"), dict(x2="0x0"), dict(pc="0x21"), dict(skipped_target_hits=1),
                     dict(x0=new), dict(x1=new, x2="0x0"), dict(primary_start_event={"pc": "0x11"})]:
            with self.subTest(case=case), self.assertRaises(ValueError):
                s.context_switch({**report, **case}, names)
        report["entry_regions"]["2:0:10"]["bytes"] = "00" * 15
        with self.assertRaises(ValueError):
            s.context_switch(report, names)
        report["entry_regions"]["2:0:10"] = report["entry_regions"]["0:0:10"]
        with self.assertRaisesRegex(ValueError, "switch to self"):
            s.context_switch({**report, "x2": old}, names)

    def test_virt_ipi_mode(self):
        for option in ("armcpu-self-ipi=1", "armcpu-spi-ipi=0"):
            prefix = option.split("=")[0] + "="
            self.assertEqual([arg for arg in s.BOOT_ARGS.split() if arg.startswith(prefix)], [option])
        modes = {"_ZL8gSelfIpi": 1, "_ZL7gSpiIpi": 0}
        s.validate_sgi_mode(modes)
        for wrong in [{"_ZL8gSelfIpi": 1}, {"_ZL7gSpiIpi": 0},
                      dict(modes, _ZL8gSelfIpi=0), dict(modes, _ZL7gSpiIpi=1)]:
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "SGI self-IPI"):
                s.validate_sgi_mode(wrong)

    def test_virt_ipi_delivery(self):
        state = {"armcpu_core_sgi": [1] * 8, "armcpu_ipi_sent": 8}
        s.validate_ipi_delivery(state, 8)
        for wrong in [dict(state, armcpu_ipi_sent=7), dict(state, armcpu_core_sgi=[1] * 7),
                      dict(state, armcpu_core_sgi=[8] + [0] * 7)]:
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "per-core"):
                s.validate_ipi_delivery(wrong, 8)

    def test_virt_ipi_input_manifests(self):
        def digest(record):
            raw = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode()
            return hashlib.sha256(raw).hexdigest()

        data = json.loads((s.ROOT / "evidence/qemu-ipi.json").read_bytes())
        pair = data["pair"]
        key = "EFI/UniXNU/unixnu.toml"
        adt = "EFI/UniXNU/Payloads/kernel.macho.adt"
        for mode, menu in (("default", data["esp"][key]), ("sgi", pair["sgi_menu"])):
            run = pair[mode]
            inputs = run["inputs"]
            self.assertEqual(inputs["esp"], {**data["esp"], key: menu})
            self.assertEqual((inputs["edk2"], inputs["cpus"]), (data["edk2"], 8))
            self.assertRegex(inputs["seed_sha256"], r"^[0-9a-f]{64}$")
            self.assertEqual(digest(inputs), run["inputs_sha256"])
            self.assertIs(run["unchanged"], True)
            result = {k: run[k] for k in ("inputs_sha256", "stop", "uart", "unchanged")}
            self.assertEqual(digest(result), run["result_sha256"])
        left, right = (pair[mode]["inputs"] for mode in ("default", "sgi"))
        self.assertEqual(left["esp"][adt], right["esp"][adt])
        self.assertEqual(left["seed_sha256"], right["seed_sha256"])
        self.assertNotEqual(pair["default"]["stop"], pair["sgi"]["stop"])

    def test_virt_ipi_pair(self):
        data = json.loads((s.ROOT / "evidence/qemu-ipi.json").read_bytes())
        pair, cpus = data["pair"], data["cpus"]
        self.assertEqual(cpus, 8)
        self.assertEqual(data["gic"]["num_irq"], 32 * (1 + (data["gic"]["typer"] & 31)))
        self.assertLess(data["gic"]["num_irq"], 1004)
        self.assertEqual(pair["append"], "armcpu-spi-ipi=0")
        self.assertNotEqual(pair["sgi_menu"], data["esp"]["EFI/UniXNU/unixnu.toml"])
        self.assertEqual(pair["default"]["_ZL7gSpiIpi"], 1)
        self.assertEqual(pair["default"]["armcpu_ipi_sent"], cpus)
        self.assertEqual(pair["default"]["armcpu_core_sgi"], [0] * cpus)
        s.validate_sgi_mode(pair["sgi"])
        s.validate_ipi_delivery(pair["sgi"], cpus)
        self.assertEqual(len({r["report"] for r in data["extended"]}), 2)
        for run in data["extended"]:
            self.assertTrue(run["distinct_threads"])
            self.assertEqual(run["boots"], 5)
            for n in (9, 17):
                state = run[f"timer_{n}"]
                s.validate_sgi_mode(state)
                s.validate_ipi_delivery(state, cpus)
                self.assertEqual(state["armcpu_irq_id"], 27)
                self.assertGreaterEqual(state["armcpu_timer_interrupts"], n)

    def test_post_startup_does_not_reclassify_early_failure(self):
        data = json.loads((s.ROOT / "evidence/qemu-ipi.json").read_bytes())
        early = data["concurrent"]
        self.assertEqual((early["status"], early["timer_hits"], early["cpus"], early["online_mask"]),
                         ("incomplete CPU online set", 9, 4, 15))
        self.assertEqual(data["after_smp"][0]["adt"], early["adt"])
        seen = {early["stop"]}
        for probe in data["after_smp"]:
            self.assertEqual([row["hits"] for row in probe["samples"]], [9, 17])
            for row in probe["samples"]:
                self.assertNotIn(row["stop"], seen)
                seen.add(row["stop"])
                s.validate_convergence(row["state"], 8, row["hits"])
        good = data["after_smp"][0]["samples"][0]["state"]
        for k, bad in (("_ZL12gSmpSpiReady", 0), ("_ZL19gExpectedOnlineMask", 15),
                       ("_ZZN6ArmCpu11startThreadEPviE7started", 6), ("armcpu_irq_id", 0),
                       ("armcpu_timer_interrupts", 8), ("_ZL7gSpiIpi", 1),
                       ("armcpu_core_sgi", [1] * 7 + [0]), ("processor_avail_count", 4)):
            with self.subTest(field=k), self.assertRaises(ValueError):
                s.validate_convergence({**good, k: bad}, 8, 9)

    def test_vmm_only_on_qemu(self):
        root = "/device-tree"
        virt = {"compatible": b"linux,dummy-virt\0"}
        value = struct.pack("<I", 1)
        s.check_qemu_vmm({root: virt, root + "/defaults": {"vmm-present": value}})
        for props, key in [(virt, None), (virt, bytes(4)), (virt, b"\x01"),
                           (virt, value[::-1]), ({"compatible": b"xiaomi,madrid\0"}, value)]:
            with self.subTest(props=props, value=key), self.assertRaises(ValueError):
                s.check_qemu_vmm({root: props, root + "/defaults": {"vmm-present": key},
                                  root + "/chosen": {"vmm-present": value}})

    def test_vmm_evidence(self):
        report = json.loads((s.ROOT / "evidence/qemu-vmm.json").read_bytes())
        pair = report["experiment"]
        self.assertTrue(pair["same_random_seed"])
        self.assertNotEqual(pair["novmm01"]["adt_sha256"], pair["vmm01"]["adt_sha256"])
        self.assertIn("No PMGR?", pair["novmm01"]["stop"])
        self.assertIn("Failed to mount root device", pair["vmm01"]["stop"])
        self.assertTrue(report["timer_17"] and report["distinct_threads"])
        self.assertEqual(report["dispatch_hits_after_timer"], 8)
        self.assertEqual(report["extended"]["processor_avail_count"], 8)
        self.assertGreaterEqual(report["extended"]["armcpu_timer_interrupts"], 17)
        self.assertEqual(set(report["traces"]), {"arm_init-0", "IOFindBSDRoot-0",
                         "rtclock_intr-8", "thread_dispatch-7", "rtclock_intr-16"})

    def test_published_checkpoints(self):
        folder = s.ROOT / "evidence"
        proof = json.loads((folder / "stage5.json").read_bytes())
        stop = json.loads((folder / "pmgr-stop.json").read_bytes())
        control = json.loads((folder / "native-control.json").read_bytes())
        self.assertTrue(proof["qemu_stage5"])
        self.assertFalse(control["stage5"])
        self.assertIn("image4 interface not available", control["message"])
        self.assertEqual(proof["cpus"], 8)
        self.assertEqual(proof["console"]["boot_args"], proof["handoff"]["command"])
        self.assertEqual(proof["providers"][-1], "trust_cache_runtime_init")
        self.assertEqual(set(proof["providers"][:-1]), set(s.PROVIDERS))
        self.assertEqual(proof["dispatch_hits_after_timer"], 3)
        self.assertEqual(len(proof["traces"]), 4)
        self.assertEqual(len(proof["esp"]), 6)
        self.assertEqual(proof["handoff"]["page_bytes"], 16384)
        self.assertEqual(proof["handoff"]["clock_hz"], 62500000)
        s.validate_runtime(proof)
        # Never lose the later failure when refreshing the platform proof.
        extended = stop["extended_stage5_run"]
        self.assertEqual(extended["esp"], proof["esp"])
        self.assertEqual(stop["build"], proof["build"])
        self.assertFalse(proof["timer_17"])
        self.assertIn("No PMGR?", extended["message"])
        self.assertLess(extended["timer_breakpoints_skipped"], 17)
        self.assertEqual({k: len(v) for k, v in proof["prelink"]["stubbed"].items()},
                         {"com.apple.security.Image4": 4, "com.apple.driver.AppleARMPlatform": 1})

    def test_console_origin(self):
        version = "[ 8.0]: Darwin Kernel Version 25.5.0: test\n"
        line = "[ 8.1]: XNU boot arguments: " + s.BOOT_ARGS
        self.assertEqual(s.kernel_log(version + line)["boot_args"], s.BOOT_ARGS)
        for sample in [version, line, version + line[:-1], version + "DARWINBOOT: command line: " + s.BOOT_ARGS]:
            with self.subTest(sample=sample), self.assertRaises(ValueError):
                s.kernel_log(sample)

    def test_providers(self):
        keys = [*s.PROVIDERS, "trust_cache_runtime_init", *s.PROVIDERS.values()]
        names = {key: n * 8 for n, key in enumerate(keys, start=10)}
        report = {"memory": {}, "trace_events": []}
        for value, (routine, slot) in enumerate(s.PROVIDERS.items(), start=11):
            report["trace_events"].append({"pc": hex(names[routine]), "x0": hex(value)})
            report["memory"][f"{names[slot]:x}:8"] = struct.pack("<Q", value).hex()
        names["amfi_darwin26"] = 0x1280
        report["memory"][f"{names['amfi']:x}:8"] = struct.pack("<Q", names["amfi_darwin26"]).hex()
        report["trace_events"].append({"pc": hex(names["trust_cache_runtime_init"])})
        self.assertEqual(len(s.registrations(report, names)), 4)
        bad_order = {**report, "trace_events": list(reversed(report["trace_events"]))}
        with self.assertRaises(ValueError):
            s.registrations(bad_order, names)
        report["memory"][f"{names['img4if']:x}:8"] = "00" * 8
        with self.assertRaises(ValueError):
            s.registrations(report, names)

    def test_prohibited_diagnostic_fallback(self):
        from collection import AMFI, TRAP, validate_report
        report = dict(missing={}, mapping_complete=True, page_size=16384, collection_slide="0x0",
                      runtime_qualified=False, loadable=False, stub_symbol=TRAP, stubbed={},
                      closure=[AMFI, "com.apple.security.AppleImage4", "com.apple.security.Image4"])
        validate_report(report, {})
        for change in [dict(stubbed={"foreign": {"0x0": 1}}), dict(missing={"x": 1}),
                       dict(stub_symbol="return_success"), dict(closure=[AMFI]), dict(page_size=4096)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_report({**report, **change}, {})

    def test_cpu_start(self):
        state = dict.fromkeys(s.COUNTERS, 1)
        state.update(_ZL15gCoreOnlineMask=255, armcpu_smp_running=7, armcpu_ipi_sent=8, sched_tick=2,
                     armdt_platform_cpu_count=8, processor_avail_count=8, armcpu_smp_conduit=2,
                     armcpu_smp_seen_mpidr=list(range(8)), armcpu_smp_fail=[0] * 8,
                     armcpu_smp_step=[7] * 8, armcpu_smp_psci_rc=[0] * 8,
                     armcpu_core_sgi=[1] * 8, armcpu_core_timer=[3] * 8, armcpu_irq_id=27, armcpu_irq_phase=2,
                     armcpu_timer_interrupts=24)
        result = dict(cpus=8, timer_hits=9, timer=state, scheduler=state, distinct_threads=True)
        s.validate_runtime(result)
        for change in [dict(_ZL15gCoreOnlineMask=127), dict(armcpu_smp_running=6),
                       dict(armcpu_smp_step=[6] * 8), dict(armcpu_smp_fail=[1] * 8),
                       dict(armcpu_gic_ready=0), dict(armcpu_core_timer=[0] * 8),
                       dict(armdt_platform_nvram_proxy=0), dict(armcpu_smp_conduit=1)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                s.validate_runtime({**result, "timer": {**state, **change}})
        with self.assertRaises(ValueError):
            s.validate_runtime({**result, "distinct_threads": False})


class RestoreDependencies(unittest.TestCase):
    def test_codeless_bundle_adds_no_machine_code(self):
        import restore_dependencies as deps
        hid, family = deps.HID, deps.FAMILY
        bundle = dict(CFBundleIdentifier=hid, _CodelessKextBundlePath="Test.kext",
                      IOKitPersonalities={"test": {"CFBundleIdentifierKernel": family}})
        roots = [hid, family]
        metadata = [bundle, dict(CFBundleIdentifier=family)]

        def compare(rows, files=None, closure=None, reduced=None):
            return deps.compare(roots, rows, {family} if files is None else files,
                                set(roots) if closure is None else closure,
                                {family} if reduced is None else reduced)

        measured = compare(metadata)
        self.assertEqual((measured["closure"], measured["fileset_entries"], measured["new_fileset_entries"]),
                         (2, 1, 0))
        self.assertEqual(measured["matching_targets"], {family: 1})
        for incomplete in (metadata[1:], metadata + [bundle]):
            with self.assertRaises(ValueError):
                compare(incomplete)
        for change in (dict(CFBundleExecutable="unexpected"), dict(_CodelessKextBundlePath=""),
                       dict(IOKitPersonalities={}), dict(IOKitPersonalities={"bad": "unknown"}),
                       dict(IOKitPersonalities={"other": {"CFBundleIdentifier": "missing"}})):
            with self.subTest(change=change), self.assertRaises(ValueError):
                compare([dict(bundle, **change), metadata[1]])
        for kwargs in (dict(files=set(roots)), dict(files=set()), dict(closure={family}),
                       dict(reduced=set(roots)), dict(reduced=set())):
            with self.assertRaises(ValueError):
                compare(metadata, **kwargs)

    def test_five_original_collections(self):
        import restore_dependencies as deps
        folder = deps.ROOT / "evidence"
        data = json.loads((folder / "restore-dependencies.json").read_bytes())
        self.assertEqual(data["scope"], "metadata")
        self.assertEqual(tuple(data["components"]), deps.COMPONENTS)
        self.assertEqual(data["upstream"], json.loads((folder / "restore-variants.json").read_bytes())["upstream"])
        rows = data["results"]
        self.assertEqual(set(rows), {"D93AP-23F77", "J820AP-23F84", "D93AP-24A446",
                                     "J820AP-24A446", "V57AP-24A446"})
        for key in ("cache", "kernel_uuid_sha256"):
            self.assertEqual(len({r[key] for r in rows.values()}), 5)
        for name, row in rows.items():
            latest = name.endswith("24A446")
            self.assertEqual(row["comparison"], deps.PROFILES[int(latest)])
            self.assertEqual(row["roots"], 31)
            self.assertEqual(row["codeless_root"], deps.HID)
            self.assertEqual(row["matching_targets"], {deps.FAMILY: 11})
            self.assertEqual(row["closure"] - row["without_hid"], 1)
            self.assertEqual(row["new_fileset_entries"], 0)
            self.assertEqual((row["closure"], row["fileset_entries"]), (39, 31) if latest else (38, 30))
            self.assertEqual(row["no_entry"], [] if latest else ["com.apple.security.Image4"])
        self.assertEqual(len({r["component_uuids_sha256"] for k, r in rows.items() if k.endswith("24A446")}), 1)

    def test_full_roots_and_storage_share_the_same_build(self):
        folder = Path(__file__).resolve().parents[1] / "evidence"
        strict = json.loads((folder / "d93-profile-roots.json").read_bytes())
        storage = json.loads((folder / "root-io.json").read_bytes())["host_strict"]
        matched, = (row for row in storage if row["workflow"] == strict["workflow"])
        for name in ("source", "native", "reference"):
            self.assertEqual(strict[name], matched[name])
        self.assertEqual(strict["storage_report"], matched["prelink"])
        self.assertEqual(strict["storage"]["owners"], matched["unresolved"])
        self.assertIsNone(strict["stock_layout"]["mapping_complete"])
        self.assertIs(strict["stock_layout"]["report"], False)
        self.assertEqual(strict["stock_layout"]["conflict"], "__DATA_CONST")
        self.assertEqual((strict["roots"], strict["closure"], strict["fileset_entries"]), (31, 39, 31))
        self.assertEqual(strict["page_size"], 16384)
        full = strict["madrid_layout"]
        self.assertEqual((full["targets"], full["uses"]), (40, 51))
        self.assertEqual(sum(full["owners"].values()), full["uses"])
        self.assertEqual(full["owners"]["com.apple.security.Image4"], 4)
        self.assertEqual(strict["generated_stubs"], 0)
        for field in ("mapping_complete", "retained_image", "boot_attempted"):
            self.assertIs(strict[field], False)


if __name__ == "__main__":
    unittest.main()

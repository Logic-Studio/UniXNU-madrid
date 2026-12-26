"""Synthetic host checks and consistency tests for D93AP user-space observations."""
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import struct
import unittest

import launchd_integrity as integrity
import launchd_jobs as jobs
import process_layout as layout
import process_trace as trace

EVIDENCE = Path(__file__).resolve().parents[1] / "evidence"


class Jobs(unittest.TestCase):
    def test_explicit_program_precedes_argv(self):
        self.assertEqual(jobs.program(dict(Program="/a", ProgramArguments=["/b"])), "/a")
        self.assertEqual(jobs.program(dict(ProgramArguments=["/b", "-c"])), "/b")
        for path in ("", "/", "//a", "/a//b", "relative", "/a/./b", "/a/../b", "/a:b", "/a\0b", "/a\\b"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                jobs.program(dict(Program=path, ProgramArguments=["/b"]))

    def test_cache_keys_are_paths(self):
        a, b = (f"/System/Library/LaunchDaemons/{k}.plist" for k in ("first", "second"))
        common = dict(Label="example", RunAtLoad=True, Events=[{"event": True}])
        cache = {a: dict(common, Program="/a"), b: dict(common, Program="/b", Disabled=True)}
        physical = deepcopy(cache)
        physical[b]["Events"] = [{"event": 1}]
        physical["non-job"] = {}
        summary, programs, selected = jobs.summarize(cache, physical)
        self.assertEqual((programs, selected), ({"/a", "/b"}, {"/a"}))
        self.assertEqual(summary["other_files"], ["non-job"])
        self.assertEqual(summary["repeated_labels"], {"example": 2})
        self.assertEqual(summary["differing_keys"], {b: ["Events"]})
        physical[a]["Program"] = "/other"
        with self.assertRaises(ValueError):
            jobs.summarize(cache, physical)
        del physical[a]
        with self.assertRaises(ValueError):
            jobs.summarize(cache, physical)

    def test_plist_sharing_is_irrelevant(self):
        pair = [{"a": [True, 2]}] * 2
        self.assertTrue(jobs.same_value(pair, [{"a": [True, 2]}, {"a": [True, 2]}]))
        self.assertFalse(jobs.same_value(pair, [{"a": [1, 2]}, {"a": [True, 2]}]))

    def test_arm64e_slice_bounds(self):
        data = bytearray(49152)
        struct.pack_into(">2I", data, 0, 0xcafebabe, 2)
        for pos, sub, off in ((8, 0, 16384), (28, 0x80000002, 32768)):
            struct.pack_into(">5I", data, pos, 0x100000c, sub, off, 16384, 14)
            struct.pack_into("<4I", data, off, 0xfeedfacf, 0x100000c, sub, 2)
        self.assertEqual(jobs.app_header(data), data[32768:32800])
        for pos, word in ((4, 3), (16, 0), (24, 15), (32, 0), (36, 16384), (40, 16385), (44, 13), (32768, 1)):
            bad = bytearray(data)
            struct.pack_into(">I", bad, pos, word)
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                jobs.app_header(bad)

    def test_outside_cache_is_not_necessarily_missing(self):
        images = {"/a": dict(sha256="d" * 64, dependencies={"/absent": "required", "/cache": "required",
                                                           "/loose": "required", "/optional": "weak"})}
        result = jobs.dependencies(images, {"/cache"}, {"/loose"})
        self.assertEqual((result["required"], result["cache_hits"], result["loose_hits"]), (3, 1, 1))
        self.assertEqual(result["required_unresolved"], ["/absent"])
        self.assertEqual(result["weak_unresolved"], ["/optional"])
        self.assertEqual(result["weak_misses"], 1)

    def test_original_files(self):
        result = json.loads((EVIDENCE / "launchd-jobs.json").read_bytes())
        self.assertEqual((result["inspection"], result["build"]), ("offline", "24A446"))
        summary, deps = result["summary"], result["startup"]
        self.assertEqual((summary["declarations"], summary["labels"], summary["equal_plists"]), (729, 724, 726))
        self.assertEqual(sum(summary["folders"].values()), summary["declarations"])
        self.assertEqual(sum(result["available"].values()) + len(result["unresolved"]), summary["program_paths"])
        self.assertEqual((summary["run_at_load"], summary["selected_programs"] + 2), (55, deps["programs"]))
        self.assertEqual((deps["programs"], deps["edges"], deps["required"]), (52, 1924, 1371))
        self.assertEqual(deps["required_unresolved"], [])
        self.assertEqual(deps["cache_hits"] + deps["loose_hits"] + deps["weak_misses"], deps["edges"])
        self.assertEqual((result["mapped_cache_libraries"], result["mapped_subcaches"]), (608, 33))
        self.assertEqual(result["volumes"]["AppOS"], jobs.APP_HASH)
        original = json.loads((EVIDENCE / "root-handoff.json").read_bytes())
        signed = result["integrity"]
        self.assertEqual(signed["trustcache"], original["sidecars"]["TrustCache"]["sha256"])
        self.assertEqual((signed["files"], signed["code_slots"]), (53, 31814))


class Integrity(unittest.TestCase):
    def test_bound_code_slots_including_short_tail(self):
        code = bytes(4096) + b"example"
        header = bytearray(44)
        struct.pack_into(">5I4B", header, 16, len(header), 0, 0, 2, len(code), 32, 2, 0, 12)
        cd = bytes(header) + hashlib.sha256(code[:4096]).digest() + hashlib.sha256(code[4096:]).digest()
        ref = (hashlib.sha256(cd).digest()[:20], 2)
        self.assertEqual(integrity.code_slots(code, cd, Counter([ref])), 2)
        for data, cache in [(code, []), (code, [ref, ref]), (code[:-1], [ref]), (code[:-1] + b"!", [ref])]:
            with self.assertRaises(ValueError):
                integrity.code_slots(data, cd, Counter(cache))

    def test_invalid_headers(self):
        for offset, size in ((16, 44), (20, 45), (100, 44)):
            blob = struct.pack(">7I", 0xfade0cc0, 64, 1, 0, offset, 0xfade0c02, size) + bytes(36)
            with self.assertRaises(ValueError):
                integrity.directory(blob)
        with self.assertRaises(ValueError):
            integrity.static_module(bytes(94884))


def artificial_layout():
    words = list(layout.HEADER)
    for name, widths in trace.WIDTHS.items():
        words.append(256)
        for index, width in enumerate(widths):
            words.extend((8 * index, width))
    return layout.decode(struct.pack("<" + "I" * len(words), *words))


class Process(unittest.TestCase):
    def setUp(self):
        self.fields = artificial_layout()
        self.origin = trace.MIN_VA + 0x4000
        self.names = {k: self.origin + 8 * i for i, k in enumerate(("allproc", "initproc", "kernproc", "nprocs"))}
        self.memory = bytearray(0x4000)
        self.pid0, self.pid1 = self.origin + 0x1000, self.origin + 0x2000
        self.add_process(0, "kernel_task")
        self.pointer("kernproc", self.pid0)
        self.pointer("allproc", self.pid0)

    def read(self, address, width):
        off = address - self.origin
        self.assertTrue(0 <= off <= len(self.memory) - width and 0 < width <= 64)
        return self.memory[off:off + width]

    def pointer(self, key, value):
        struct.pack_into("<Q", self.memory, self.names[key] - self.origin, value)

    def write(self, base, group, key, data):
        off, size = self.fields[group][key]
        at = base - self.origin + off
        blob = data.encode().ljust(size, b"\0") if isinstance(data, str) else data.to_bytes(size, "little")
        self.memory[at:at + size] = blob

    def add_process(self, pid, comm):
        addr = [self.pid0, self.pid1][pid]
        for key, val in {"p_proc_ro": addr + 256, "p_pid": pid, "p_comm": comm, "p_stat": 2,
                         "p_list.le_next": self.pid0 if pid else 0}.items():
            self.write(addr, "proc", key, val)
        self.write(addr + 256, "proc_ro", "pr_proc", addr)
        self.write(addr + 256, "proc_ro", "p_uniqueid", pid)
        if pid:
            self.pointer("initproc", addr)
            self.pointer("allproc", addr)
            self.pointer("nprocs", 1)

    def snapshot(self, event="root_audit"):
        return trace.sample(self.read, self.names, self.fields, event)

    def test_layout_is_build_specific(self):
        native = "a" * 64
        record = dict(kernel=native, source="b" * 64, record="c" * 64, page_bytes=16384, fields=self.fields)
        trace.validate(record, native)
        for altered in (dict(kernel="d" * 64), dict(page_bytes=4096), dict(record="")):
            with self.assertRaises(ValueError):
                trace.validate(record | altered, native)
        for key, pair in (("p_comm", [250, 17]), ("p_pid", [32, 8]), ("p_proc_ro", [0, 8]),
                          ("p_stat", [48, True]), ("p_list.le_next", [1, 8])):
            bad = deepcopy(record)
            bad["fields"]["proc"][key] = pair
            with self.assertRaises(ValueError):
                trace.validate(bad, native)
        with self.assertRaises(ValueError):
            layout.decode(bytes(116))

    def test_compile_recipe_preserves_bsd_definitions_without_output_side_effects(self):
        args = ["clang", "-DDEVELOPMENT=1", "-c", "kern_exec.c", "-MD", "-MF", "old.d", "-MJ",
                "old.json", "-serialize-diagnostics", "old.dia", "-o", "old.o"]
        result = layout.command(dict(arguments=args, file="kern_exec.c"), Path("tmp.c"), Path("tmp.o"))
        self.assertEqual(result, ["clang", "-DDEVELOPMENT=1", "-c", "tmp.c", "-fno-lto", "-o", "tmp.o"])

    def test_bad_pointers_and_backlinks(self):
        with self.assertRaises(ValueError):
            trace.sample(lambda a, n: bytes(n - 1), self.names, self.fields, "root_audit")
        for link in (self.pid0, 0x2000, self.pid0 + 1, 2**64 - 8):
            self.write(self.pid0, "proc", "p_list.le_next", link)
            with self.subTest(link=link), self.assertRaises(ValueError):
                self.snapshot()
        self.write(self.pid0, "proc", "p_list.le_next", 0)
        self.write(self.pid0 + 256, "proc_ro", "pr_proc", self.pid1)
        with self.assertRaises(ValueError):
            self.snapshot()

    def test_wrong_or_missing_init_global(self):
        self.pointer("initproc", self.pid1)
        with self.assertRaises(ValueError):
            self.snapshot()
        self.add_process(1, "init")
        self.assertEqual(self.snapshot()["init"]["pid"], 1)
        self.pointer("initproc", 0)
        with self.assertRaises(ValueError):
            self.snapshot()

    def test_signed_global_is_only_presence_evidence(self):
        self.add_process(1, "init")
        self.pointer("initproc", 0x1234)
        result = trace.sample(self.read, self.names, self.fields, "load_init_program", self.pid1)
        self.assertEqual(result["init"]["pid"], 1)
        with self.assertRaises(ValueError):
            trace.sample(self.read, self.names, self.fields, "load_init_program", self.pid0)

    def test_require_the_same_native_lookup_result_and_stack(self):
        from unittest.mock import patch
        names = {name: self.origin + offset for name, offset in zip(trace.BOOTSTRAP, [64, 256])}

        def start():
            with patch("root_handoff.direct_call", side_effect=[self.origin + 88, self.origin + 300]):
                probe = trace.Bootstrap(None, names, {})
            pending = {}
            probe.arm(lambda cmd: "OK" if cmd.startswith("Z1,") else "invalid", pending)
            self.assertEqual(list(pending.values()), list(trace.LOOKUPS))
            return probe

        def run(values, frame=None):
            probe = start()
            for index, (pc, why) in enumerate(probe.sites.items()):
                sp = self.origin + 512 + (16 if frame == index else 0)
                probe.observe(why, [values[index]] + [0] * 30 + [sp, pc])
            return probe

        correct = (1, self.pid1, 0, self.pid1)
        result = run(correct)
        self.assertEqual(result.identity(True), self.pid1)
        for case in ((2, self.pid1, 0, self.pid1), (1, 0, 0, 0), (1, self.pid0, 0, self.pid1)):
            with self.assertRaises(ValueError):
                run(case)
        with self.assertRaises(ValueError):
            run(correct, frame=1)
        with self.assertRaises(ValueError):
            result.identity(False)
        with self.assertRaises(ValueError):
            start().identity(True)

    def test_duplicate_identity(self):
        self.add_process(1, "init")
        self.write(self.pid1 + 256, "proc_ro", "p_uniqueid", 0)
        with self.assertRaises(ValueError):
            self.snapshot()

    def test_pid1_is_not_a_launchd_execution(self):
        samples = [self.snapshot(s) for s in ("IOFindBSDRoot", "root_audit", "bsd_utaskbootstrap")]
        self.add_process(1, "init")
        samples += [self.snapshot(s) for s in ("bsdinit_task", "load_init_program", "thread_setentrypoint")]
        info = dict(apple_root_errno=0, storage_events=[dict(event=r["event"]) for r in samples[1:]],
                    bsd_bootstrap=dict(lookups=list(trace.LOOKUPS), same_process=True),
                    process_samples=samples, init_trace=dict(initproc_matched=True), launchd_observed=False)
        with self.assertRaises(ValueError):
            trace.confirm(info)
        info["launchd_observed"] = True
        self.assertTrue(trace.confirm(info))
        for key, value in (("unique", 2), ("original_parent", 1), ("parent_unique", 5), ("original_version", 19)):
            bad = deepcopy(info)
            bad["process_samples"][-1]["init"][key] = value
            with self.assertRaises(ValueError):
                trace.confirm(bad)

    def test_refusal_stops_before_bootstrap(self):
        samples = [self.snapshot(s) for s in ("IOFindBSDRoot", "root_audit", "panic")]
        info = dict(apple_root_errno=80, storage_events=[dict(event=r["event"]) for r in samples[1:]],
                    process_samples=samples, init_trace=dict(initproc_present_at_root_audit=False))
        self.assertIs(trace.confirm(info), False)
        self.add_process(1, "init")
        samples[-1] = self.snapshot("panic")
        with self.assertRaises(ValueError):
            trace.confirm(info)


class GuestEvidence(unittest.TestCase):
    def test_native_build_and_startup_files(self):
        data = json.loads((EVIDENCE / "userland.json").read_bytes())
        files = json.loads((EVIDENCE / "launchd-jobs.json").read_bytes())
        for name in ("launchd_jobs", "launchd_media"):
            path = EVIDENCE / (name.replace("_", "-") + ".json")
            self.assertEqual(data[name], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(data["build"], 51971178845)
        self.assertEqual((data["esp"]["boots"], data["esp"]["cpus"], data["esp"]["timer_irq"]), (5, 8, 27))
        self.assertTrue(data["esp"]["distinct_threads"])
        fields = data["process_layout"]
        trace.validate(fields, "21a5056336ff90794bf7048c03da8a7871b86af181318c1753a2e35cef3fa251")
        self.assertEqual(fields["sha256"], "fe1d05fde0aab00579187030a325724dbe62d233a06bf410337c41ca05d9d3e0")
        self.assertEqual(files["integrity"]["files"], files["startup"]["programs"] + 1)

    def test_recorded_processes_precede_pid_one(self):
        data = json.loads((EVIDENCE / "userland.json").read_bytes())
        observations = data["observations"]
        self.assertEqual(len(observations), 2)
        self.assertEqual(len({run["result"]["chain"] for run in observations}), 2)
        for run in observations:
            result = run["result"]
            self.assertEqual(run["events"], ["root_audit", "panic"])
            self.assertEqual((run["owner_trust"], run["exit_status"], run["ioctl"]["errno"]), (0, 1, 80))
            self.assertEqual(run["bsd_bootstrap"]["lookups"], [])
            self.assertEqual((run["verified"], run["reads"]), (281, {"OS": 199, "SystemOS": 82}))
            self.assertEqual(result["apple_root_errno"], 80)
            self.assertIsNone(result["ignition_errno"])
            for key in ("apple_root_authenticated", "load_init_program_observed", "pid1_observed", "launchd_observed"):
                self.assertIs(result[key], False)
            self.assertEqual(run["init_trace"]["events"], [])
            for sample in run["process_samples"]:
                self.assertEqual(sample["listed"], 1)
                self.assertEqual((sample["kernel"]["pid"], sample["kernel"]["comm"]), (0, "kernel_task"))
                self.assertIsNone(sample["init"])
            info = dict(run, apple_root_errno=result["apple_root_errno"],
                        storage_events=[dict(event=e) for e in run["events"]])
            self.assertFalse(trace.confirm(info))


if __name__ == "__main__":
    unittest.main()

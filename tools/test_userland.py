"""Synthetic host checks and consistency tests for D93AP user-space observations."""
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

import dyld_entry as dyld
import launchd_integrity as integrity
import launchd_jobs as jobs
import launchd_closure as closure
import launchd_media as media
import launchd_exec as launch
import launchd_symbols as sym
import process_layout as layout
import process_trace as trace
import root_vfs as vfs

EVIDENCE = Path(__file__).resolve().parents[1] / "evidence"


class InitialLoader(unittest.TestCase):
    def test_measured_windows(self):
        records = [dyld.reference(p) for p in media.PHONES]
        sources = [dyld.source(p)[1]["dyld"] for p in media.PHONES]
        self.assertEqual([r["build"] for r in records], ["24A446", "23F77"])
        self.assertEqual([r["entry_offset"] for r in records], [0x5a90, 0x30f0])
        for key in ("header_sha256", "entry_sha256"):
            self.assertEqual(sources[0][key], sources[1][key])
        for key in ("dyld_sha256", "os_sha256", "entry32_sha256"):
            self.assertNotEqual(records[0][key], records[1][key])

    def test_window_must_be_linear_and_rx(self):
        data = bytearray(2 * dyld.PAGE)
        text = dict(fileoff=0, va=0, command_offset=0, filesize=len(data))
        code = dict(va=128, size=len(data) - 128)
        struct.pack_into("<II", data, 56, 5, 5)
        struct.pack_into("<I", data, 128, 0x91000000)
        self.assertEqual(dyld.layout(data, 128, text, code), media.digest(data[128:160]))
        for offset in (120, 130, dyld.PAGE - 16, len(data) - 28):
            with self.assertRaisesRegex(ValueError, "window"):
                dyld.layout(data, offset, text, code)
        with self.assertRaisesRegex(ValueError, "window"):
            dyld.layout(data, 128, text, dict(va=128, size=16))
        with self.assertRaisesRegex(ValueError, "ADD"):
            dyld.layout(data, 132, text, code)
        struct.pack_into("<II", data, 56, 7, 5)
        with self.assertRaisesRegex(ValueError, "RX"):
            dyld.layout(data, 128, text, code)


class StartupPair(unittest.TestCase):
    def test_release_selection(self):
        current, previous = (media.release_inputs(p) for p in media.PHONES)
        self.assertEqual((current["build"], previous["build"]), ("24A446", "23F77"))
        for role in ("OS", "SystemOS"):
            self.assertNotEqual(current["volumes"][role]["sha256"], previous["volumes"][role]["sha256"])
        with self.assertRaisesRegex(ValueError, "unsupported D93AP"):
            media.release_inputs("ipados-26.5.2-23F84")

    def test_reject_mixed_pair(self):
        records = json.loads((EVIDENCE / "active-checkpoints.json").read_bytes())
        records["offline"]["volumes"]["SystemOS"] = records["guest"]["volumes"]["SystemOS"]
        with patch.object(media.json, "loads", return_value=records):
            with self.assertRaisesRegex(ValueError, "different volume identity"):
                media.release_inputs(media.PHONES[1])
        with self.assertRaisesRegex(ValueError, "both original"):
            media.collect({"OS": Path("unused")}, None, None)

    def test_each_indexed_linkedit_uses_its_own_fork(self):
        get = media.system_reader("tool", "disk", "library")
        with patch.object(media, "read_file", side_effect=lambda _, __, path, field=None: (path, field)), \
                patch.object(media, "unpack_linkedit", side_effect=lambda meta, data, lib: (meta, data)):
            for suffix in (".35", ".72", ".83", ".77"):
                name = media.CACHE + suffix + ".dyldlinkedit"
                self.assertEqual(get(name), ((name, "decmpfs"), (name, "ResourceFork")))
            for name in (media.CACHE, media.CACHE + ".34.dyldreadonly", "other.77.dyldlinkedit"):
                self.assertEqual(get(name), (name, None))

    def test_offline_pair_evidence(self):
        cases = {"24A446": (4697, 77, 1, 446, 1), "23F77": (4313, 83, 3, 941, 8)}
        for profile in media.PHONES:
            spec = media.release_inputs(profile)
            build = spec["build"]
            data = json.loads((EVIDENCE / f"launchd-pair-{build}.json").read_bytes())
            with self.subTest(build=build):
                self.assertEqual((data["inspection"], data["version"], data["build"]),
                                 ("offline", spec["version"], build))
                self.assertEqual(data["volumes"], {k: v["sha256"] for k, v in spec["volumes"].items()})
                index, detail = data["cache"], data["closure"]
                selected = detail["groups"]["selected"]
                self.assertEqual(detail["cached_images"], index["images"])
                self.assertEqual((index["images"], index["subcaches"], len(detail["linkedit"]),
                                  selected["required_only"]["required"],
                                  selected["including_weak"]["missing_weak_references"]), cases[build])
                deps = data["launchd"]["dependencies"].keys() | data["xpcproxy"]["dependencies"].keys()
                self.assertEqual(index["dependency_files"].keys(), deps)
                for group in detail["groups"].values():
                    self.assertEqual(group["required_only"]["missing_weak_references"], 0)
                    self.assertEqual(group["required_only"]["missing_weak_names"], [])
                if build == "24A446":
                    original = json.loads((EVIDENCE / "launchd-media.json").read_bytes())
                    for key in ("launchd", "dyld", "system_version_sha256", "volumes"):
                        self.assertEqual(original[key], data[key])
                    earlier = json.loads((EVIDENCE / "launchd-closure.json").read_bytes())
                    self.assertEqual(detail["dyld_uuid"], earlier["dyld_uuid"])
                    for path in closure.SUPPORT:
                        self.assertEqual(detail["groups"][path]["required_only"]["paths_sha256"],
                                         earlier["groups"][path]["required_only"]["paths_sha256"])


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


class LibraryGraph(unittest.TestCase):
    def link(self, name, cmd=0xc, flags=None):
        path = name.encode() + b"\0"
        offset = 24 if flags is None else 28
        length = (offset + len(path) + 7) & ~7
        command = struct.pack("<6I", cmd, length, offset, 2 if flags is None else closure.MARKER, 0, 0)
        if flags is not None:
            command += struct.pack("<I", flags)
        return (command + path).ljust(length, b"\0")

    def image(self, *commands, kind=6, platform=2, uuid=1):
        build = struct.pack("<6I", 0x32, 24, platform, 0, 0, 0)
        identity = struct.pack("<II", 0x1b, 24) + uuid.to_bytes(16, "little")
        body = build + identity + b"".join(commands)
        return struct.pack("<8I", 0xfeedfacf, 0x100000c, 0x80000002, kind,
                           2 + len(commands), len(body), 0, 0) + body

    def test_mapping_and_extended_attributes(self):
        image = self.image(self.link("/lib", closure.ID), self.link("/x", 0x80000018),
                           self.link("/y", 0x8000001f), self.link("/z", 0x80000023),
                           self.link("/w", flags=closure.DELAYED | closure.WEAK))
        graph = closure.Graph(jobs.checked_path)
        graph.mapped("/lib", bytes(16) + image, 16, 16 + len(image))
        self.assertEqual(graph.images["/lib"], {"/x": 1, "/y": 2, "/z": 4, "/w": 9})
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            graph.mapped("/lib", image, 0, len(image))
        with self.assertRaisesRegex(ValueError, "bounds"):
            closure.header(image, 0, len(image) - 1, "/lib", 6, jobs.checked_path)

    def test_reject_wrong_identity_kind_platform_attributes_or_path(self):
        install = self.link("/lib", closure.ID)
        for data in (self.image(), self.image(install, install), self.image(install, kind=7),
                     self.image(install, platform=1), self.image(install, uuid=0),
                     self.image(self.link("/other", closure.ID)), self.image(install, self.link("/bad", flags=16)),
                     self.image(install, self.link("@rpath/test")), self.image(install, self.link("/a"), self.link("/a")),
                     self.image(install, self.link("/abcdef")[:-1] + b"x"),
                     self.image(install, struct.pack("<II", 0x20, 8)),
                     self.image(install, struct.pack("<II", 0x1b, 0))):
            with self.subTest(size=len(data)), self.assertRaises(ValueError):
                closure.header(data, 0, len(data), "/lib", 6, jobs.checked_path)

    def test_dyld_identity_and_graph_coverage(self):
        graph = closure.Graph(jobs.checked_path)
        good = self.image(kind=7)
        graph.file(closure.DYLD, good, 7)
        with self.assertRaisesRegex(ValueError, "UUID"):
            graph.mapped(closure.DYLD, self.image(kind=7, uuid=2), 0, len(good))
        graph.mapped(closure.DYLD, good, 0, len(good))
        with self.assertRaisesRegex(ValueError, "coverage"):
            graph.report({}, {closure.DYLD: 1, "/absent": 2}, ())
        graph.file("/bin", self.image(self.link("/test"), kind=2), 2)
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            graph.report({"/bin": dict(dependencies={"/test": "weak"})}, {closure.DYLD: 1}, ())

    def test_real_startup_reference_graph(self):
        evidence = json.loads((EVIDENCE / "launchd-closure.json").read_bytes())
        jobs_file = (EVIDENCE / "launchd-jobs.json").read_bytes()
        jobs_data = json.loads(jobs_file)
        self.assertEqual(evidence["launchd_jobs"], hashlib.sha256(jobs_file).hexdigest())
        for name in ("inspection", "build", "volumes"):
            self.assertEqual(evidence[name], jobs_data[name])
        original = json.loads((EVIDENCE / "launchd-media.json").read_bytes())
        self.assertEqual(evidence["cached_images"], original["cache"]["images"])
        self.assertEqual(evidence["exact_path_matches"], {key: [] for key in jobs_data["volumes"]})
        self.assertRegex(evidence["dyld_uuid"], "^[0-9a-f]{32}$")
        self.assertRegex(evidence["graph_sha256"], "^[0-9a-f]{64}$")
        counts = {jobs.SUPPORT[0]: (50, 444, 56, 461, 12), jobs.SUPPORT[1]: (41, 410, 42, 412, 3),
                  "selected": (1841, 33783, 2049, 36347, 13390)}
        self.assertEqual(evidence["groups"].keys(), counts.keys())
        for name, data in evidence["groups"].items():
            strong, all_refs = data["required_only"], data["including_weak"]
            self.assertEqual(strong["programs"], jobs_data["startup"]["programs"] if name == "selected" else 1)
            self.assertEqual((strong["libraries"], strong["required"], all_refs["libraries"],
                              all_refs["required"], all_refs["weak"]), counts[name])
            self.assertEqual((strong["weak"], strong["unresolved"]), (0, []))
            for metric in ("reexports", "upward", "delayed_init"):
                self.assertGreater(strong[metric], 0)
                self.assertGreaterEqual(all_refs[metric], strong[metric])
            missed = all_refs["unresolved"]
            self.assertTrue(all(row["weak"] is True for row in missed))
            if name in jobs.SUPPORT:
                self.assertEqual(missed, [dict(weak=True, chain=[
                    name, "/usr/lib/libobjc.A.dylib", "/usr/lib/libobjc-env.dylib"])])
            else:
                names = {row["chain"][-1] for row in missed}
                self.assertEqual((len(missed), len(names)), (34, 19))
                self.assertEqual(evidence["unresolved_names"], len(names))
                self.assertTrue(set(jobs_data["startup"]["weak_unresolved"]) <= names)

    def test_direct_evidence_must_match(self):
        jobs_file = (EVIDENCE / "launchd-jobs.json").read_bytes()
        bundle = json.loads(jobs_file)
        bundle["closure"] = {}
        summary = closure.attest(bundle, jobs_file)
        self.assertEqual(summary["launchd_jobs"], hashlib.sha256(jobs_file).hexdigest())
        bundle["startup"]["required"] -= 1
        with self.assertRaisesRegex(ValueError, "evidence changed"):
            closure.attest(bundle, jobs_file)

    def test_reexport_cycle_and_missing_requirement_below_a_weak_edge(self):
        graph = {"/app": {"/a": 2, "/absent": 1, "/plugin": 9},
                 "/a": {"/b": 0}, "/b": {"/a": 4, "/unknown": 0},
                 "/plugin": {"/missing": 0, "/a": 1}}
        strong = closure.traverse(graph, ["/app"], include_weak=False)
        self.assertEqual((strong["libraries"], strong["required"], strong["reexports"], strong["upward"]),
                         (2, 4, 1, 1))
        self.assertEqual(strong["unresolved"], [dict(weak=False, chain=["/app", "/a", "/b", "/unknown"])])
        all_refs = closure.traverse(graph, ["/app"], include_weak=True)
        self.assertEqual((all_refs["libraries"], all_refs["weak"], all_refs["delayed_init"]), (3, 3, 1))
        self.assertIn(dict(weak=False, chain=["/app", "/plugin", "/missing"]), all_refs["unresolved"])
        self.assertIn(dict(weak=True, chain=["/app", "/absent"]), all_refs["unresolved"])
        self.assertEqual(all_refs, closure.traverse(dict(reversed(graph.items())), ["/app"], include_weak=True))
        with self.assertRaisesRegex(ValueError, "missing graph root"):
            closure.traverse(graph, ["/not-here"], include_weak=True)


class ImportNames(unittest.TestCase):
    """Tiny byte fixtures exercise table traversal without executing a guest binary."""
    def test_d93ap_name_coverage(self):
        data = json.loads((EVIDENCE / "launchd-symbols.json").read_bytes())
        base = (EVIDENCE / "launchd-closure.json").read_bytes()
        self.assertEqual(data["closure_sha256"], hashlib.sha256(base).hexdigest())
        self.assertEqual(data["export_tables"], json.loads(base)["cached_images"])
        self.assertEqual((data["inspection"], data["build"]), ("offline", "24A446"))
        self.assertRegex(data["linkedit_sha256"], "^[0-9a-f]{64}$")
        expected = {jobs.SUPPORT[0]: (705, 704, 103, 598, 4), jobs.SUPPORT[1]: (196, 196, 0, 196, 0),
                    "selected": (42424, 40144, 34930, 7149, 290)}
        self.assertEqual(data["groups"].keys(), expected.keys())
        for name, group in data["groups"].items():
            self.assertEqual(tuple(group[k] for k in ("imports", "required", "local", "whole", "named")), expected[name])
            self.assertEqual(group["missing_required"], 0)
            self.assertRegex(group["resolution_sha256"], "^[0-9a-f]{64}$")
            hits = sum(group[k] for k in ("local", "whole", "named"))
            self.assertEqual(hits + sum(group["special_ordinals"].values()) + len(group["missing"]), group["imports"])
            if name in jobs.SUPPORT:
                self.assertEqual((group["missing"], group["special_ordinals"]), ([], {}))
            else:
                self.assertEqual(group["special_ordinals"], {"-3": 44})
                self.assertEqual(len(group["missing"]), 11)
                self.assertTrue(all(row["weak_library"] and row["weak_import"] for row in group["missing"]))
                self.assertEqual(len({row["library"] for row in group["missing"]}), 3)

    def test_table_cannot_cross_linkedit(self):
        segment = struct.pack("<II16s4Q4I", 0x19, 72, b"__LINKEDIT", 0x8000, 64, 16, 64, 1, 1, 0, 0)
        table = struct.pack("<4I", sym.EXPORTS, 16, 48, 32)
        image = bytes(16) + struct.pack("<II", 2, len(segment + table)) + bytes(8) + segment + table
        self.assertEqual(sym.ranges(image, 0, sym.EXPORTS), (0x8020, 48, 32))
        for bad in (image[:-1], image[:-4] + struct.pack("<I", 33), image[:-8] + struct.pack("<2I", 15, 1)):
            with self.assertRaises(ValueError):
                sym.ranges(bad, 0, sym.EXPORTS)

    @staticmethod
    def tree(name, terminal):
        # One child at the root. All fixture offsets fit into one ULEB byte.
        return b"\x00\x01" + name + b"\0" + bytes([len(name) + 4, len(terminal)]) + terminal + b"\0"

    def test_formats_weak_import_and_reserved_ordinals(self):
        for fmt, width in ((1, 4), (2, 8)):
            table = b"".join((ordinal | 256 | (3 * i << 9)).to_bytes(width, "little")
                             for i, ordinal in enumerate((1, 240, 253)))
            blob = struct.pack("<7I", 0, 28, 28, 28 + len(table), 3, fmt, 0) + table + b"_a\0_b\0_c\0"
            self.assertEqual(list(sym.imports(blob)), [(1, True, b"_a"), (240, True, b"_b"), (-3, True, b"_c")])
            for bad in (blob[:-1], blob[:26], blob[:12] + bytes(4) + blob[16:],
                        blob[:20] + bytes(4) + blob[24:], blob[:24] + b"\x01" + blob[25:]):
                with self.assertRaises(ValueError):
                    list(sym.imports(bad))

    def test_export_table_local_alias_and_unrelated_library(self):
        direct = self.tree(b"_impl", b"\x00\x20")
        graph = {"/provider": {}, "/source": {"/private": 0, "/provider": 0}, "/private": {}}
        tables = {"/source": b"\0\0", "/provider": direct, "/private": b"\0\0"}
        self.assertIsNone(sym.resolve(tables, graph, "/source", b"_impl"))
        tables["/source"] = self.tree(b"_entry", b"\x08\x02_impl\0")
        self.assertEqual(sym.resolve(tables, graph, "/source", b"_entry"), ("named", "/provider", b"_impl"))
        tables["/source"] = self.tree(b"_impl", b"\x08\x02\0")
        self.assertEqual(sym.resolve(tables, graph, "/source", b"_impl"), ("named", "/provider", b"_impl"))
        graph["/source"]["/provider"] = closure.REEXPORT
        self.assertIsNone(sym.resolve(tables, graph, "/source", b"_entry"))
        tables["/source"] = b"\0\0"
        self.assertEqual(sym.resolve(tables, graph, "/source", b"_impl"), ("whole", "/provider", b"_impl"))
        graph["/provider"]["/source"] = closure.REEXPORT
        with self.assertRaisesRegex(ValueError, "cyclic"):
            sym.resolve(tables, graph, "/provider", b"_nonexistent")

    def test_bad_trie_and_unrelated_ordinal(self):
        for tree in (b"\x80", b"\x80" * 10, b"\0\x01abc", b"\0\x01abc\0\xff\x01",
                     b"\0\x01a\0\x05\0\x01b\0\x05", b"\0\x02a\0\x09a\0\x09\0\0",
                     self.tree(b"abc", b"\x08\x00\0"), self.tree(b"abc", b"\x08\x01abc"),
                     self.tree(b"abc", b"\x10\x01"), self.tree(b"abc", b"\x40\x01")):
            with self.subTest(tree=tree), self.assertRaises(ValueError):
                sym.lookup_name(tree, b"abc")
        tables = {"/lib": self.tree(b"abc", b"\x08\x02\0")}
        with self.assertRaisesRegex(ValueError, "ordinal"):
            sym.resolve(tables, {"/lib": {"/only": 0}}, "/lib", b"abc")

    def test_mapping_identity_and_import_classification(self):
        graph = sym.Symbols(jobs.checked_path)
        graph.images = {"/bin": {"/provider": 0, "/optional": closure.WEAK}, "/provider": {}}
        graph.rows = {"/bin": [(1, False, b"_hit"), (1, False, b"_missing"),
                               (2, False, b"_other"), (1, True, b"_weak"), (-3, False, b"_global")]}
        trie = self.tree(b"_hit", b"\x00\x01")
        graph.locations = {"/provider": (0x8000, 16, len(trie))}
        with self.assertRaisesRegex(ValueError, "unmapped"):
            graph.subcache(sym.LINKEDIT, bytes(16) + trie, [(0x8000, len(trie), 0, 1, 1)])
        self.assertIsNone(graph.linkedit_sha256)
        graph.subcache(sym.LINKEDIT, bytes(16) + trie, [(0x8000, len(trie), 16, 1, 1)])
        summary = graph.audit(["/bin"])
        self.assertEqual((summary["local"], summary["required"], summary["missing_required"]), (1, 2, 1))
        self.assertEqual(len(summary["missing"]), 3)
        self.assertEqual(summary["special_ordinals"], {"-3": 1})
        graph.rows["/bin"].append((3, False, b"_hit"))
        with self.assertRaisesRegex(ValueError, "ordinal"):
            graph.audit(["/bin"])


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


def mount_layout_data():
    # Synthetic layouts cover the decoder and guest reader only.
    words = list(layout.MOUNT_HEADER)
    for widths in trace.MOUNT_WIDTHS.values():
        words.append(4096)
        offset = 0
        for width in widths:
            words.extend((offset, width))
            offset += (width + 7) & ~7
    return struct.pack("<" + "I" * len(words), *words)


def synthetic_mount_layout():
    return layout.decode(mount_layout_data(), layout.MOUNT_FIELDS, layout.MOUNT_HEADER, 1024)


class MountLayout(unittest.TestCase):
    def test_format_layout_is_measured_and_bound_to_the_build(self):
        text = layout.translation_unit(Path("vfs_subr.c"), layout.VFS_FIELDS, layout.VFS_HEADER)
        self.assertIn("struct vfs_attr, f_capabilities.valid[0]", text)
        self.assertIn("VOL_CAP_FMT_VOL_GROUPS", text)
        raw = bytearray(mount_layout_data())
        struct.pack_into("<I", raw, 4, 2)
        raw.extend(struct.pack("<9I", 320, 0, 8, 8, 8, 120, 4, 136, 4))
        fields = layout.decode(raw, layout.VFS_FIELDS, layout.VFS_HEADER, 1024)
        manifest = dict(kernel="a" * 64, source="b" * 64, record="c" * 64, fields=fields, page_bytes=16384)
        trace.validate(manifest, manifest["kernel"], mounts=True)
        with self.assertRaises(ValueError):
            layout.decode(raw, layout.MOUNT_FIELDS, layout.MOUNT_HEADER, 1024)
        for field, change in (("f_supported", [4, 8]), ("f_active", [16, 8]),
                              ("f_capabilities.valid[0]", [132, 4]), ("size", 16385)):
            bad = deepcopy(manifest)
            bad["fields"]["vfs_attr"][field] = change
            with self.subTest(field=field), self.assertRaises(ValueError):
                trace.validate(bad, manifest["kernel"], mounts=True)

    def test_contains_only_required_mount_and_vnode_data(self):
        source = layout.translation_unit(Path("vfs_subr.c"), layout.MOUNT_FIELDS, layout.MOUNT_HEADER)
        self.assertIn("struct mount, mnt_list.tqe_prev", source)
        self.assertIn("struct vnode, v_flag", source)
        self.assertNotIn("v_mount", source)
        self.assertNotIn("v_specinfo", source)
        fields = synthetic_mount_layout()
        self.assertEqual(fields["mount"]["mnt_vfsstat.f_mntfromname"][1], 1024)
        self.assertEqual(fields["vnode"]["v_type"][1], 1)

    def test_rejects_swapped_record_and_foreign_kernel(self):
        fields = synthetic_mount_layout()
        manifest = dict(kernel="a" * 64, source="b" * 64, record="c" * 64, fields=fields, page_bytes=16384)
        trace.validate(manifest, manifest["kernel"], mounts=True)
        with self.assertRaises(ValueError):
            trace.validate(manifest, manifest["kernel"])
        with self.assertRaises(ValueError):
            trace.validate(manifest, "d" * 64, mounts=True)
        fields["mount"]["mnt_flag"][1] = 8
        with self.assertRaises(ValueError):
            trace.validate(manifest, manifest["kernel"], mounts=True)

    def test_rejects_bad_markers_and_overlap(self):
        raw = mount_layout_data()
        for index, value in ((0, layout.HEADER[0]), (1, 0), (2, 4), (3, 16), (5, 1025), (6, 0)):
            data = bytearray(raw)
            struct.pack_into("<I", data, 4 * index, value)
            with self.assertRaises(ValueError):
                layout.decode(data, layout.MOUNT_FIELDS, layout.MOUNT_HEADER, 1024)


class MountTrace(unittest.TestCase):
    def setUp(self):
        self.new_mount()

    def new_mount(self):
        self.data = bytearray(0x8000)
        self.base = vfs.MIN_VA + 0x100000
        self.head = self.base + 0x1000
        self.slot = self.base + 0x6000
        self.node = self.base + 0x5000
        self.call = self.base + 0x7100
        self.fields = synthetic_mount_layout()
        keys = ("mountlist", "nummounts", "rootdev", "rootvp", "rootvnode", "vfs_context0", "bsd_init")
        self.names = {name: self.base + i * 32 for i, name in enumerate(keys)}
        self.names["bsd_init"] = self.call - 2008
        self.info = dict(mount_layout=dict(fields=self.fields), audit=[80, 1, 81], publication=dict(
            bsd="disk1s1", device=81, volumes={"OS": {"bsd": "disk1s1"}, "SystemOS": {"bsd": "disk3s1"}}))
        with patch.object(vfs, "direct_call", return_value=self.call):
            self.observer = vfs.Observer(None, self.names, self.read, self.info)
        self.write(self.names["rootvp"], self.node + 0x800)
        self.write(self.names["rootvnode"], self.node)
        self.write(self.names["rootdev"], 81, 4)
        self.write(self.names["nummounts"], 1, 4)
        self.write(self.names["mountlist"], self.head)
        self.write(self.names["mountlist"] + 8, self.head)
        self.item("mnt_list.tqe_prev", self.names["mountlist"])
        self.item("mnt_flag", 0x4001)
        self.item("mnt_vfsstat.f_fstypename", b"apfs")
        self.item("mnt_vfsstat.f_mntonname", b"/")
        self.item("mnt_vfsstat.f_mntfromname", b"root_device")
        self.item("mnt_devvp", self.node + 0x800)
        for key, value in (("v_flag", 1), ("v_type", 2), ("v_id", 22)):
            offset, width = self.fields["vnode"][key]
            self.write(self.node + offset, value, width)

    def write(self, address, value, width=8):
        start = address - self.base
        if type(value) is int:
            value = value.to_bytes(width, "little")
        self.data[start:start + width] = value.ljust(width, b"\0")

    def item(self, name, value, extra=0):
        position, size = self.fields["mount"][name]
        self.write(self.head + extra + position, value, size)

    def read(self, address, size):
        self.assertTrue(0 <= address - self.base <= len(self.data) - size and size <= 64)
        return self.data[address - self.base:address - self.base + size]

    def start(self):
        words = [0] * 33
        words[:3] = self.head, self.slot, self.names["vfs_context0"]
        words[31:] = self.slot - 128, self.call
        self.observer.visit(words)
        self.write(self.slot, self.node)
        words[0], words[32] = 0, self.call + 4
        return words

    def observe(self):
        self.observer.visit(self.start())
        for event in ("ioctl_call", "ioctl_return"):
            self.observer.snapshot(event, self.node)
        return vfs.confirm(self.info)

    def test_same_vnode_and_device_for_original_rejection(self):
        self.assertEqual(self.observe(), [1, 1])
        data = self.info["vfs_root"]
        self.assertTrue(data["same_root"] and data["same_summary"])
        self.assertEqual(data["samples"][0]["entries"][0]["source"], "root_device")
        self.assertNotIn(str(self.node), json.dumps(data))
        self.assertIs(data["samples"][0]["entries"][0]["snapshot"], False)
        self.assertNotIn("format", data)
        self.info["audit"][2] = 0
        with self.assertRaises(ValueError):
            vfs.confirm(self.info)

    def query_regs(self):
        self.fields["vfs_attr"] = {"size": 320, "f_supported": [0, 8], "f_active": [8, 8],
                                   "f_capabilities.capabilities[0]": [120, 4], "f_capabilities.valid[0]": [136, 4]}
        call = self.call + 64
        self.names["vfs_mountroot"] = call - 1008
        with patch.object(vfs, "direct_call", side_effect=[self.call, call]):
            self.observer = vfs.Observer(None, self.names, self.read, self.info)
        self.attr_slot = self.slot + 0x400
        regs = [0] * 33
        regs[:3] = self.head, self.attr_slot, self.names["vfs_context0"]
        regs[31:] = self.attr_slot - 128, call
        self.write(self.attr_slot + 8, vfs.F_CAPABILITIES)
        return regs

    def query_return(self):
        regs = self.query_regs()
        self.observer.visit(regs, "3")
        self.write(self.attr_slot, vfs.F_CAPABILITIES)
        self.write(self.attr_slot + 120, vfs.SEALED, 4)
        self.write(self.attr_slot + 136, vfs.SEALED | vfs.VOL_GROUPS, 4)
        regs[0], regs[1], regs[32] = 0, 0, regs[32] + 4
        return regs

    def test_saved_output_and_snapshot(self):
        result = self.query_return()
        self.observer.visit(result, "3")
        self.item("mnt_flag", 0x4001 | vfs.MNT_SNAPSHOT)
        self.assertEqual(self.observe(), [1, 1])
        data = self.info["vfs_root"]
        self.assertIs(data["format"]["volume_group"], False)
        self.assertIs(data["format"]["sealed"], True)
        self.assertTrue(all(sample["entries"][0]["snapshot"] for sample in data["samples"]))
        self.assertNotIn(str(self.attr_slot), json.dumps(data))
        for name, value in (("volume_group", True), ("sealed", 1), ("supported", False),
                            ("value", None), ("valid", 0), ("errno", 2)):
            bad = deepcopy(self.info)
            bad["vfs_root"]["format"][name] = value
            with self.subTest(field=name), self.assertRaises(ValueError):
                vfs.confirm(bad)

    def test_stale_or_unrequested_capabilities_stay_unknown(self):
        keys = ("f_supported", "f_capabilities.valid[0]", "f_capabilities.capabilities[0]")
        for error, values in ((5, ()), (0, (0,)), (0, (vfs.F_CAPABILITIES, 4))):
            # Any speculative read of the next slot fails the test.
            data = vfs.volume_format(error, dict(zip(keys, values)).__getitem__)
            self.assertIsNone(data["volume_group"])
            self.assertIsNone(data["sealed"])
            vfs.check_format(data)
        row = vfs.volume_format(0, dict(zip(keys, (vfs.F_CAPABILITIES, vfs.VOL_GROUPS, 0xffffffff))).__getitem__)
        self.assertIs(row["volume_group"], True)
        self.assertIsNone(row["sealed"])
        self.assertEqual(row["value"], vfs.VOL_GROUPS)
        vfs.check_format(row)

    def test_wrong_query_site_arguments_or_caller(self):
        for index, change in ((0, 8), (1, -136), (1, 16384), (2, 8), (31, 8), (32, 4)):
            self.new_mount()
            regs = self.query_regs()
            regs[index] += change
            with self.subTest(i=index), self.assertRaises(ValueError):
                self.observer.visit(regs, "3")
        for offset, bad in ((0, 1), (8, 0)):
            self.new_mount()
            regs = self.query_regs()
            self.write(self.attr_slot + offset, bad)
            with self.assertRaisesRegex(ValueError, "attribute request"):
                self.observer.visit(regs, "3")
        self.new_mount()
        self.query_regs()
        with self.assertRaisesRegex(ValueError, "volume query"):
            self.start()

    def test_reject_unpaired_attribute_return(self):
        for cpu, delta, mount in (("4", 0, 0), ("3", 16, 0), ("3", 0, 8)):
            self.new_mount()
            regs = self.query_return()
            regs[31] += delta
            self.write(self.names["mountlist"], self.head + mount)
            with self.subTest(cpu=cpu, stack=delta, mount=mount), self.assertRaisesRegex(ValueError, "unpaired"):
                self.observer.visit(regs, cpu)

    def test_reject_mismatched_sample(self):
        self.observe()
        for key, value in (("count", 0), ("directory_root", False), ("device_vnode_matched", False),
                           ("vnode_id", 101), ("event", "ioctl_call")):
            data = deepcopy(self.info)
            data["vfs_root"]["samples"][1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                vfs.confirm(data)

    def test_summary_and_source_must_match_record(self):
        self.observe()
        data = deepcopy(self.info)
        data["vfs_root"]["same_summary"] = False
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            vfs.confirm(data)
        for value in ("other", "/dev/disk3s1"):
            data = deepcopy(self.info)
            for sample in data["vfs_root"]["samples"]:
                sample["entries"][0]["source"] = value
            with self.subTest(source=value), self.assertRaisesRegex(ValueError, "mount summary"):
                vfs.confirm(data)

    def test_second_mount_and_unrelated_strings(self):
        self.item("mnt_list.tqe_next", self.head + 4096)
        self.item("mnt_list.tqe_prev", self.head, 4096)
        self.item("mnt_vfsstat.f_fstypename", b"apfs", 4096)
        self.item("mnt_vfsstat.f_mntfromname", b"/dev/disk3s1", 4096)
        self.item("mnt_vfsstat.f_mntonname", b"/unrelated-name", 4096)
        self.write(self.names["nummounts"], 2, 4)
        self.write(self.names["mountlist"] + 8, self.head + 4096)
        self.assertEqual(self.observe(), [2, 2])
        self.assertNotIn("unrelated-name", json.dumps(self.info))
        self.assertEqual(self.info["vfs_root"]["samples"][0]["entries"][1]["source"], "/dev/disk3s1")

    def test_reject_corrupt_queue_or_wrong_root(self):
        for key, value in (("mnt_list.tqe_prev", 0), ("mnt_list.tqe_next", self.head),
                           ("mnt_flag", 1), ("mnt_flag", 0x4000), ("mnt_devvp", 0),
                           ("mnt_vfsstat.f_mntfromname", b"/dev/disk3s1"),
                           ("mnt_vfsstat.f_mntfromname", b"/unknown"),
                           ("mnt_vfsstat.f_mntonname", b"/dev"), ("mnt_vfsstat.f_fstypename", b"devfs")):
            with self.subTest(field=key, value=value), self.assertRaises(ValueError):
                self.new_mount()
                self.item(key, value)
                self.observe()

    def test_reject_invalid_call_and_tail(self):
        regs = [0] * 33
        regs[:3] = self.head, self.slot, self.names["vfs_context0"]
        regs[31:] = self.slot - 128, self.call
        for index, value in ((0, self.head + 8), (1, regs[31] - 8), (1, regs[31] + 16384),
                             (1, self.slot + 1), (2, 0), (31, regs[31] + 8)):
            bad = regs.copy()
            bad[index] = value
            with self.subTest(register=index, value=value), self.assertRaises(ValueError):
                self.observer.visit(bad)
        self.write(self.names["mountlist"] + 8, self.head + 8)
        with self.assertRaisesRegex(ValueError, "tail"):
            self.observe()

    def test_bad_stack_or_output_cannot_be_paired(self):
        for register, value in ((0, 2), (31, self.slot), (32, self.call + 8)):
            with self.subTest(register=register), self.assertRaises(ValueError):
                self.new_mount()
                regs = self.start()
                regs[register] = value
                self.observer.visit(regs)
        self.new_mount()
        self.observer.visit(self.start())
        with self.assertRaises(ValueError):
            self.observer.snapshot("ioctl_call", self.node + 8)

    def test_bounds_and_recycled_vnode(self):
        for key, value in (("nummounts", 33), ("nummounts", 0), ("rootdev", 82), ("rootvnode", self.node + 8)):
            self.new_mount()
            self.write(self.names[key], value)
            with self.assertRaises(ValueError):
                self.observe()
        self.new_mount()
        self.observer.visit(self.start())
        self.observer.snapshot("ioctl_call", self.node)
        self.write(self.node + self.fields["vnode"]["v_id"][0], 99, 4)
        with self.assertRaisesRegex(ValueError, "recycled"):
            self.observer.snapshot("ioctl_return", self.node)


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


class InitExec(unittest.TestCase):
    """Host-only register fixtures. They do not execute the referenced binaries."""
    def setUp(self):
        from unittest.mock import patch
        k = launch.MIN_VA
        self.proc, self.sp, self.scratch, self.path = k + 0x600, k + 0x20000, 0x160000000, k + 0x50000
        self.names = {launch.PROGRAM: k + 0x1000, launch.AT_PATH: k + 0x2000, launch.EXEC: k + 0x3000}
        self.inner = self.names[launch.AT_PATH] + 292
        self.stops, self.words, self.user, self.commands = {}, {}, {}, []
        self.info = dict(apple_root_errno=0, init_trace=dict(initproc_matched=True))
        paths = [self.names[launch.PROGRAM] + n for n in (276, 348, 416, 512)]
        with patch.object(launch, "direct_calls", return_value=paths), patch.object(launch, "direct_call",
                                                                                 return_value=self.inner):
            self.observer = launch.Observer(None, self.names, self.info, self.request, self.read, self.stops)
        self.record = self.info["init_exec"]

    def request(self, command):
        self.commands.append(command)
        if command.startswith("m"):
            addr, count = (int(v, 16) for v in command[1:].split(","))
            return self.user[addr][:count].hex()
        self.assertRegex(command, r"^[Zz]1,[0-9a-f]+,4$")
        return "OK"

    def read(self, addr, length):
        data = self.words[addr][:length]
        self.assertEqual(len(data), length)
        return data

    def stop(self, label, x0, x1=0, x2=0, *, lr=0, frame=None):
        addr, = [k for k, v in self.stops.items() if v == label]
        del self.stops[addr]
        self.observer.observe(label, [x0, x1, x2] + [0] * 27 + [lr, frame or self.sp, addr])

    def attempt(self, path=launch.RELEASE, *, proc=None, delta=416, scratch=None):
        self.words[self.path] = (path.encode() + b"\0").ljust(64, b"\0")
        self.stop("init_path", proc or self.proc, scratch or self.scratch, self.path,
                  lr=self.names[launch.PROGRAM] + delta + 4)

    def enter(self, *, argp=None, caller=None):
        self.frame = self.sp - 160
        length = len(self.record["attempts"][-1]["path"]) + 1
        vector = self.scratch + ((length + 7) & ~7)
        self.words[self.frame + 56] = struct.pack("<4Q", self.scratch, argp or vector, 0, 0)
        self.stop("init_exec", self.proc, self.frame + 56, lr=caller or self.inner + 4, frame=self.frame)

    def leave(self, error):
        self.stop("init_exec_return", error, frame=self.frame)
        self.stop("init_path_return", error)

    def dyld(self, argv0=launch.RELEASE):
        stack = 0x160005000
        self.user[stack + 16] = struct.pack("<QQ", stack + 96, 0)
        self.user[stack + 96] = argv0.encode().ljust(16, b"\0")
        self.observer.argv([0] * 31 + [stack, 0])

    def test_entrypoint_requires_active_release_exec(self):
        self.observer.begin(self.proc)
        self.attempt(launch.CANDIDATES[1], delta=348)
        self.enter()
        with self.assertRaisesRegex(ValueError, "release exec"):
            self.observer.check_entrypoint()
        self.leave(2)
        self.attempt()
        with self.assertRaisesRegex(ValueError, "release exec"):
            self.observer.check_entrypoint()
        self.enter()
        self.observer.check_entrypoint()
        self.leave(0)
        with self.assertRaisesRegex(ValueError, "release exec"):
            self.observer.check_entrypoint()

    def test_development_absent_then_release(self):
        self.observer.begin(self.proc)
        self.attempt(launch.CANDIDATES[1], delta=348)
        self.enter()
        self.leave(2)
        self.attempt()
        self.enter()
        self.dyld()
        self.assertFalse(self.observer.complete)
        self.leave(0)
        self.assertTrue(self.observer.complete)
        self.assertFalse(self.stops)
        self.assertEqual([row["exec_errno"] for row in self.record["attempts"]], [2, 0])
        self.assertTrue(launch.confirm(self.record, True))
        self.assertNotIn("launchd_observed", self.info)
        with self.assertRaisesRegex(ValueError, "before authenticated"):
            launch.confirm(self.record, False)

    def test_path_preparation_failure(self):
        self.observer.begin(self.proc)
        self.attempt(launch.CANDIDATES[1], delta=348)
        self.stop("init_path_return", 14)
        first = self.record["attempts"][0]
        self.assertEqual((first["exec_entered"], first["exec_errno"], first["path_errno"]), (False, None, 14))
        self.assertIn(f"z1,{self.names[launch.EXEC]:x},4", self.commands)
        self.attempt()
        self.enter()
        self.leave(0)
        with self.assertRaisesRegex(ValueError, "missing init arguments"):
            launch.confirm(self.record, True)
        self.dyld()
        self.assertTrue(launch.confirm(self.record, True))

    def test_denial_and_preexisting_stops(self):
        self.info["apple_root_errno"] = 80
        self.assertFalse(launch.confirm(self.record, False))
        with self.assertRaisesRegex(ValueError, "unverified"):
            self.observer.begin(self.proc)
        self.info["apple_root_errno"] = 0
        self.stops[self.names[launch.AT_PATH]] = "panic"
        with self.assertRaisesRegex(ValueError, "cannot observe"):
            self.observer.begin(self.proc)
        self.assertFalse(self.commands)

    def test_caller_frame_and_argument_rejection(self):
        for bad in ("unknown_path", "wrong_proc", "unaligned", "path_site", "exec_lr", "argp",
                    "exec_sp", "path_sp", "mismatch", "zero_without_exec", "bad_argv", "double_begin"):
            with self.subTest(case=bad), self.assertRaises(ValueError):
                self.setUp()
                self.observer.begin(self.proc)
                self.attempt("/sbin/another" if bad == "unknown_path" else launch.RELEASE,
                             proc=self.proc + 8 if bad == "wrong_proc" else self.proc,
                             scratch=self.scratch + 1 if bad == "unaligned" else self.scratch,
                             delta=272 if bad == "path_site" else 416)
                if bad == "zero_without_exec":
                    self.stop("init_path_return", 0)
                self.enter(caller=self.inner if bad == "exec_lr" else None,
                           argp=self.scratch + 80 if bad == "argp" else None)
                if bad == "bad_argv":
                    self.dyld("/sbin/other")
                self.stop("init_exec_return", 0, frame=self.frame + (16 if bad == "exec_sp" else 0))
                self.stop("init_path_return", 2 if bad == "mismatch" else 0,
                          frame=self.sp + (16 if bad == "path_sp" else 0))
                if bad == "double_begin":
                    self.observer.begin(self.proc)

    def test_path_failure_or_repeated_candidate(self):
        self.observer.begin(self.proc)
        self.attempt(launch.CANDIDATES[1], delta=348)
        self.enter()
        self.leave(2)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.attempt(launch.CANDIDATES[1], delta=348)

    def test_final_exec_failure_is_not_completion(self):
        self.observer.begin(self.proc)
        self.attempt()
        self.enter()
        self.leave(8)
        self.assertFalse(self.observer.complete)
        self.assertFalse(self.stops)
        self.assertEqual(self.record["attempts"][0]["exec_errno"], 8)
        with self.assertRaises(ValueError):
            launch.confirm(self.record, True)


class GuestEvidence(unittest.TestCase):
    def test_observed_vfs_and_process_records(self):
        report = json.loads((EVIDENCE / "vfs-root.json").read_bytes())
        self.assertEqual(report["firmware"]["darwinboot"], report["modules"]["drivers/DarwinBoot"])
        self.assertEqual((report["esp"]["boots"], report["esp"]["cpus"], report["esp"]["timer_irq"]), (5, 8, 27))
        self.assertTrue(report["esp"]["distinct_threads"] and report["esp"]["timer_17"])
        self.assertEqual(report["unbound_count"], 4)
        native = report["process_layout"]["kernel"]
        trace.validate(report["process_layout"], native)
        trace.validate(report["mount_layout"], native, mounts=True)
        self.assertNotEqual(report["mount_layout"]["record"], report["process_layout"]["record"])
        runs = report["runs"]
        self.assertEqual(len({row["chain"] for row in runs}), len(runs))
        self.assertEqual({row["serial"] for row in runs}, {False, True})
        self.assertEqual(len(runs), 4)
        self.assertEqual({(r["single_queue"], r["serial"], tuple(r["order"])) for r in runs},
                         {(False, False, ("OS", "SystemOS")), (False, True, ("OS", "SystemOS")),
                          (True, True, ("OS", "SystemOS")), (False, True, ("SystemOS", "OS"))})
        for row in runs:
            if row["serial"]:
                self.assertEqual(set(row["checkpoint_reads"]), {"OS", "SystemOS"})
                for meta in row["checkpoint_reads"].values():
                    self.assertEqual((meta["metadata_blocks"], meta["missing"]), (11, []))
            else:
                self.assertNotIn("checkpoint_reads", row)
            self.assertEqual(vfs.confirm(row), [1, 1])
            data = row["vfs_root"]
            self.assertTrue(data["same_summary"])
            sample, other = data["samples"]
            self.assertEqual(sample["entries"], other["entries"])
            self.assertTrue(sample["entries"][0]["root"])
            self.assertEqual(sample["entries"][0]["source"], "/dev/" + row["publication"]["bsd"])
            if row["single_queue"]:
                self.assertTrue(row["packed_unchanged"])
                self.assertEqual(row["device_reads"], {"userdata": 282})
            else:
                self.assertEqual(row["device_reads"], {"OS": 199, "SystemOS": 82})
            self.assertEqual(row["audit"], [80, 1, row["publication"]["device"]])
            volumes = row["publication"]["volumes"]
            self.assertEqual(volumes["OS"]["bsd"], row["publication"]["bsd"])
            self.assertTrue(volumes["OS"]["selected"] and not volumes["SystemOS"]["selected"])
            self.assertEqual((row["write_requests"], row["verified"], row["owner_trust"]), (0, 281, 0))
            self.assertEqual((row["root_errno"], row["ignition_errno"], row["exit_status"]), (80, None, 1))
            self.assertEqual(row["events"], ["root_audit", "panic"])
            self.assertEqual(row["init_attempts"], 0)
            self.assertFalse(row["exec_confirmed"] or row["launchd"] or row["pid1"])
            self.assertTrue(all(p[1:] == ["kernel_task", 0, None] for p in row["samples"]))

    def test_d93ap_native_calls_in_two_builds(self):
        runs = json.loads((EVIDENCE / "launchd-exec.json").read_bytes())
        baseline = json.loads((EVIDENCE / "userland.json").read_bytes())
        packed = json.loads((EVIDENCE / "guest-userdata.json").read_bytes())
        early = json.loads((EVIDENCE / "pre-root.json").read_bytes())
        expected = json.loads((EVIDENCE / "launchd-media.json").read_bytes())
        self.assertEqual(runs["upstream"], baseline["upstream"])
        self.assertEqual(runs["os_sha256"], expected["volumes"]["OS"])
        self.assertEqual(runs["lib_closure"], hashlib.sha256((EVIDENCE / "launchd-closure.json").read_bytes()).hexdigest())
        self.assertEqual(runs["import_names"], hashlib.sha256((EVIDENCE / "launchd-symbols.json").read_bytes()).hexdigest())
        candidates = runs["candidate_files"]
        self.assertEqual(set(candidates), set(launch.CANDIDATES))
        self.assertEqual(candidates[launch.RELEASE]["sha256"], expected["launchd"]["sha256"])
        self.assertEqual(candidates[launch.RELEASE]["mode"], "0o100755")
        self.assertTrue(all(candidates[path] is None for path in launch.CANDIDATES[:-1]))
        old, new = runs["original"], runs["joined"]
        for name in ("source", "build", "kernel"):
            self.assertEqual(old[name], baseline[name])
        self.assertEqual(old["layout"], baseline["process_layout"]["sha256"])
        self.assertEqual(old["reference"], hashlib.sha256((EVIDENCE / "userland.json").read_bytes()).hexdigest())
        self.assertEqual(new["build"], 51977619912)
        self.assertNotEqual(old["kernel"], new["kernel"])
        self.assertNotEqual(old["layout"], new["layout"])
        self.assertEqual(new["esp"]["boots"], 5)
        self.assertEqual((new["esp"]["cpus"], new["esp"]["timer_irq"]), (8, 27))
        self.assertEqual((new["esp"]["timer_interrupts"], new["esp"]["sched_tick"]), (17, 54))
        for tag, artifact in new["artifacts"].items():
            self.assertRegex(artifact["sha256"], "^[0-9a-f]{64}$", tag)
            self.assertGreater(artifact["id"], 0)
        self.assertTrue(new["esp"]["timer_17"] and new["esp"]["distinct_threads"])
        self.assertEqual(new["objects"]["current"], packed["objects"]["current"])
        self.assertEqual(new["objects"]["changed"], ["MadridQemuStorage.o", "NativeVirtioBlock.late.o"])
        self.assertEqual(new["packed"], packed["single"]["image_after"])
        self.assertEqual(new["container"], packed["single"]["container"])
        self.assertEqual(new["data_ranges"], early["data_ranges"])
        absent = runs["missing_systemos"]
        self.assertEqual(absent["order"], ["OS"])
        self.assertEqual(absent["driver"], dict(event="refused", slot=30, error=2, devices=0, reads=0))
        self.assertEqual((absent["exit_status"], absent["init_exec"]["attempts"]), (1, []))
        self.assertIs(absent["root_ioctl_seen"], False)
        self.assertIsNone(absent["root_errno"])
        self.assertIsNone(absent["launchd"])
        cases = old["boots"] + new["boots"]
        self.assertEqual([r["serial"] for r in cases], [True, False, True, True])
        self.assertEqual([r["single_queue"] for r in cases], [False, False, True, False])
        self.assertEqual(len({r["chain"] for r in cases}), 4)
        tc = json.loads((EVIDENCE / "launchd-jobs.json").read_bytes())["integrity"]["trustcache"]
        for case in cases:
            self.assertTrue(case["os_mounted"])
            self.assertEqual(case["live_cache"], dict(size=94884, sha256=tc))
            expected = {"userdata": 282} if case["single_queue"] else {"OS": 199, "SystemOS": 82}
            self.assertEqual(case["device_reads"], expected)
            self.assertEqual((case["verified"], case["write_requests"], case["owner_trust"]), (281, 0, 0))
            self.assertEqual((case["root_errno"], case["audit"], case["exit_status"]), (80, 80, 1))
            self.assertEqual(case["init_exec"], dict(path_calls=[276, 348, 416, 512], exec_call=292, attempts=[]))
            self.assertIsNone(case["ignition_errno"])
            self.assertEqual(case["samples"], [[k, "kernel_task", 0, None] for k in ("IOFindBSDRoot", "root_audit", "panic")])
            for key in ("pid1", "exec_confirmed", "launchd"):
                self.assertIs(case[key], False)
            self.assertFalse(launch.confirm(case["init_exec"], False))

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

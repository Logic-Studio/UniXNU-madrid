"""Mandatory offline checks. No USB connection, firmware downloads or block-device writes."""
from hashlib import sha256
from io import BytesIO
import gzip
import json
import runpy
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import tomllib
from types import SimpleNamespace
import unittest
import zlib

from check_board import DEVICE, PROFILE, SOC, UPSTREAM, resolved
import stock
import runtime
import firmware
import verify_prelink
import boot_extensions
import verify_ipsw
import boot_collection
import extents
import storage_target
import darwin_loader
import fileset_budget
import metal
import hid_target
import hid_abi
import hid_link
import hid_trace
import verify_outputs
import boot_observation
import verify_efi
import virtual_window
import memory
import handoff
import reservations
import stage_ramdisk
from storage_fixture import synthetic_gpt, synthetic_luns, regions, root_fixture, virtual_qcow
import bundle
import package_runs
import power
import wireless
import adreno
import gen8
import camera_bus
import board_abi
import platform_rpc
from build_drivers import service_command
from adt import adt_nodes, check_platform, check_root, check_security_inputs
from wiring import camera_modules, compile_tree, endpoints, header, index, read_tree

sys.path.insert(0, str(DEVICE))
sys.path.insert(0, str(UPSTREAM / "scripts"))
from package import check
from unixnu.devicetree import compile_hardware, generate
from unixnu.util import Error


class Hardware(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        cls.dtb = cls.work / "madrid.dtb"
        cls.data = compile_tree(DEVICE / "dts/madrid.dts", SOC, cls.dtb)
        cls.board, cls.patches = resolved(UPSTREAM.resolve(), SOC.resolve(), cls.work)

    def test_resolved_16k_configuration(self):
        board = self.board
        self.assertEqual(board["board"]["os_profile"], PROFILE)
        self.assertEqual(board["payload"]["runtime"]["gpu_backend"], "native")
        self.assertEqual(board["payload"]["runtime"]["trust_components"],
                         ["StaticTrustCache", "Cryptex1,SystemTrustCache"])
        self.assertFalse(board["payload"]["runtime"]["enabled"])
        self.assertEqual(board["arch"]["page_size"], 16384)
        self.assertEqual(board["kernel"]["defconfig"], "madrid_defconfig")
        self.assertEqual(len(self.patches), 112)

    def test_pinned_feeds(self):
        sources = tomllib.loads((DEVICE / "feeds.toml").read_text("utf8"))["source"]
        lock = tomllib.loads((DEVICE / "unixnu.lock").read_text("utf8"))["source"]
        self.assertEqual(sources[0]["git"], "https://github.com/Logic-Studio/UniXNU-sm8975-common.git")
        self.assertEqual(sources[1]["git"], "https://github.com/UniXNU/QcomQshSensors.git")
        for src in sources + self.board["source"]:
            self.assertEqual(src["commit"], lock[src["name"]]["commit"])
        self.assertEqual(self.board["os"]["xnu_revision"], lock["xnu"]["commit"])

    def test_package_sources(self):
        self.assertEqual(self.board["package"]["unixnu"], "../UniXNU")
        self.assertEqual((DEVICE / "scripts/package.sh").read_bytes(),
                         (UPSTREAM / "templates/package.sh").read_bytes())
        audit = json.loads((DEVICE / "evidence/firmware.json").read_bytes())
        source = tomllib.loads((DEVICE / "firmware.toml").read_text("utf8"))["reference"]["ota"]
        expected = {path: [source, row["sha256"], group]
                    for group, files in [*audit["files"].items(), ("PAS metadata", audit["pas"]),
                                         ("FIG candidates", audit["wireless"]["candidates"])]
                    for path, row in files.items()}
        lines = (DEVICE / "proprietary-files.txt").read_text("ascii").splitlines()
        rows = [line.split(" | ") for line in lines if line and not line.startswith("#")]
        self.assertEqual(len(rows), 80)
        self.assertEqual({name: fields for name, *fields in rows}, expected)

    def test_v57ap_profile(self):
        spec = self.board["ipsw"]
        self.assertEqual([spec[k] for k in ("product", "device_class", "version", "build", "chip_id", "board_id")],
                         ["iPhone18,3", "v57ap", "27.0.1", "24A446", 0x8150, 8])
        self.assertEqual(spec["fetch"], ["KernelCache", "DeviceTree", "StaticTrustCache",
                                          "Cryptex1,SystemTrustCache", "Cryptex1,AppTrustCache", "OS",
                                          "Cryptex1,SystemOS"])
        self.assertEqual(len(spec["sha256"]), 7)
        self.assertEqual(spec["sha256"]["043-69297-793.dmg.trustcache"],
                         "821af680e62806b57e777f65a97c88a696eb0ce6f87d9aebf91570380de527d7")
        self.assertEqual(self.board["payload"]["trust_cache_sha256"],
                         ["1a987e8ac16ba31c017b0a0b9fdf26cf355a27c7b8780471b7dd94fb79b6e96b"])
        for digest in [spec["archive_sha256"], *spec["sha256"].values()]:
            self.assertEqual(len(bytes.fromhex(digest)), 32)
        prelink = self.board["kernel"]["prelink"]
        boot_extensions.check_roots(prelink["roots"])
        self.assertEqual(len(set(prelink["roots"])), 17)
        self.assertEqual(prelink["tool"], "build/madrid/abi/kits/XnuPrelink/emit_prelink.py")
        self.assertIn(Path("emit_prelink.py"), board_abi.sources(UPSTREAM))
        self.assertEqual(prelink["extra_args"], ["--fileset-reference",
                         "build/xnu/fileset-reference/mach.release.bcm2837.unstripped.noctf"])
        self.assertEqual(self.board["root"]["os_volume_uuid"], self.board["payload"]["adt"]["root_match_volume_uuid"])

    def test_ipsw_member_representations(self):
        import hashlib
        import plistlib
        import zipfile
        from unittest.mock import patch

        spec = dict(self.board["ipsw"], sha256={})
        parts, blobs = {}, {}
        for i, key in enumerate(spec["fetch"]):
            disk = key in ("OS", "Cryptex1,SystemOS")
            name = f"test-{i}" + (".dmg.aea" if disk else ".im4p")
            raw = f"component {i}".encode()
            blobs[name] = b"wrapped" + raw if disk else raw
            spec["sha256"][name] = sha256(blobs[name]).hexdigest()
            parts[key] = dict(Digest=hashlib.sha384(raw).digest(), Info=dict(Path=name, Personalize=not disk))
        identities = [dict(ApChipID="0x8150", ApBoardID="0x08",
                           Info=dict(DeviceClass="v57ap", Variant=f"Customer {op} Install (IPSW)",
                                     RestoreBehavior=action), Manifest=parts)
                      for op, action in (("Erase", "Erase"), ("Upgrade", "Update"))]
        manifest = dict(SupportedProductTypes=[spec["product"]], ProductBuildVersion=spec["build"],
                        ProductVersion=spec["version"], BuildIdentities=identities)

        def inspect():
            archive = BytesIO()
            with zipfile.ZipFile(archive, "w") as f:
                f.writestr("BuildManifest.plist", plistlib.dumps(manifest))
                for name, blob in blobs.items():
                    f.writestr(name, blob)
            with zipfile.ZipFile(archive) as f:
                return verify_ipsw.inspect_manifest(f, spec)

        self.assertEqual(list(inspect().values()), spec["fetch"])
        app = parts["Cryptex1,AppTrustCache"]
        with patch.dict(app, Digest=bytes(48)), self.assertRaisesRegex(ValueError, "SHA-384"):
            inspect()
        with patch.dict(blobs, {"test-5.dmg.aea": b"wrong"}), self.assertRaisesRegex(ValueError, "dmg.aea"):
            inspect()
        upgrade = dict(parts, OS=dict(parts["OS"], Digest=bytes(48)))
        with patch.dict(identities[1], Manifest=upgrade), self.assertRaisesRegex(ValueError, "identities"):
            inspect()
        with patch.dict(spec, fetch=spec["fetch"][:-1]), self.assertRaisesRegex(ValueError, "seven"):
            inspect()

    def test_iokit_compilation(self):
        source, dest = "IOPlatformExpert.cpp", self.work / "MadridBoard.o"
        args = ["clang++", "-target", "arm64e-apple-ios27", "-O2", "-Xclang", "-fno-rtti",
                "-Wextra", "-Xclang", "-Wno-extra", "-c", source, "-o", "IOPlatformExpert.cpo"]
        def recipe(command):
            return service_command(dict(file=source, arguments=command), self.work, dest)
        result = recipe(args)
        self.assertEqual(result[:5], ["clang++", "-target", "arm64e-apple-ios27", "-Xclang", "-fno-rtti"])
        self.assertIn(str(dest), result)
        self.assertIn(str(DEVICE / "drivers/MadridBoard.cpp"), result)
        self.assertEqual([s for s in result if s.startswith("-O")], ["-Oz"])
        for item in (source, "IOPlatformExpert.cpo", "-Wno-extra"):
            self.assertNotIn(item, result)
        for invalid in (args[:-2], args + ["-o", "bad"], args + [source], [s for s in args if s != "-c"]):
            with self.assertRaisesRegex(ValueError, "compile recipe"):
                recipe(invalid)
        copied = service_command(dict(file=source, arguments=args + ["-MMD", "-MP", "-MF", "old.d",
                                 "-MT", "old.o", "-MJ", "old.json"]), self.work, dest, hid_target.DIGITIZER.source)
        self.assertIn(str(hid_target.DIGITIZER.source), copied)
        self.assertFalse(set(copied) & {"-MMD", "-MP", "-MF", "old.d", "-MT", "old.o", "-MJ", "old.json"})

    def test_drawable_batches(self):
        produced = metal.fixture()
        self.assertEqual(len(produced), 768)
        for n in (0, 1, 383, 384, 767, 769):
            with self.assertRaises(ValueError):
                metal.inspect(produced[:n] if n < 768 else produced+b"x")
        for at in (0, 48, 104, 112, 176, 240, 320, 352):
            bad = bytearray(produced)
            bad[at] ^= 1
            with self.assertRaises(ValueError):
                metal.inspect(bad)

    def test_hid_receiver_trace(self):
        rows = list(hid_trace.reports())
        self.assertEqual(len(rows), 9)
        data = b"".join(rows)
        self.assertEqual(len(data), 333)
        self.assertEqual(hid_trace.consume(data+b"next"), b"next")
        with self.assertRaises(ValueError):
            hid_trace.consume(data[:-1])
        for index, value in enumerate(data):
            with self.assertRaises(ValueError):
                hid_trace.consume(data[:index]+bytes([value ^ 1])+data[index+1:])
        text = hid_trace.markers()
        hid_trace.check_serial("\r\n".join(text))
        hid_trace.check_serial("MADRID-QEMU FAIL 08003", executed=False)
        with self.assertRaises(ValueError):
            hid_trace.check_serial(text[0], executed=False)
        for bad in (text[::-1], text[1:], text+text[:1], text+["MADRID-HID unknown"],
                    [text[0]+"00"] + text[1:], ["partial"+text[0]] + text[1:]):
            with self.assertRaises(ValueError):
                hid_trace.check_serial("\n".join(bad))

    def test_hid_provider_table(self):
        first, width = 0x1020, 8 * hid_abi.SLOTS
        region = {"va": 0x1000, "size": 2*width + 0x80}
        tags = list(range(hid_abi.SLOTS))
        pure = 1
        inputs = {first + 8*i: (pure if i == 180 else 1000+i, 1, 0, i, 1) for i in tags}

        def find(fixups):
            return hid_abi.provider_table(region, fixups, pure, tags)

        start, addresses = find(inputs)
        self.assertEqual((start, len(addresses), addresses[180]), (first, 207, pure))
        duplicate = {a + width + 32: row for a, row in inputs.items()}
        for bad in (dict(list(inputs.items())[1:]), inputs | duplicate,
                    inputs | {first-8: inputs[first]}, inputs | {first+width: inputs[first]},
                    inputs | {first: inputs[first+8]}, inputs | {first: (pure, 1, 0, 0, 1)},
                    inputs | {first+8*180: (1100, 1, 0, 180, 1)},
                    inputs | {first: (1000, 0, 0, 0, 1)}, inputs | {first: (1000, 1, 0, 0, 0)}):
            with self.assertRaises(ValueError):
                find(bad)

    def test_hid_linked_symbols(self):
        exports = set().union(*(c.entries | {c.vtable} for c in hid_target.CLIENTS))

        def merged(names, prefix=b"\0"):
            data = prefix
            entries = bytearray()
            for name, kind, value in names + [(key, 15, 0) for key in sorted(exports)]:
                entries += struct.pack("<IBBHQ", len(data), kind, int(kind == 15), 0, value)
                data += name.encode() + b"\0"
            return (struct.pack("<14I", 0xfeedfacf, 0x100000c, 2, 1, 2, 48, 0, 0, 0x32, 24, 2, 27 << 16, 0, 0)
                    + struct.pack("<6I", 2, 24, 80, len(entries)//16, 80+len(entries), len(data)) + entries + data)

        expected = {"_first": 0x1000, "_second": 0xfffffff000004000}
        valid = [(k, 3, v) for k, v in expected.items()]
        hid_link.verify_merged(merged(valid), expected)
        classic = merged(valid, b" \0")
        hid_link.verify_merged(classic, expected)
        for bad in (merged(valid, b" \x01"), merged(valid, b"X\0"), classic[:-1],
                    classic[:80] + struct.pack("<I", 1) + classic[84:]):
            with self.assertRaises(ValueError):
                hid_link.verify_merged(bad, expected)
        for bad in (valid[:1], valid*2, valid + [("_other", 1, 0)], valid[:1] + [("_second", 3, 0)],
                    valid[:1] + [("_second", 15, expected["_second"])]):
            with self.assertRaises(ValueError):
                hid_link.verify_merged(merged(bad), expected)

    def test_hid_objects(self):
        for client in hid_target.CLIENTS:
            with self.subTest(client=client.name):
                self.check_hid_client(client)

    def check_hid_client(self, client):
        names = b"\0"
        entries = bytearray()
        for defined, symbols in ((True, client.entries | {client.vtable}),
                                 (False, client.bridge | {"__ZN11IOHIDDevice5startEP9IOService"})):
            for symbol in sorted(symbols):
                entries += struct.pack("<IBBHQ", len(names), 15 if defined else 1, int(defined), 0, 0)
                names += symbol.encode() + b"\0"
        raw = (struct.pack("<14I", 0xfeedfacf, 0x100000c, 2, 1, 3, 120, 0, 0, 0x32, 24, 2, 27 << 16, 0, 0) +
               struct.pack("<II64x", 0x19, 72) +
               struct.pack("<6I", 2, 24, 152, len(entries)//16, 152 + len(entries), len(names)) + entries + names)
        kernel = SimpleNamespace(symbols=lambda: {0: client.bridge})
        headers = {p: "a"*64 for p in (hid_target.PUBLIC, hid_target.GENERATED, "TargetConditionals.h")}
        report = hid_target.describe(client, raw, kernel, headers)
        audit = hid_target.audit(client, raw, kernel, report)
        with self.assertRaises(ValueError):
            hid_abi.object_slots(client, raw)
        self.assertEqual((audit["bridge"], audit["missing_in_development"], audit["linked"]), (len(client.bridge), 1, False))
        for key in ("abi_qualified", "linked", "hardware_tested"):
            with self.assertRaises(ValueError):
                hid_target.audit(client, raw, kernel, {**report, key: True})
        for bad in (raw[:-1], raw[0:152] + bytes(4) + raw[156:], raw.replace(b"_madrid_", b"_broken_"),
                    raw.replace(b"11IOHIDDevice", b"11otherDevice")):
            with self.assertRaises(ValueError):
                hid_target.audit(client, bad, kernel, report)
        for symbols in (client.bridge | client.entries, set(), set(report["imports"])):
            with self.assertRaises(ValueError):
                hid_target.describe(client, raw, SimpleNamespace(symbols=lambda: {0: symbols}), headers)

    def test_no_monitor_contract(self):
        upstream = UPSTREAM / "profiles/os" / platform_rpc.REFERENCE / "patches/xnu-12377/macos-darwin26-kpi.patch"
        source = upstream.read_text("utf8")
        self.assertEqual(sha256(source.encode()).hexdigest(),
                         "329377813816cefb7546b7e3f79933dffe24ea5e75a4f4df569453137ee01781")
        patch = self.patches[-2].read_text("utf8")
        self.assertEqual(patch.count("\n--- a/"), 2)
        exports, body = patch.split("--- a/libkern/image4/image4_v2.c")
        self.assertEqual([line[1:] for line in exports.splitlines() if line.startswith("+_")],
                         list(platform_rpc.V2_REQUIRED))
        self.assertIn("+#if !NO_MONITOR || CONFIG_SPTM || XNU_MONITOR || PMAP_CS\n+#error ", body)
        marker = "+#define IMAGE4_V2_INVALID "
        self.assertEqual(body.split(marker, 1)[1], source.split(marker, 1)[1].split("diff --git ", 1)[0])
        self.assertEqual(body.count("return IMAGE4_V2_MONITOR_FAILED;"), 4)
        self.assertEqual(body.count("return IMAGE4_V2_INVALID;"), 2)
        self.assertEqual(body.count("return "), 6)

    def test_platform_rpc(self):
        record = json.loads(platform_rpc.RECORD.read_bytes())
        self.assertEqual(record["symbol"], platform_rpc.SYMBOL)
        self.assertEqual(int(record["selector"], 16), platform_rpc.METHOD)
        self.assertEqual(record["v57ap_sha256"], platform_rpc.DIGEST)
        self.assertEqual(len(record["address_operands"]), 11)
        self.assertEqual(record["bytes"], 480)
        imports = record["other_imports"]
        self.assertEqual(imports["storage_sha256"], platform_rpc.STORAGE_PIN)
        methods = imports["v2_methods"]
        self.assertEqual([m["native_symbol"] for m in methods], list(platform_rpc.V2_REQUIRED))
        self.assertEqual([m["normalized_sha256"] for m in methods], imports["companion_v2_normalized_sha256"])
        self.assertEqual([m["original_sha256"] for m in methods[2:]], imports["companion_v2_sha256"][2:])
        self.assertEqual([m["tail_operand"] for m in methods], [20, 12, None, None])
        reference = UPSTREAM / "profiles/os" / record["reference_profile"] / "profile.toml"
        profile = tomllib.loads(reference.read_text("utf8"))
        self.assertEqual(record["reference_kernelcache_sha256"], profile["kernel"]["prelink"]["kernelcache_sha256"])
        patch = self.patches[-1].read_text("utf8")
        self.assertIn("+" + record["symbol"] + "\n", patch)
        self.assertIn("LOCAL SERIALIZABLE", patch)
        self.assertIn("return kIOReturnUnsupported", patch)
        self.assertNotIn("->CallPlatformFunction(", patch)
        self.assertNotIn("->callPlatformFunction(", patch)
        ops = [((0xd2800000 if i == 0 else 0xf2800000) | (i << 21) |
                ((platform_rpc.METHOD >> (16*i)) & 0xffff) << 5 | 12) for i in range(4)]
        self.assertTrue(platform_rpc.literal(struct.pack("<4I", *ops), platform_rpc.METHOD))
        for index in range(4):
            changed = ops.copy()
            changed[index] ^= 32
            self.assertFalse(platform_rpc.literal(struct.pack("<4I", *changed), platform_rpc.METHOD))
        ops[1] ^= 1
        self.assertFalse(platform_rpc.literal(struct.pack("<4I", *ops), platform_rpc.METHOD))

    def test_platform_exports(self):
        symbol = board_abi.RESET_NAME
        self.assertEqual(board_abi.unique({11: [symbol]}, symbol), 11)
        for table in ({}, {11: [symbol], 12: [symbol]}):
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                board_abi.unique(table, symbol)
        with self.assertRaisesRegex(ValueError, "V57AP donor"):
            board_abi.reviewed(b"unrelated", self.work)

    def test_boot_extension_set(self):
        from copy import deepcopy
        b = boot_extensions
        roots = self.board["kernel"]["prelink"]["roots"]
        for name in roots:
            with self.assertRaisesRegex(ValueError, "startup roots"):
                b.check_roots([r for r in roots if r != name])
        for extra in (roots[0], "com.apple.kec.pthread"):
            with self.assertRaises(ValueError):
                b.check_roots([*roots, extra])
        rows = {n: dict(OSBundleRequired="Local-Root" if n in (b.APPLE, b.V2, b.APFS) else "Root",
                        OSBundleLibraries={}, AppleSecurityExtension=n in b.SECURITY) for n in b.CONTRACT}
        rows[b.COMPRESSION]["AppleKernelExternalComponent"] = True
        for name, cls, value in ((b.APPLE, "AppleImage4", "defaults"), (b.V2, "Image4", "defaults"),
                                 (b.AMFI, "AppleMobileFileIntegrity", "IOBSD"), (b.AKS, "AKSAnalytics", "IOKit"),
                                 (b.APFS, b.APFS, "IOBSD"), (b.DECMPFS, b.DECMPFS, "IOBSD")):
            item = dict(CFBundleIdentifier=name, IOClass=cls.replace(".", "_"))
            if value == "defaults":
                item.update(IOProviderClass="IOPlatformDevice", IONameMatch=value)
            else:
                item.update(IOProviderClass="IOResources", IOResourceMatch=value)
            rows[name]["IOKitPersonalities"] = {cls: item}
        for t in (3, 4, 7, 8, 9, 10, 11, 12):
            item[f"com.apple.AppleFSCompression.providesType{t}"] = True
        b.metadata(rows, deepcopy(rows), roots)
        for name in b.SECURITY:
            bad = deepcopy(rows)
            del bad[name]
            with self.assertRaisesRegex(ValueError, "security extension set"):
                b.metadata(rows, bad, roots)
        for name, fields in ((b.V2, {"IOKitPersonalities": {}}), (b.APPLE, {"OSBundleRequired": "Root"}),
                             (b.AMFI, {"OSBundleLibraries": {"absent": "1.0"}}),
                             (b.COMPRESSION, {"AppleKernelExternalComponent": False}),
                             (b.CORE, {"_NativePrelinkEarlySecurityInit": 1})):
            bad = deepcopy(rows)
            bad[name].update(fields)
            with self.assertRaises(ValueError):
                b.metadata(rows, bad, roots)
        del item["com.apple.AppleFSCompression.providesType12"]
        with self.assertRaisesRegex(ValueError, "compression type"):
            b.metadata(rows, deepcopy(rows), roots)

    def test_root_device_transfers(self):
        from verify_efi import check_roots, root_markers
        a, b = root_markers()
        check_roots(a+"\r\n"+b+"\r\n")
        check_roots("MADRID-QEMU FAIL 08003", executed=False)
        for bad in (a, b, b+"\n"+a, a+"\n"+b+"\n"+a, a+"\n"+b[:-1], a+"\n"+b+"x"):
            with self.assertRaisesRegex(ValueError, "read trace"):
                check_roots(bad)
        with self.assertRaises(ValueError):
            check_roots(a+"\n"+b, executed=False)

    def test_primary_kernel_discovery(self):
        base, offset = boot_collection.LINK, 16384
        va, pc = base+offset, base+3*offset
        data = bytearray(offset + 352)
        for pos in (48, offset + 64):
            struct.pack_into("<II", data, pos+8, 6, 68)
            struct.pack_into("<Q", data, pos+272, pc)
        struct.pack_into("<I", data, offset+24, boot_collection.IN_CACHE)
        def seg(name, start=base, size=8*offset):
            return dict(name=name, va=start, size=size, fileoff=0)
        primary = SimpleNamespace(kind=12, data=data, base=base, entries={"com.apple.kernel": (va, offset)},
            segments=[seg(n) for n in ("__TEXT", "__TEXT_EXEC", "__DATA_CONST", "__DATA",
                                       "__PRELINK_TEXT", "__PRELINK_INFO")], commands=[(5, 48, 288)])
        kernel = SimpleNamespace(kind=2, data=data, base=va, commands=[(25, offset+32, 32), (5, offset+64, 288)],
            segments=[seg("__TEXT", va), seg("__LASTDATA_CONST", va, offset)] + [
                seg(n, va, 0) for n in ("__LAST", "__PLK_TEXT_EXEC", "__PLK_DATA_CONST",
                                        "__PRELINK_TEXT", "__PRELINK_DATA", "__PRELINK_INFO")],
            symbols=lambda: {pc: ["__start"], va: ["__mh_execute_header"]},
            section=lambda _: {"segment": "__TEXT_EXEC"})
        check = boot_collection.header
        self.assertEqual(check(primary, kernel)["name"], "__PRELINK_INFO")
        for at in (offset+27, 11, offset+11, 56, offset+72, 48+272, offset+64+272):
            data[at] ^= 128
            with self.assertRaises(ValueError):
                check(primary, kernel)
            data[at] ^= 128
        for i in (3, 4, 5, 6, 7):
            kernel.segments[i]["size"] = offset
            with self.assertRaises(ValueError):
                check(primary, kernel)
            kernel.segments[i]["size"] = 0
        primary.segments[4]["size"] = 0x03000000
        with self.assertRaises(ValueError):
            check(primary, kernel)

    def test_root_object_boundary(self):
        t = storage_target
        self.assertEqual(t.target.revision(t.FAMILY), "7edb88fbae296fb7c8ce2f64e115e116e566d51c")
        self.assertEqual(t.CLIENT.bridge, {"_madrid_root_blocks", "_madrid_root_read"})
        self.assertEqual(len(t.PURE), 14)
        self.assertEqual(t.OVERRIDES - t.PURE, {0, 1, 7, 14})
        self.assertFalse(t.OWNED & t.OVERRIDES)
        self.assertEqual(len(set(range(t.SLOTS))-t.OWNED-t.OVERRIDES), 161)
        self.assertEqual(t.INSTANCE, 144)
        headers = {**t.HEADERS, "TargetConditionals.h": "a"*64}
        t.check_headers(headers)
        for name in headers:
            with self.subTest(header=name):
                with self.assertRaisesRegex(ValueError, "header"):
                    t.check_headers({k: v for k, v in headers.items() if k != name})
                with self.assertRaisesRegex(ValueError, "header"):
                    t.check_headers(headers | {name: "" if name == "TargetConditionals.h" else "0"*64})

    def test_compile_headers_canonical_temp_path(self):
        # Model two spellings of the same temporary root without creating a symlink.
        root = self.work/"headers"
        sub = root/"nested"
        sub.mkdir(parents=True)
        (root/"TargetConditionals.h").write_bytes(b"test")
        deps = root/"kernel.d"
        deps.write_text("obj: TargetConditionals.h\n", encoding="ascii")
        self.assertEqual(hid_target.dependencies(deps, root, sub/".."),
                         {"TargetConditionals.h": sha256(b"test").hexdigest()})

    def test_local_storage_dispatch(self):
        client = storage_target.CLIENT
        method = "__ZN16MadridRootDevice12doEjectMediaEv"
        table = b"\0"+client.vtable.encode()+b"\0"
        strings = table+method.encode()+b"\0"
        # One N_SECT method at +4, one exported vtable and one arm64e relocation.
        def sample(addr=4, section=1, flags=0xbe000001):
            hdr = struct.pack("<14I", 0xfeedfacf, 0x100000c, 2, 1, 3, 280, 0, 0, 0x32, 24, 2, 27 << 16, 0, 0)
            seg = struct.pack("<II56xII", 25, 232, 2, 0)
            code = struct.pack("<16s16sQQIIII16x", b"__text", b"__TEXT", 0, 16, 312, 2, 0, 0)
            data = struct.pack("<16s16sQQIIII16x", b"__const", b"__DATA", 16, 24, 328, 3, 352, 1)
            symbols = struct.pack("<6I", 2, 24, 360, 2, 392, len(strings))
            return (hdr + seg + code + data + symbols + bytes(32)
                    + struct.pack("<QII", 0x8001461600000000, 16, flags)
                    + struct.pack("<IBBHQ", 1, 15, 2, 0, 16)
                    + struct.pack("<IBBHQ", len(table), 14, section, 0, addr) + strings)
        raw = sample()
        self.assertNotIn(method, hid_target.symbols(client, raw)[0])
        self.assertEqual(hid_abi.dispatch_slots(client, raw, 1, local_slots={0}), [(method, 0x4616)])
        with self.assertRaises(ValueError):
            hid_abi.dispatch_slots(client, raw, 1)
        for bad in (sample(addr=16), sample(addr=5), sample(section=2), sample(flags=0x0e000001),
                    raw.replace(b"MadridRootDevice12", b"ObjectRootDevice12")):
            with self.assertRaises(ValueError):
                hid_abi.dispatch_slots(client, bad, 1, local_slots={0})

    def test_primary_dependency_versions(self):
        version = boot_collection.version
        self.assertEqual(version("1"), version("1.0.0"))
        order = ["1.0.0d0", "1a2", "1b1", "1fc1", "1.0", "1.0.1", "10.0.0d3"]
        self.assertEqual(order, sorted(reversed(order), key=version))
        for bad in ("", -1, "1f0", "-1.0", "0.0.1.2", "1b256", "1.1.10000", "1a", "1.0d9x"):
            with self.assertRaises(ValueError):
                version(bad)
        def bundle(name, **attributes):
            return dict(CFBundleIdentifier=name, CFBundlePackageType="KEXT", CFBundleExecutable="bundle",
                        CFBundleVersion="1.0", OSBundleCompatibleVersion="1.0b1", **attributes)
        a = bundle("a", AppleKernelExternalComponent=True)
        b = bundle("b", OSBundleLibraries={"a": "1b1"}, AppleSecurityExtension=True)
        graph = {"a": a, "b": b}
        check = boot_collection.dependencies
        self.assertEqual(check(graph), {"external_closure": 1, "security_closure": 2, "dependencies": 1,
                                        "external_components": ["a"]})
        for delta in ({"OSBundleLibraries": {"b": "1"}}, {"CFBundleVersion": "1.0d1"},
                      {"OSBundleCompatibleVersion": "2"}, {"CFBundleIdentifier": "wrong"},
                      {"OSKernelResource": True}, {"OSBundleLibraries": {"absent": "1"}}):
            with self.assertRaises(ValueError):
                check({**graph, "a": {**a, **delta}})
        with self.assertRaises(ValueError):
            check({**graph, "b": {**b, "OSBundleLibraries": {"a": "2"}}})

    def test_primary_extension_section(self):
        import plistlib
        row = {"CFBundleIdentifier": "example"}
        info = {"_PrelinkKCID": bytes(16), "OSPrelinkInfoContainsUUIDs": True,
                "_PrelinkInfoDictionary": [row]}
        def decode(data, address=16384, offset=0):
            section = dict(segment="__PRELINK_INFO", name="__info", va=address, size=len(data))
            image = SimpleNamespace(sections=[section], read=lambda a, n: data, offset=lambda a: offset)
            return boot_collection.prelink(image, dict(va=16384, filesize=4096, fileoff=0))
        xml = plistlib.dumps(info)
        self.assertEqual(decode(xml+bytes(4)), {"example": row})
        for bad in (xml, xml+b"\0x", b"\0", plistlib.dumps({**info, "_PrelinkKCID": bytes(8)})+b"\0",
                    plistlib.dumps({**info, "_PrelinkInfoDictionary": [row, row]})+b"\0"):
            with self.assertRaises(ValueError):
                decode(bad)
        for args in ((16388, 0), (16384, 4)):
            with self.assertRaises(ValueError):
                decode(xml+b"\0", *args)

    def test_early_provider_record(self):
        def probe(starts, writable=3):
            buf = bytearray(1024)
            struct.pack_into("<I", buf, 60, writable)
            for offset in starts:
                struct.pack_into("<I4x64s", buf, offset+8, 1, boot_collection.PROVIDER.encode())
            image = SimpleNamespace(data=buf, segments=[dict(command_offset=0, filesize=len(buf), va=0)],
                                    read=lambda start, n: buf[start:start+n])
            return boot_collection.provider_records(image, 128)
        self.assertEqual(probe([128]), 1)
        for args in (([],), ([128, 512],), ([129],), ([512],), ([128], 1), ([900],)):
            with self.assertRaises(ValueError):
                probe(*args)

    def test_boot_extension_targets(self):
        def component(base):
            code = dict(name="__text", segment="__TEXT_EXEC", va=base, size=64)
            data = dict(name="__data", segment="__DATA", va=base+256, size=256)
            table = dict(name="__mod_init_func", segment="__DATA_CONST", va=base+512, size=8)
            return SimpleNamespace(sections=[code, data, table],
                                   section=lambda a: code if a < base+64 else data,
                                   read=lambda a,n: bytes(n), function_starts=lambda: [base, base+4])
        a, b = component(0), component(1024)
        old = {436: (0, 1, 0, 3, 0), 512: (4, 1, 0, 4, 0)}
        valid = {site+1024: (target+1024, *flags) for site, (target, *flags) in old.items()}
        def count(new):
            return boot_extensions.entry_points(a, b, 1024, old, new, 1280)
        self.assertEqual(count(valid), 1)
        for site in valid:
            bad = valid.copy()
            target, *flags = bad.pop(site)
            for wrong in (bad, {**bad, site: (target ^ 4, *flags)}, {**bad, site: (target, 0, 0, 0, 0)}):
                with self.assertRaises(ValueError):
                    count(wrong)
        b.read = lambda a,n: b"X"*n
        with self.assertRaisesRegex(ValueError, "changed extension code"):
            count(valid)
        image = SimpleNamespace(sections=[dict(name="__auth_got", va=0, size=16)])
        api = {100: "_img4_interface_register", 200: "_mac_policy_register"}
        required = tuple(api.values())
        binding = boot_extensions.bindings
        self.assertEqual(binding(image, {0: (100,), 8: (200,)}, api, required), list(required))
        for pointers in ({}, {0: (100,), 8: (100,)}, {8: (200,), 16: (100,)}):
            with self.assertRaisesRegex(ValueError, "missing startup imports"):
                binding(image, pointers, api, required)

    def test_fileset_clearance(self):
        page = 16384
        roots = {"__PRELINK_TEXT": (0, 5*page), "__DATA_CONST": (5*page, 12*page),
                 "__TEXT_EXEC": (12*page, 17*page), "__DATA": (20*page, 25*page)}
        kernel = {"__TEXT": (0, 3*page), "__DATA_CONST": (5*page, 7*page),
                  "__LASTDATA_CONST": (7*page, 8*page), "__TEXT_EXEC": (13*page, 16*page),
                  "__KLD": (16*page, 17*page), "__DATA": (20*page, 23*page)}
        retained = {"__TEXT_EXEC": (12*page, 13*page), "__DATA_CONST": (10*page-1, 11*page),
                    "__DATA": (24*page, 25*page)}
        result = fileset_budget.measure(roots, kernel, [retained])
        self.assertEqual([r["whole_pages"] for r in result["groups"].values()], [2, 1, 3, 1])
        self.assertEqual(result["groups"]["__DATA_CONST"]["remaining_bytes"], 2*page-1)
        adjacent = dict(roots, __DATA=(17*page, 25*page))
        self.assertEqual(fileset_budget.measure(adjacent, kernel, [retained])
                         ["groups"]["__TEXT_EXEC"]["remaining_bytes"], 0)
        for outer, inner, extra in (
                (dict(roots, __DATA=(16*page, 25*page)), kernel, retained),
                (dict(roots, __SPARE=(18*page, 19*page)), kernel, retained),
                (roots, dict(kernel, __KLD=(16*page+1, 17*page)), retained),
                (roots, dict(kernel, __TEXT=(0, 6*page)), retained),
                (roots, kernel, dict(retained, __DATA=(23*page-1, 24*page)))):
            with self.assertRaises(ValueError):
                fileset_budget.measure(outer, inner, [extra])
        s = dict(name="__DATA", va=2*page, size=3*page, fileoff=page, filesize=page)
        self.assertEqual(fileset_budget.extents([s], page, 2*page, aligned=True),
                         {"__DATA": (2*page, 5*page)})
        for entries in ([s, s], [dict(s, filesize=page+1)], [dict(s, size=page+1)], [dict(s, fileoff=0)]):
            with self.assertRaises(ValueError):
                fileset_budget.extents(entries, page, 2*page, aligned=True)

    def test_object_storage(self):
        # One byte of file storage and more than a page of zero-fill storage.
        def object_bytes(zerofill, count=2, kind=1):
            header = struct.pack("<8I", 0xfeedfacf, 0x100000c, 2, kind, 1, 232, 0, 0)
            cmd = struct.pack("<II56xII", 0x19, 232, count, 0)
            text = struct.pack("<16s16sQQI28x", b"__text", b"__TEXT", 0, 1, 264)
            data = struct.pack("<16s16sQQI12xI12x", b"__bss", b"__DATA", 8, 16392, 0, zerofill)
            return header + cmd + text + data + b"x"
        raw = object_bytes(1)
        result = fileset_budget.object_usage(raw)
        self.assertEqual(result, dict(text_bytes=1, data_bytes=16392, zerofill_bytes=16392))
        both = fileset_budget.object_totals({"A.o": result, "B.o": result})
        self.assertEqual(both["data_by_object"], {"A.o": 16392, "B.o": 16392})
        self.assertEqual(both["data_bytes"], 32784)
        for bad in (raw[:-1], object_bytes(0), object_bytes(1, 3), object_bytes(1, kind=2), raw[:31]):
            with self.assertRaises(ValueError):
                fileset_budget.object_usage(bad)

    def test_fileset_report(self):
        inputs = {"kernelcache_sha256": self.board["kernel"]["prelink"]["kernelcache_sha256"]}
        closure = {"com.apple.iokit.IOAudio2Family", "com.apple.kpi.iokit"}
        record = dict(inputs=inputs, reference_sha256="reference", format="MH_FILESET", page_size=16384,
                      statistics={"page_size": 16384}, closure=sorted(closure), stub_symbol=None, stubbed={},
                      mapping_complete=False, missing={"com.apple.kpi.iokit": {"0x10": 2}},
                      runtime_qualified=False, loadable=False)
        def result(**patch):
            return verify_prelink.summarize({**record, **patch}, inputs, "reference", closure)
        self.assertEqual(result()["unresolved"], 2)
        self.assertFalse(result()["candidate_written"])
        self.assertTrue(result(missing={}, mapping_complete=True)["mapping_complete"])
        for invalid in (dict(mapping_complete=True), dict(closure=[]), dict(allow_missing=True),
                        dict(reference_sha256="other"), dict(stub_symbol="fallback"), dict(page_size=4096),
                        dict(missing={"other": {"0x20": 1}}), dict(loadable=True), dict(inputs={})):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                result(**invalid)

    def test_wiring_matches_kernel(self):
        tree = read_tree(self.data, UPSTREAM)
        self.assertEqual(header(tree), (DEVICE / "drivers/MadridWiring.inc").read_text("utf8"))
        nodes, _ = index(tree)
        memory = nodes["/reserved-memory"].children
        self.assertEqual(sum("reg" in n.properties for n in memory), 64)
        self.assertEqual(sum("size" in n.properties for n in memory), 12)

    def test_firmware_names(self):
        inventory = tomllib.loads((DEVICE / "firmware.toml").read_text("utf8"))
        nodes, _ = index(read_tree(self.data, UPSTREAM))
        self.assertEqual(len(inventory["endpoint"]), 4)
        for entry in inventory["endpoint"]:
            node = nodes[entry["node"]]
            if "configuration" in entry:
                self.assertEqual(node.strings("goodix,config-name"), [entry["configuration"]])
                self.assertEqual(node.strings("goodix,default-thp-config-name"), [entry["thp"]])
                self.assertEqual(node.strings("goodix,firmware-name"), entry["firmware"])
            else:
                self.assertEqual(node.strings("firmware-name"), entry["firmware"])

    def test_ota_firmware_inventory(self):
        report = json.loads((DEVICE / "evidence/firmware.json").read_bytes())
        stock_report = json.loads((DEVICE / "evidence/stock.json").read_bytes())
        self.assertEqual(report["metadata_sha256"], stock_report["metadata_sha256"])
        self.assertFalse(report["uefi"]["usable_dram_verified"])
        self.assertEqual((report["uefi"]["tree_count"], report["uefi"]["base_regions"]), (12, 29))
        splash = report["uefi"]["reference_only"]["Display_Reserved"]
        nodes, _ = index(read_tree(self.data, UPSTREAM))
        reserved = nodes["/reserved-memory/splash-region@f8c60000"]
        self.assertEqual(reserved.cells("reg"), [0, int(splash["base"], 16), 0, splash["bytes"]])
        spec = tomllib.loads((DEVICE / "firmware.toml").read_text("utf8"))
        modules = report["files"]["android_modules"]
        self.assertEqual(len({rec["android_kernel"] for rec in modules.values()}), 1)
        for file, rec in modules.items():
            if "exact_modalias" in rec:
                self.assertEqual(rec["exact_modalias"], Path(file).name not in
                                 {"goodix_core.ko", "goodix_core_9926.ko", "btpower.ko", "spi_cnss_proto.ko"})
        fig = report["wireless"]
        self.assertEqual((fig["entries"], fig["selected"], len(fig["candidates"])), (70, False, 12))
        self.assertEqual(sorted(spec["wireless"]["boards"]), fig["board_candidates"])
        self.assertFalse(spec["wireless"]["selected"])
        candidates = spec["wireless"]["boards"] + sum(spec["wireless"]["families"], [])
        self.assertEqual(set(fig["candidates"]), {"modem/image/fig/"+name for name in candidates})
        self.assertEqual(modules["vendor_dlkm/lib/modules/cnss2.ko"]["pci_modalias"],
                         "pci:v000017CBd00001111sv*sd*bc*sc*i*")
        for group, paths in spec["files"].items():
            self.assertEqual(sorted(paths), sorted(report["files"][group]))
        for endpoint in spec["endpoint"]:
            if "partition" in endpoint:
                for file in endpoint["firmware"]:
                    self.assertIn(endpoint["partition"] + "/image/" + file, report["pas"])
            else:
                base = "odm/firmware/"
                names = [base+f+".bin" for f in endpoint["firmware"] + [endpoint["configuration"]]]
                self.assertEqual(set(names+[base+endpoint["thp"]+".cfg"]), set(report["files"][endpoint["node"]]))
                rows = report["files"][endpoint["node"]]
                fw, config, thp = rows[names[0]], rows[names[1]], rows[base+endpoint["thp"]+".cfg"]
                self.assertEqual(fw["family"], endpoint["family"])
                self.assertEqual(fw["bytes"], 8 + fw["payload_bytes"])
                self.assertEqual(config["bytes"], config["declared_bytes"])
                self.assertEqual((thp["container"], thp["revision"], thp["bytes"]),
                                 ("THPC", 1, 16+thp["payload_bytes"]))
        self.assertEqual(sum(v["segment_count"] for v in report["pas"].values()), 86)
        files = [f for group in report["files"].values() for f in group.values()]
        self.assertEqual(len(files), 64)
        for f in files + list(report["pas"].values()):
            self.assertGreater(f["bytes"], 0)
            self.assertEqual(len(bytes.fromhex(f["sha256"])), 32)

    def test_codec_limits(self):
        video = json.loads((DEVICE / "evidence/firmware.json").read_bytes())["video"]
        self.assertEqual(len(video), 8)
        self.assertEqual(video["avc.decoder"]["block-count"], [36, 34816])
        self.assertEqual(video["hevc.encoder"]["blocks-per-second"], [64, 3916800])
        self.assertEqual(video["vp9.decoder"]["frame-rate"], [1, 120])
        self.assertNotIn("vvc.decoder", video)
        self.assertNotIn("av1.encoder", video)
        for tag in ("", "_vendor", "_no_vvc", "_no_vvc_vendor"):
            with self.assertRaises(ValueError):
                firmware.codec_limits({"media_codecs_art_v2" + tag + ".xml": b"<MediaCodecs/>"})

    def test_camera_modules(self):
        inventory = json.loads((DEVICE / "evidence/firmware.json").read_bytes())["files"]
        cams = endpoints(read_tree(self.data, UPSTREAM))["cameras"]
        rows = camera_modules(inventory, cams)
        self.assertEqual([r[0] for r in rows], [0, 0, 0, 0, 1, 1, 2, 3, 3])
        self.assertEqual([r[3] for r in rows], [0xbf89]*2 + [0xbfa1]*2 + [0x5144]*3 + [0x1b75]*2)
        self.assertEqual([r[5] for r in rows], [1]*4 + [0, 0, 3, 2, 0])
        front = inventory["camera_modules"]["odm/lib64/camera/com.qti.sensormodule.madrid_front_a.bin"]
        for key, value in (("i2c_7bit", 0x20), ("slot", 2), ("flash_name", "madrid_back_pmic_flash"),
                           ("sensor_id", 65536), ("lane_assign", 0)):
            original = front[key]
            front[key] = value
            with self.assertRaises(ValueError):
                camera_modules(inventory, cams)
            front[key] = original

    def test_ssc_registry(self):
        inventory = json.loads((DEVICE / "evidence/firmware.json").read_bytes())["ssc"]
        self.assertFalse(inventory["runtime_verified"])
        self.assertTrue(inventory["dynamic_ir_off"])
        sensors = inventory["devices"]
        self.assertEqual(len(sensors), 6)
        self.assertEqual(sensors["icm4x6xx_0"]["hub_axes"], ["+y", "-x", "+z"])
        self.assertEqual(sensors["qmc630x_0"]["hub_axes"], ["+x", "+y", "+z"])
        for key, bus, irq in (("tcs3760_0", 5, 11), ("tcs3760_sec_back_0", 3, 224)):
            entry = sensors[key]
            self.assertEqual((entry["bus_instance"], entry["dri_irq_num"], entry["slave_config"]),
                             (bus, irq, 0x39))
        self.assertEqual(sensors["vl53lx_0"]["slave_config"], 0x29)
        self.assertEqual(sensors["spl07_0"]["slave_config"], 0x76)
        with self.assertRaisesRegex(ValueError, "index"):
            firmware.sensor_registry({"json.lst": b"abc\nabc\n"})

    def test_native_metal_backend_and_contexts(self):
        catalog = tomllib.loads((UPSTREAM / "components.toml").read_text("utf8"))
        with self.assertRaisesRegex(ValueError, "Adreno 850"):
            runtime.check_native_provider(self.board, catalog)
        tree = read_tree(self.data, UPSTREAM)
        nodes, _ = index(tree)
        del nodes["/soc/iommu@3da0000"].properties["qcom,use-3-lvl-tables"]
        with self.assertRaisesRegex(ValueError, "GPU SMMU"):
            endpoints(tree)

    def test_gen8_framing(self):
        info = json.loads((DEVICE / "evidence/firmware.json").read_bytes())["adreno"]
        self.assertFalse(info["selected"] or info["runtime_verified"])
        self.assertTrue(info["gmu_files_equal"])
        ref = info["gmu"]
        self.assertEqual([s["allocation"] for s in ref["data"]], [0, 1, None, 8])
        self.assertEqual([s["offset"] for s in ref["data"]], [323, 867, 149199, 149255])
        # Recreate only the directory. All synthetic record bodies are zero.
        data = bytearray()
        for kind, word in enumerate(ref["versions"], 2):
            data.extend(struct.pack("<4I", 0, 0, kind, word))
        for kind in (2, 3):
            data.extend(struct.pack("<4I", 0, kind-1, kind, 0) + bytes(kind-1))
        for item in ref["requests"]:
            data.extend(struct.pack("<4I", item["address"], 0, 7 if item["persistent"] else 1, item["bytes"]))
        for item in ref["data"]:
            data.extend(struct.pack("<4I", item["address"], item["bytes"], gen8.DATA, gen8.DATA))
            data.extend(bytes(item["bytes"]))
        self.assertEqual(gen8.gmu(data), ref)
        self.assertEqual(len(data), 149279)
        for offset, value in ((8, 0), (101, 3), (115, 4), (131, 0), (143, 0xffffffff),
                              (267, 1), (311, 0xffffffff), (315, 0), (149183, 0x10007fdc)):
            bad = bytearray(data)
            struct.pack_into("<I", bad, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                gen8.gmu(bad)
        for bad in (b"", data[:115], data[:-1], data+b"X"):
            with self.assertRaises(ValueError):
                gen8.gmu(bad)
        for key in ("aqe", "sqe"):
            header = info[key]
            words = header["words"]
            raw = struct.pack("<3I", 0, header["version_word"], 0x01000000 | (words-1)) + bytes(4*(words-3))
            self.assertEqual(gen8.microcode(raw), header)
            with self.assertRaises(ValueError):
                gen8.microcode(raw[:-4])
        # Synthetic ELF with the observed three file ranges. No firmware content.
        elf = bytearray(12304)
        elf[:7] = b"\x7fELF\1\1\1"
        struct.pack_into("<HHIII", elf, 16, 2, 0xa4, 1, 4096, 52)
        struct.pack_into("<HHH", elf, 40, 52, 32, 3)
        struct.pack_into("<8I", elf, 52, 0, 0, 0, 0, 148, 0, 0, 0)
        struct.pack_into("<8I", elf, 84, 1, 4096, 4096, 4096, 1312, 1312, 0, 4096)
        struct.pack_into("<8I", elf, 116, 0, 8192, 0, 0, 4112, 4112, 0, 4096)
        self.assertEqual(gen8.zap(elf), info["zap"])
        for offset in (5, 28, 44, 84, 96, 100, 120):
            bad = bytearray(elf)
            bad[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                gen8.zap(bad)

    def test_camera_power_and_companions(self):
        tree = read_tree(self.data, UPSTREAM)
        nodes, ids = index(tree)
        routes, clients = camera_bus.kernel_tables(tree)
        self.assertEqual(camera_bus.render(tree), camera_bus.TARGET.read_text("utf8"))
        self.assertEqual([r[2] for r in routes], [0x51, 0x51, 0x50, 0x54])
        self.assertEqual([r[3:] for r in routes], [[90, 112, 73], [93, 7, 65535], [91, 3, 65535], [92, 114, 65535]])
        self.assertEqual([i for i, (m, _) in enumerate(clients) if not m], [7, 11])
        self.assertEqual([v for _, v in clients], [1800000]*3 + [0] + [1800000]*3 + [0] +
                         [1800000]*3 + [0] + [1800000]*3 + [3300000])
        votes = camera_bus.power_votes((nodes, ids))
        self.assertEqual(len(votes["pm8010_m_l5"]), 13)
        self.assertEqual(sum(len(group) for group in votes.values()), 66)
        wide = camera_bus.endpoint(0, "camera")
        ultra = camera_bus.endpoint(2, "camera")
        ois = camera_bus.endpoint(3, "ois")
        self.assertEqual(nodes[camera_bus.endpoint(0, "ois")].cells("reg"), [78, 80, 64])
        self.assertEqual(nodes[ois].cells("reg"), [120])
        for path, key, slot, value in (
                (wide, "eeprom-src", 0, nodes[ultra].scalar("eeprom-src")),
                (wide, "clocks", 1, 6), (ultra, "gpios", 4, 7),
                (camera_bus.bus_path(2), "dmas", 2, 1), (camera_bus.bus_path(0), "clock-frequency", 0, 400000),
                (camera_bus.QUP[0], "iommus", 1, 35),
                (camera_bus.endpoint(1, "actuator"), "cell-index", 0, 2),
                (ois, "rgltr-min-voltage", 1, 1800000), (ois, "gpio-reset", 0, 1),
                (ois, "reg", 0, 60), (camera_bus.MCLK, "clocks", 4, 6)):
            bad = read_tree(self.data, UPSTREAM)
            node = index(bad)[0][path]
            row = bytearray(node.properties[key])
            struct.pack_into(">I", row, slot * 4, value)
            node.properties[key] = bytes(row)
            with self.subTest(path=path, key=key), self.assertRaises(ValueError):
                endpoints(bad)
        # Alter both bounds of the tele OIS request to another in-range
        # voltage. The lost mismatch must be visible even without the OTA.
        item = nodes[ois]
        for key in ("rgltr-min-voltage", "rgltr-max-voltage"):
            row = bytearray(item.properties[key])
            struct.pack_into(">I", row, 4, 1800000)
            item.properties[key] = bytes(row)
        with self.assertRaisesRegex(ValueError, "camera rail conflicts"):
            camera_bus.power_votes((nodes, ids))

    def test_gpu_routing_and_bins(self):
        tree = read_tree(self.data, UPSTREAM)
        fields, (_, pools, bins) = adreno.graph(tree)
        self.assertEqual((len(fields), len(pools), [len(b[-1]) for b in bins]), (89, 6, [20, 24, 26, 28]))
        self.assertEqual(adreno.render(tree), adreno.TARGET.read_text("utf8"))
        same_clock = [next(r[2] for r in b[-1] if r[0] == 1025000000) for b in bins]
        self.assertEqual(same_clock, [[11]*6] + [[6, 9, 11, 8, 10, 11]]*3)
        group = adreno.GPU + "/" + adreno.BINS + "/qcom,gpu-pwrlevels-2"
        first = group + "/qcom,gpu-pwrlevel@0"
        for path, key, slot, value in (
                (adreno.GMU, "iommus", 1, 2), (adreno.GMU, "clocks", 0, 0),
                (adreno.GMU, "power-domains", 5, 0), (adreno.GMU, "synx-memory-region", 0, 0),
                (adreno.GPU, "clocks", 1, 37), (adreno.GPU, "qcom,bus-table-ddr9", 10, 0),
                (adreno.SMMU + "/gpu-qtb@3de8000", "qcom,iova-width", 0, 39),
                (adreno.SMMU, "interrupts", 76, 738),
                (adreno.GPU + "/" + adreno.POOLS + "/qcom,gpu-mempool@5", "qcom,mempool-max-pages", 0, 8),
                (group, "qcom,initial-pwrlevel", 0, 0), (group, "qcom,sku-codes", 1, 0),
                (first, "qcom,bus-max-ddr9", 0, 12), (first, "qcom,gpu-freq", 0, 1000),
                (first, "reg", 0, 1), (first, "qcom,acd-level", 0, 1)):
            bad = read_tree(self.data, UPSTREAM)
            node = index(bad)[0][path]
            row = bytearray(node.properties[key])
            struct.pack_into(">I", row, slot * 4, value)
            node.properties[key] = bytes(row)
            with self.subTest(path=path, key=key), self.assertRaises(ValueError):
                adreno.graph(bad)
        for path in (adreno.GMU, first, adreno.SMMU):
            bad = read_tree(self.data, UPSTREAM)
            index(bad)[0][path].properties["status"] = b"okay\0"
            with self.subTest(path=path), self.assertRaises(ValueError):
                adreno.graph(bad)

    def test_art_speaker_policy(self):
        import speaker
        report = json.loads((DEVICE / "evidence/firmware.json").read_bytes())
        amp = report["files"]["audio"]["odm/firmware/tfa98xx.cnt"]
        real = report["speaker"]
        def device(rx, count, width):
            return f"""<resource_manager_info><out-device><id>PAL_DEVICE_OUT_SPEAKER</id>
              <snd_device_name>speaker</snd_device_name><channels>{count}</channels>
              <back_end_name>QAIF-QAIF_AUD-RX-{rx}</back_end_name>
              <max_channels>{count}</max_channels><samplerate>48000</samplerate>
              <speaker_protection_enabled>1</speaker_protection_enabled><bit_width>{width}</bit_width>
              <supported_bit_format>PAL_AUDIO_FMT_PCM_S{width}_LE</supported_bit_format>
              </out-device></resource_manager_info>""".encode()
        mixer = '<mixer><ctl name="TFA Profile" value="Powerdown" />'
        factory = ""
        for label, command, profile in [("speaker", "spk", "stereo"), ("speaker-top", "top-spk", "left"),
                                        ("speaker-bot", "bot-spk", "right"), ("speaker-back", "back-spk", "bottom")]:
            mixer += f'<path name="{label}"><ctl name="TFA Profile" value="{profile}" /></path>'
            factory += (f"#playback_{command}\n#playback_{command}_hp\nenable\nTFA Profile:{profile}\n\n"
                        "disable\nTFA Profile:Powerdown\n\n")
        odm = "odm/" + speaker.RESOURCE
        mix = "odm/" + speaker.MIXER
        sample = {odm: device(4, 3, 32), "vendor/" + speaker.RESOURCE: device(1, 2, 24),
                  mix: (mixer + "</mixer>").encode(), speaker.FACTORY: factory.encode()}
        self.assertEqual(speaker.policy(sample, amp), real)
        for key, wrong in ((odm, device(1, 2, 24)), (odm, device(4, 3, 24)),
                           (odm, sample[odm].replace(b"enabled>1", b"enabled>0")),
                           (mix, sample[mix].replace(b"bottom", b"right")),
                           (speaker.FACTORY, sample[speaker.FACTORY].replace(b"left", b"right"))):
            with self.assertRaises(ValueError):
                speaker.policy({**sample, key: wrong}, amp)

    def test_audio_container_map(self):
        inventory = json.loads((DEVICE / "evidence/firmware.json").read_bytes())["files"]
        amp = inventory["audio"]["odm/firmware/tfa98xx.cnt"]
        self.assertEqual(amp["unique_profiles"], 14)
        self.assertEqual([(d["slot"], d["address"], d["diagnostic"]) for d in amp["devices"]],
                         [(0, 0x34, "left"), (1, 0x36, "right"), (2, 0x35, "bottom")])
        self.assertEqual(amp["shared_profiles"], {"stereo": 0, "stereo-f": 8})
        sample = bytearray(74)
        sample[:6] = b"PM3_01"
        struct.pack_into("<I", sample, 6, len(sample))
        struct.pack_into("<HHH", sample, 40, 3, 14, 0)
        sample[58:62] = b"\xa5\xa5\xa5\x06"
        with self.assertRaisesRegex(ValueError, "size or CRC"):
            firmware.amplifier_container(sample)
        for bad, message in ((0xffffff, "descriptor range"), (62, "device identity"),
                             (0x0100003e, "descriptor type")):
            struct.pack_into("<I", sample, 46, bad)
            struct.pack_into("<I", sample, 10, zlib.crc32(sample[14:]))
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, message):
                firmware.amplifier_container(sample)

    def test_aw_ram_directory(self):
        ram = json.loads((DEVICE / "evidence/firmware.json").read_bytes())["files"]["haptic_candidates"]
        for file, count in [("haptic_ram.bin", 11), ("haptic_ram_0832_205.bin", 4)]:
            record = ram["odm/firmware/" + file]
            self.assertEqual(len(record["waveform_bytes"]), count)
            self.assertFalse(record["selected"])
        def checked(blob):
            return struct.pack(">H", sum(blob) & 0xffff) + blob
        sample = bytes.fromhex("0800 01 0809 0809 080a 080c 01 02 03 04")
        self.assertEqual(firmware.haptic_ram(checked(sample))["waveform_bytes"], [1, 3])
        for bad in (bytes(2)+sample, checked(sample[:-1]), checked(sample + b"\0"),
                    checked(sample[:4]+b"\x0a"+sample[5:]), checked(sample[:8]+b"\x09"+sample[9:])):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "Awinic"):
                firmware.haptic_ram(bad)

    def test_touch_file_envelopes(self):
        payload = b"BERLIN\0\0\0" + b"9926N\0\0\0" + b"\1\2\3\4\0\0\0"
        checksum = sum(w for w, in struct.iter_unpack("<H", payload))
        fw = struct.pack("<II", len(payload), checksum) + payload
        verified = firmware.touch_header(fw, "firmware", "BERLIN")
        self.assertEqual((verified["pid"], verified["vid"]), ("9926N", "01020304"))
        with self.assertRaisesRegex(ValueError, "checksum"):
            firmware.touch_header(fw[:-1] + b"\1", "firmware", "BERLIN")
        with self.assertRaisesRegex(ValueError, "PID"):
            firmware.touch_header(fw.replace(b"9926N", b"2996N"), "firmware", "BERLIN")
        with self.assertRaises(ValueError):
            firmware.touch_header(fw, "firmware", "MARSEI")
        with self.assertRaises(ValueError):
            firmware.touch_header(struct.pack("<4sIII", b"THPC", 1, 2, 0), "thp", "BERLIN")
        with self.assertRaises(ValueError):
            firmware.touch_header(fw, "configuration", "BERLIN")
        with self.assertRaises(ValueError):
            firmware.module_identity(b"\x7fELF", None)

    def test_invalid_routing(self):
        for path, prop, cells in (
            ("/spf-core-platform/sound", "qcom,tdm-audio-intf", [0]),
            ("/spf-core-platform/audio-ion/audio-cnss-resv-region", "iommu-addresses", [0, 0, 0, 0, 3]),
            ("/soc/remoteproc@7000000/glink-edge/gpr@2", "qcom,intents", [2048, 5]),
            ("/soc/pinctrl@f000000/pri-ws-active/config", "drive-strength", [2]),
            ("/soc/spi@1a84000/touchscreen@0", "goodix,max-x", [596]),
            (camera_bus.endpoint(0, "camera"), "led-flash-src", [0]),
            ("/soc/gpu@3d00000", "qcom,chipid", [0x43050A01]),
            ("/soc/clock-controller@20f0000", "clocks", [0, 0, 0, 196]),
            ("/soc/video-codec@2000000", "interconnects", [0, 3, 0, 529]),
            ("/display-secondary", "xiaomi,refresh-rates-hz", [30, 60, 90, 120]),
            ("/soc/ufshc@1d84000", "reset-gpios", [0, 226, 1]),
            ("/soc/ufshc@1d84000", "interconnects", [0, 65]),
            ("/soc/phy@1d80000", "clocks", [0, 0]),
            ("/ufshc-dma-resv-region", "iommu-addresses", [0, 0, 0, 0, 16384]),
            ("/display-iommu", "iommus", [0, 0x401, 0]),
            ("/display-iommu-reservations", "iommu-addresses", [0, 0, 0, 0, 0x1000]),
            ("/ufshc-opp-table/opp-450000000", "opp-level", [2]),
            ("/soc/video-codec@2000000/context-stream", "iommus", [0, 5443, 0]),
            ("/smp2p-adsp", "interrupts", [2, 2, 1]),
            ("/smp2p-modem", "qcom,smem", [428, 435]),
            ("/smp2p-adsp/slave-kernel", "#interrupt-cells", [1]),
            ("/soc/remoteproc@7000000/glink-edge", "interrupts", [3, 2, 1]),
            ("/soc/remoteproc@4000000/glink-edge", "qcom,remote-pid", [2]),
            ("/soc/remoteproc@4000000/glink-edge/qcom,modem_qrtr", "qcom,net-id", [2]),
            ("/soc/remoteproc@7000000/glink-edge/qcom,adsp_qrtr", "qcom,no-wake-svc", [401]),
            ("/soc/remoteproc@7000000/glink-edge/qcom,adsp_qrtr", "qcom,intents", [2048, 5]),
            ("/camera-flash-2", "leds", [0]),
            ("/display-primary", "qcom,mdss-dsc-slice-width", [596]),
            ("/display-primary", "xiaomi,mode-indices", [4, 3, 2, 1, 5]),
            ("/display-primary", "qcom,panel-roi-alignment", [1208, 8] * 3),
            ("/display-primary", "qcom,mdss-dsi-panel-skip-pps-update", []),
            ("/display-secondary", "qcom,mdss-dsc-rc-override_v1", []),
            ("/display-secondary", "qcom,mdss-dsi-panel-phy-timings", [0, 1, 2]),
            ("/display-secondary", "qcom,display-topology", [2, 2, 1]),
            ("/display-secondary", "qcom,mdss-dsc-version", [0x11]),
        ):
            with self.subTest(path=path, property=prop):
                tree = read_tree(self.data, UPSTREAM)
                nodes, _ = index(tree)
                nodes[path].properties[prop] = struct.pack(f">{len(cells)}I", *cells)
                with self.assertRaises((KeyError, ValueError)):
                    endpoints(tree)

    def test_power_graph(self):
        tree = read_tree(self.data, UPSTREAM)
        self.assertEqual(power.render(tree), power.TARGET.read_text("utf8"))
        rails, consumers = power.graph(tree)
        self.assertEqual((len(rails), len(consumers)), (64, 33))
        self.assertEqual(rails["pmh0110_d_s10_cx_voter_level"]["pmh0110_d_s10_cx_voter_level-parent-supply"],
                         "pmh0110_g_s5_mxc_sup_level")
        self.assertEqual(rails["pmh0110_d_s10_mmcx_voter_level"]["pmh0110_d_s10_mmcx_voter_level-parent-supply"],
                         "pmh0110_d_s8_level")
        self.assertEqual(rails["pmh0110_f_s10_gfx_voter_level"]["pmh0110_f_s10_gfx_voter_level-parent-supply"],
                         "pmh0110_f_s1_level")
        self.assertEqual(consumers["/soc/clock-controller@3d90000"]["vdd_gmxc-supply"], "pmh0110_f_s10_level")
        self.assertEqual(rails["pmk8850_wcal_pbs"]["controller"], "qcom,rpmh-pbs-regulator")
        self.assertEqual(len(set(consumers["/bluetooth"].values()) &
                             set(consumers["/soc/wlan@b0000000"].values())), 6)
        self.assertEqual(consumers["/soc/display-controller@9800000"],
                         {"cx-supply": "pmh0110_g_s5_level", "dcx-supply": "pmh0110_d_s7_level",
                          "mx-supply": "pmh0110_i_s9_level", "mxc-supply": "pmh0110_d_s10_level"})
        ufs = consumers["/soc/ufshc@1d84000"]
        self.assertEqual(ufs["vccq-supply"], ufs["qcom,vccq-proxy-vote-supply"])
        self.assertEqual(rails[ufs["vcc-supply"]]["vin-supply"], "pmh0101_l17")
        for name, pin in (("touch_avdd_vreg", ("tlmm", 159, 0)),
                          ("touch_avdd_vreg_second", ("pmh3_pins", 9, 0)),
                          ("touch_iovdd_vreg_second", ("tlmm", 172, 0))):
            self.assertEqual(rails[name]["gpio"], pin)
            self.assertNotIn("regulator-min-microvolt", rails[name])
        for addr in (34, 35, 36):
            node = consumers[f"/soc/i2c@a8c000/amplifier@{addr}"]
            self.assertEqual(node["cdc-vdd-1p8-supply"], "pmh0101_l15")

    def test_reject_supply_cycle_and_startup_vote(self):
        tree = read_tree(self.data, UPSTREAM)
        nodes, ids = index(tree)
        ufs = nodes["/soc/ufshc@1d84000"]
        regulator = ids[ufs.scalar("vcc-supply")]
        regulator.properties["regulator-boot-on"] = b""
        with self.assertRaisesRegex(ValueError, "passive"):
            power.graph(tree)
        del regulator.properties["regulator-boot-on"]
        regulator.properties["vin-supply"] = ufs.properties["vcc-supply"]
        with self.assertRaisesRegex(ValueError, "cycle"):
            power.graph(tree)

    def test_swapped_providers_with_valid_phandles(self):
        tree = read_tree(self.data, UPSTREAM)
        nodes, _ = index(tree)
        first = nodes["/soc/remoteproc@4000000"]
        second = nodes["/soc/remoteproc@7000000"]
        first.properties["qcom,smem-states"] = second.properties["qcom,smem-states"]
        with self.assertRaisesRegex(ValueError, "smem-states"):
            endpoints(tree)

    def test_upstream_dtc(self):
        roots = {"device": DEVICE, "soc": SOC}
        ctx = SimpleNamespace(work=self.work, logs=self.work / "logs", device=DEVICE,
                              board=self.board, profile_roots=roots)
        self.assertEqual(self.board["device_tree"]["include_dirs"], ["device:dts", "soc:dts"])
        self.assertEqual(compile_hardware(ctx).read_bytes(), self.data)

    def test_radio_routing(self):
        tree = read_tree(self.data, UPSTREAM)
        links, windows = wireless.graph(tree)
        self.assertEqual(len(links), 117)
        self.assertEqual(windows["pmh0104_c_s3"], (1328000, 1372000))
        self.assertEqual(windows["pmh0104_j_s1"], (892000, 1000000))
        self.assertEqual(windows["pmh0104_j_s2"], (892000, 1100000))
        for path, key, offset, value in (
                (wireless.WLAN, "qcom,vdd-wlan-rfa2-config", 0, 1400000),
                (wireless.BT, "qcom,bt-reset-gpio", 1, 8),
                (wireless.RC, "iommu-map", 6, 0x1000), (wireless.RC, "msi-map", 6, 0x1000),
                (wireless.BT, "clocks", 1, 7), ("/soc/spi@1994000/bluetooth@0", "qcom,irq-gpio", 1, 84),
                ("/cnss-direct-link", "iommus", 1, 0x1001),
                ("/cnss-iommu", "qcom,iommu-geometry", 3, 0x28000000),
                ("/qrtr-mhi-cnss", "qcom,dev-id", 0, 0x1110)):
            bad = read_tree(self.data, UPSTREAM)
            node = index(bad)[0][path]
            row = bytearray(node.properties[key])
            struct.pack_into(">I", row, offset * 4, value)
            node.properties[key] = bytes(row)
            with self.subTest(node=path, prop=key), self.assertRaises(ValueError):
                wireless.graph(bad)
        index(tree)[0][wireless.WLAN].properties["status"] = b"okay\0"
        with self.assertRaisesRegex(ValueError, "radio activation"):
            wireless.graph(tree)

    def test_darwinboot_reference(self):
        board = read_tree(self.data, UPSTREAM)
        self.assertEqual(memory.configured_window(), 256 << 20)
        ref = memory.reference(board, memory.BASE, memory.DEFAULT)
        self.assertEqual((ref["fixed_reservations"], ref["dynamic_requests"]), (64, 12))
        self.assertEqual(ref["template_kernel_bytes"], memory.DEFAULT)
        self.assertEqual(ref["shortfall_if_isolated"], (24 << 20) + 16384)
        self.assertEqual(ref["would_overlap"], ["TAGS"])
        with self.assertRaisesRegex(ValueError, "missing or overlapping DRAM"):
            memory.hardware(self.data, board)

    def test_stage_fdt_only_ramdisk(self):
        board = read_tree(self.data, UPSTREAM)
        conflict = memory.mailbox_conflict(board)
        self.assertEqual((conflict["address"], conflict["start"], conflict["end_exclusive"]),
                         ("0xa70ff000", "0xa1400000", "0xa7300000"))
        module = self.work / "ramdisk"
        report = stage_ramdisk.stage(module, board)
        self.assertFalse(report["hardware_tested"])
        self.assertEqual(report["fixed_reservations"], 64)
        self.assertEqual(report["unresolved_dynamic_requests"], 12)
        self.assertTrue(report["live_map_required"] and report["resolved_fdt_required"])
        self.assertEqual(report["fixed_mailbox_conflict"], conflict)
        for name, digest in report["staged_sha256"].items():
            data = (module / name).read_bytes()
            self.assertEqual(sha256(data).hexdigest(), digest)
            for literal in (b"mailbox", b"a70ff000", b"314b44524e584e55", b"unxnrdk1"):
                self.assertNotIn(literal, data.lower())
        source = (module / "UniXNURamDiskDxe.c").read_text("utf8")
        self.assertLess(source.index("MadridPayload ("), source.index("mRamBase = (UINT8 *)(UINTN)Start"))
        self.assertLess(source.index("MadridLiveRange (Dtb, 40"), source.index("FdtCheckHeader ("))
        self.assertLess(source.index("GetNextGuidHob (&mEntryArgHobGuid"), source.index("Dtb = ReadUnaligned64"))
        self.assertIn("GET_GUID_HOB_DATA_SIZE (Hob) != sizeof (UINT64)", source)
        self.assertIn("Dtb & 7", source)
        code = (module / "MadridPayload.h").read_text("utf8")
        last = code[code.index("MadridPayload (UINT64"):]
        self.assertLess(last.index("MadridTreeRange ("), last.index("MadridPacked ("))
        self.assertLess(last.index("MadridLiveMap (Start"), last.index("MadridPacked ("))
        self.assertIn("StartLength != EndLength", source)
        self.assertIn("0xa1400000ULL, 0xa7300000ULL", (module / "MadridReserved.h").read_text("utf8"))
        with self.assertRaises(FileExistsError):
            stage_ramdisk.stage(module, board)
        with self.assertRaisesRegex(ValueError, "unreviewed upstream"):
            stage_ramdisk.stage(self.work / "drift", board, module)
        nodes, _ = index(board)
        nodes[conflict["node"]].properties.pop("no-map")
        with self.assertRaisesRegex(ValueError, "ADSP/SLPI"):
            stage_ramdisk.stage(self.work / "bad", board)

    def test_mu_release_package_source(self):
        board = read_tree(self.data, UPSTREAM)
        source = stage_ramdisk.stage_package(self.work, board)
        pkg = UPSTREAM / "package"
        self.assertEqual((source / "build.sh").read_bytes(), (pkg / "build.sh").read_bytes())
        self.assertEqual((source / "UniXNUPkg/UniXNUPkg.dsc").read_bytes(),
                         (pkg / "UniXNUPkg/UniXNUPkg.dsc").read_bytes())
        mod = source / stage_ramdisk.MODULE
        report = stage_ramdisk.stage(self.work / "release-check", board)
        self.assertEqual({p.name: sha256(p.read_bytes()).hexdigest() for p in mod.iterdir()},
                         report["staged_sha256"])
        self.assertEqual({p.name: sha256(stage_ramdisk.normalized(p)).hexdigest()
                          for p in (pkg / stage_ramdisk.MODULE).iterdir() if p.name in stage_ramdisk.PIN},
                         stage_ramdisk.PIN)
        self.assertIn(stage_ramdisk.DRIVER_GUID, (mod / "UniXNURamDiskDxe.inf").read_text("ascii").lower())
        self.assertIn("FdtNodeOffsetByPropValue (", (mod / "MadridLiveMemory.h").read_text("ascii"))
        self.assertIn(stage_ramdisk.DRIVER, bundle.EFI)
        self.assertEqual(tomllib.loads((DEVICE / "unixnu.lock").read_text("utf8"))["source"]["edk2"]["commit"],
                         stage_ramdisk.MU)

    def test_dynamic_reservation_coverage(self):
        board = read_tree(self.data, UPSTREAM)
        fixture = read_tree(self.data, UPSTREAM)
        specs = memory.requests(board)
        self.assertEqual((len(specs), sum(v[0] for v in specs.values())), (12, 459608064))
        parent, = [n for n in fixture.children if n.name == "reserved-memory"]
        by_name = {memory.region_name(n): n for n in parent.children}
        bank = [(0x40000000, 0xa0000000)]
        def pending():
            return memory.outstanding(fixture, board, bank)
        self.assertEqual(pending(), sorted(specs))
        cursor = 0x64000000
        for name, (size, alignment, _, _) in sorted(specs.items()):
            start = (cursor + alignment - 1) & -alignment
            cursor = start + size
            by_name[name].properties["reg"] = struct.pack(">QQ", start, size)
        self.assertLessEqual(cursor, 0x80000000)
        self.assertFalse(pending())
        for name in specs:
            node = by_name[name]
            orig = node.properties["reg"]
            start, size = struct.unpack(">QQ", orig)
            node.properties["status"] = b"disabled\0"
            self.assertEqual(pending(), [name])
            for status in (b"unknown\0", b"disabled", b"okay\0\0", b""):
                node.properties["status"] = status
                with self.assertRaisesRegex(ValueError, "dynamic status"):
                    pending()
            del node.properties["status"]
            for pos in (start, start+size-1):
                with self.assertRaisesRegex(ValueError, "overlapping dynamic"):
                    memory.outstanding(fixture, board, bank, [(pos, pos+1)])
            parent.children.remove(node)
            self.assertEqual(pending(), [name])
            parent.children.append(node)
            parent.children.append(node)
            with self.assertRaisesRegex(ValueError, "duplicate dynamic"):
                pending()
            parent.children.pop()
            for address, length in ((start+1, size), (start, size-1),
                                    (0x64000000 if start != 0x64000000 else 0x64c00000, size),
                                    ((1 << 64)-4096, size)):
                node.properties["reg"] = struct.pack(">QQ", address, length)
                with self.assertRaises(ValueError):
                    pending()
            node.properties["reg"] = orig
        self.assertFalse(pending())

    def test_glink_receive_intents(self):
        rows = endpoints(read_tree(self.data, UPSTREAM))["glink"]
        self.assertEqual(rows, [[p, p+1, 0, 1, size, count] for p in (1, 2)
                                for size, count in ((2048, 5), (8192, 3), (17408, 2))] +
                         [[2, 3, 0, 2, 512, 20]])
        self.assertEqual(sum(r[5] for r in rows), 40)

    def test_cdsp_iova_without_physical_reservation(self):
        from unixnu.devicetree import FdtNode
        def add(parent, name, **properties):
            child = FdtNode(name, parent, properties)
            parent.children.append(child)
            return child
        def cells(*values):
            return struct.pack(">" + "I" * len(values), *values)
        tree = FdtNode("", properties={"qcom,msm-id": cells(0x2c3, 0x20000)})
        widths = {"#address-cells": cells(2), "#size-cells": cells(2)}
        mem = add(tree, "reserved-memory", ranges=b"", **widths)
        aperture = cells(0, 0, 3, 0xffffffff)
        far = add(mem, reservations.FAR, phandle=cells(21), **{"iommu-addresses": cells(22) + aperture})
        parent = tree
        for name in reservations.FASTRPC[1:].split("/"):
            parent = add(parent, name)
        parent.properties.update(widths, compatible=b"qcom,fastrpc\0", **{"qcom,dsp-iova-format": cells(1)})
        cb = add(parent, "compute-cb@10", phandle=cells(22), reg=cells(12), compatible=b"qcom,fastrpc-compute-cb\0",
                 **{"pd-type": cells(10), "alloc-size-range": aperture, "memory-region": cells(21)})
        self.assertEqual(memory.reserved(tree), ([], set()))
        self.assertNotIn(reservations.FAR, reservations.render(tree))
        for node, key, bad in [(far, "phandle", cells(22)), (far, "iommu-addresses", cells(23)+aperture),
                               (far, "iommu-addresses", cells(22)+aperture[:-4]), (far, "no-map", b""),
                               (far, "size", cells(0, 4096)), (far, "reg", cells(0, 4096, 0, 4096)),
                               (cb, "pd-type", cells(11)), (cb, "reg", cells(13)), (cb, "memory-region", cells(22)),
                               (cb, "compatible", b"qcom,fastrpc\0"), (cb, "alloc-size-range", aperture[:-4]),
                               (parent, "#size-cells", cells(1)), (parent, "qcom,dsp-iova-format", cells(0)),
                               (tree, "linux,phandle", cells(21))]:
            original = node.properties.copy()
            node.properties[key] = bad
            for parse in (memory.reserved, reservations.render):
                with self.assertRaises(ValueError, msg=key):
                    parse(tree)
            node.properties = original
        far.name = "other"
        with self.assertRaisesRegex(ValueError, "without bounds"):
            memory.reserved(tree)

    def test_qemu_reservation_fixture(self):
        board = read_tree(self.data, UPSTREAM)
        make = runpy.run_path(str(DEVICE / "tests/qemu/run.py"))["reserve_fixture"]
        dts = self.work / "virt.dts"
        dtb = self.work / "virt.dtb"
        dts.write_text("""/dts-v1/;
        /memreserve/ 0x63fff000 0x1000;
        / { #address-cells = <2>; #size-cells = <2>;
            memory@40000000 { device_type = "memory"; reg = <0 0x40000000 0 0x60000000>; };
            chosen { rng-seed = [1a 0d 0a 00 0a ff]; };
        };
        """, encoding="utf8")
        for width in (4, 8):
            compile_tree(dts, SOC, dtb)
            props = {"linux,initrd-start": (0x60000000).to_bytes(width, "big"),
                     "linux,initrd-end": (0x60000a0a).to_bytes(width, "big"),
                     "madrid,crc32": bytes.fromhex("0a0d0a1a")}
            make(dtb, board, props)
            paths, _ = index(read_tree(dtb.read_bytes(), UPSTREAM))
            self.assertEqual(paths[reservations.CONTEXT].cells("pd-type"), [10])
            self.assertEqual(memory.fdt_reservations(dtb.read_bytes()), [(0x63fff000, 0x64000000)])
            self.assertEqual(paths["/chosen"].properties, dict(props, **{"rng-seed": bytes.fromhex("1a0d0a000aff")}))

    def reservation_fixture(self):
        board = read_tree(self.data, UPSTREAM)
        src = """/dts-v1/;
        / { #address-cells = <2>; #size-cells = <2>;
            compatible = "qcom,art"; qcom,msm-id = <0x2c3 0x20000>;
            front { compatible = "goodix,gt9926"; goodix,firmware-name = "goodix9926_firmware_madrid"; };
            rear { compatible = "goodix,gt9615"; goodix,firmware-name = "goodix_firmware_madrid_csot"; };
            memory@40000000 { device_type = "memory"; reg = <0 0x40000000 0 0x60000000>; };
            reserved-memory { #address-cells = <2>; #size-cells = <2>; ranges;
        """
        cursor = 0x64000000
        for name, (size, align, _, _) in sorted(memory.requests(board).items()):
            start = (cursor + align - 1) & -align
            cursor = start + size
            src += f"{name}@{start:x} {{ reg = <0 {start:#x} 0 {size:#x}>; }};\n"
        src += "}; };"
        def blob(text):
            dts = self.work / "leases.dts"
            dts.write_text(text, encoding="utf8")
            return compile_tree(dts, SOC, self.work / "leases.dtb")
        def row(start, pages, kind=0, attr=8):
            return struct.pack("<I4xQQQQ8x", kind, start, 0, pages, attr)
        return board, src, blob, row

    def test_live_reservation_map(self):
        board, src, blob, row = self.reservation_fixture()
        conventional = row(0x40000000, 0x12000, 7)
        tree = blob(src)
        def audit(extra, data=tree):
            return memory.capture(board, data, conventional + extra, 48, 1, memory.DEFAULT)
        covered = row(0x64000000, 0x1c000)
        good = audit(covered)
        self.assertEqual((good["resolved_dynamic_requests"], good["missing_reserved_descriptors"],
                          good["eligible_descriptor_starts"]), (12, [], 1))
        trial = memory.capture(board, tree, conventional, 48, 1, memory.DEFAULT, compare=96 << 20)
        self.assertFalse(trial["eligible_descriptor_starts"])
        self.assertFalse(trial["span_trial"]["enabled_on_board"])
        for mode in ("automatic", "configured"):
            self.assertEqual(trial["span_trial"][mode]["usable_after_head"], 128 << 20)
        for extra in (b"", row(0x64000000, 0x1c000, 4), row(0x64000000, 0x1c000, 0, memory.RUNTIME),
                      row(0x64000000, 0x1c000, 0, 0x2000), row(0x64001000, 0x1bfff),
                      row(0x64000000, 1) + row(0x64001000, 0x1bfff)):
            bad = audit(extra)
            self.assertEqual((bad["possible_descriptor_starts"], bad["eligible_descriptor_starts"]), (1, 0))
            self.assertIn("adsp-heap-region", bad["missing_reserved_descriptors"])
        with self.assertRaisesRegex(ValueError, "overlapping dynamic"):
            audit(covered, blob(src.replace("/dts-v1/;", "/dts-v1/; /memreserve/ 0x64000000 0x1000;")))
        multi = src.replace("0 0x60000000", "0 0x60000000 1 0 0 0x10000000")
        self.assertEqual(audit(covered, blob(multi))["eligible_descriptor_starts"], 0)
        # The first 288 MiB run is usable. The second may still be tried by
        # AllocateWindow if it precedes it in the map or AllocatePages fails.
        second = row(0x52000000, 0x12000, 7)
        self.assertEqual(audit(covered + second)["eligible_descriptor_starts"], 2)
        protected = blob(src.replace("/dts-v1/;", "/dts-v1/; /memreserve/ 0x61fff000 0x1000;"))
        for candidate, fdt in [(second, protected), (row(1 << 36, 0x12000, 7), tree),
                               *((row(0x52000000, 0x12000, 7, attr), tree)
                                 for attr in (0x1000, 0x2000, 0x20000, memory.RUNTIME))]:
            for efi in (conventional+candidate+covered, candidate+covered+conventional):
                check = memory.capture(board, fdt, efi, 48, 1, memory.DEFAULT)
                self.assertEqual((check["loader_descriptor_starts"], check["unsafe_descriptor_starts"],
                                  check["possible_descriptor_starts"], check["eligible_descriptor_starts"]),
                                 (2, 1, 1, 0))

    @staticmethod
    def pi_records(base, size, address):
        placement = struct.pack("<QQ", base, base + size)
        owner = struct.pack("<HHI16s", 4, 40, 0, handoff.OWNER) + placement
        entry = struct.pack("<HHI16sQ", 4, 32, 0, handoff.ENTRY, address)
        alloc = struct.pack("<HHI16xQQII", 2, 48, 0, base, (size+4095) & -4096, 0, 0)

        def assemble(records):
            end = 0x40010000 + 56 + len(records)
            return (struct.pack("<HHIIIQQQQQ", 1, 56, 0, 9, 0, 0x40700000, 0x40000000,
                                0x40600000, end+8, end) + records + struct.pack("<HHI", 0xffff, 8, 0))
        return owner, entry, alloc, assemble

    def test_pi_list(self):
        owner, entry, alloc, assemble = self.pi_records(0x160000000, 4097, 0x59000000)
        items = owner + alloc + entry
        good = assemble(items)
        self.assertEqual(handoff.hob_list(good), (0x59000000, 0x160000000, 0x160001001, 0x160002000, 5))
        unrelated = struct.pack("<HHI16s8x", 4, 32, 0, b"U"*16)
        self.assertEqual(handoff.hob_list(assemble(unrelated + items))[-1], 6)
        for record in (owner, entry, alloc):
            for bad in (items.replace(record, b""), items+record, record+items):
                with self.assertRaises(ValueError):
                    handoff.hob_list(assemble(bad))
        for i in (0, 2, 4, 8, 16, 40, 48, 56, 58, 60, 64, 80, 98, 120, 128, 136, 138, 144, 146, 148, 160, 168, 176, 178, 180):
            bad = bytearray(good)
            bad[i] ^= 1
            with self.subTest(offset=i), self.assertRaises(ValueError):
                handoff.hob_list(bad)
        for i in range(len(good)):
            with self.subTest(bytes=i), self.assertRaises(ValueError):
                handoff.hob_list(good[:i])
        for bad in (good + bytes(8), assemble(items + bytes(8)), assemble(items + good[-8:]),
                    assemble(items + struct.pack("<HHI", 3, 0, 0))):
            with self.assertRaises(ValueError):
                handoff.hob_list(bad)

    def test_full_handoff_files(self):
        board, src, blob, row = self.reservation_fixture()
        base, address = 0x60000000, 0x59000000
        volume = struct.pack("<8sQIIIIII8s", b"UNXNFAT1", 512, 1 << 20, 1, 32, 9, 1, 512, b"x")
        self.assertEqual(handoff.packed_table(volume.ljust(4096, b"\0")), (512, 1))
        owner, entry, alloc, assemble = self.pi_records(base, len(volume), address)
        hobs = assemble(entry + alloc + owner)
        placement = owner[-16:]
        efi = row(0x40000000, 0x12000, 7) + row(address, 16, 4) + row(base, 1) + row(0x64000000, 0x1c000)
        chosen = "chosen { linux,initrd-start = <0 0x60000000>; linux,initrd-end = <0 0x60000030>; };"
        fdt = blob(src + "\n/ { " + chosen + " };")
        def check_files(**changes):
            values = dict(board=board, fdt=fdt, hobs=hobs, efi=efi, stride=48,
                          version=1, placement=placement, payload=volume)
            return handoff.audit(**(values | changes))
        for width in (4, 8):
            cells = chosen.replace("<0 0x", "<0x") if width == 4 else chosen
            result = check_files(fdt=blob(src + "\n/ { " + cells + " };"))
            self.assertEqual((result["cells_bits"], result["resolved_requests"], result["reserved_pages"]),
                             (8 * width, 12, 1))
        changed = src + "\n/ { " + chosen.replace("60000030", "60000031") + " };"
        for bad in (dict(stride=40), dict(version=2), dict(placement=bytes(16)), dict(hobs=hobs[:-8]),
                    dict(payload=volume[:-1]), dict(payload=volume[:-1]+b"1"), dict(efi=efi[:-48]),
                    dict(efi=efi.replace(row(base, 1), row(base, 1, 7))), dict(fdt=blob(changed)),
                    dict(efi=efi.replace(row(address, 16, 4), row(address, 16, 4, 0x2000)))):
            with self.subTest(fields=list(bad)), self.assertRaises(ValueError):
                check_files(**bad)
        evidence = self.work / "boot-evidence"
        evidence.mkdir()
        media = {}
        for lun, (last, a, b) in synthetic_luns().items():
            media[f"lun{lun}"] = dict(last_block=last, block_bytes=4096)
            (evidence / f"lun{lun}-primary.bin").write_bytes(a)
            (evidence / f"lun{lun}-backup.bin").write_bytes(b)
        for name, data in (("boot-fixed.dtb", fdt), ("GetMemoryMap.bin", efi), ("hobs.bin", hobs),
                           ("placement.bin", placement), ("payload.packed", volume)):
            (evidence / name).write_bytes(data)
        media_file = evidence / "media.json"
        media_file.write_text(json.dumps(media), encoding="ascii")
        # Minimal arm64e layout fixture, with no executable content.
        seg = struct.pack("<II16sQQQQiiII", 0x19, 72, b"__TEXT", memory.BASE, 16384, 0, 16384, 5, 5, 0, 0)
        image = struct.pack("<8I", 0xfeedfacf, 0x100000c, 2, 2, 1, len(seg), 0, 0) + seg
        kernel = evidence / "layout.macho"
        kernel.write_bytes(image.ljust(16384, b"\0"))
        report = handoff.target(board, evidence, 48, 1, kernel)
        self.assertTrue(report["storage"]["media_checked"] and report["storage"]["gpt_checked"])
        self.assertFalse(report["loadable"] or report["hardware_tested"] or report["runtime_qualified"])
        self.assertEqual(report["memory"]["eligible_descriptor_starts"], 1)
        media["lun0"]["last_block"] -= 1
        media_file.write_text(json.dumps(media), encoding="ascii")
        with self.assertRaisesRegex(ValueError, "inconsistent media geometry"):
            handoff.target(board, evidence, 48, 1, kernel)

    def test_qmp_readback(self):
        functions = runpy.run_path(str(DEVICE / "tests/qemu/run.py"))
        board = read_tree(self.data, UPSTREAM)
        dts, dtb = self.work / "readback.dts", self.work / "readback.dtb"
        dts.write_text("""/dts-v1/;
        / { #address-cells = <2>; #size-cells = <2>; compatible = "linux,dummy-virt";
            memory@40000000 { device_type = "memory"; reg = <0 0x40000000 0 0x60000000>; };
            chosen {};
        };
        """, encoding="utf8")
        base, tree, dest = 0x60000000, 0x59000000, 0x90000000
        prefix = struct.pack("<8sQII", b"UNXNFAT1", 16 << 20, 1 << 20, 16)
        table = b"".join(struct.pack("<II", 152+16*i, 9) for i in range(16))
        payload = prefix + table + struct.pack("<II8s", 1, 1 << 20, b"y") * 16
        owner, entry, alloc, assemble = self.pi_records(base, len(payload), tree)
        hobs = assemble(alloc + owner + entry)
        efi = b"".join(struct.pack("<I4xQQQQ8x", kind, addr, 0, pages, 8)
                       for kind, addr, pages in [(0, base, 1), (4, tree, 16), (0, 0x64000000, 0x1c000)])
        memory_data = {base: payload}
        class Monitor:
            @staticmethod
            def command(name, *, val, size, filename):
                if name != "pmemsave" or len(memory_data[val]) != size:
                    return {"error": "unexpected range"}
                Path(filename).write_bytes(memory_data[val])
                return {"return": {}}

        reports, cases = {}, []
        for mode in verify_efi.RAMDISKS:
            compile_tree(dts, SOC, dtb)
            width = int(mode[-2:]) // 8
            props = {"linux,initrd-start": base.to_bytes(width, "big"),
                     "linux,initrd-end": (base + len(payload)).to_bytes(width, "big"),
                     "madrid,crc32": bytes(4)}
            functions["reserve_fixture"](dtb, board, props)
            fdt = bytearray(dtb.read_bytes().ljust(16384, b"\0"))
            struct.pack_into(">I", fdt, 4, len(fdt))
            raw = struct.pack("<6Q", len(hobs), len(fdt), len(efi), 48, 1, tree) + hobs + fdt + efi
            crc = zlib.crc32(raw)
            serial = f"MADRID-SNAPSHOT {dest:016x} {len(raw):08x} {crc:08X}\n"

            def capture():
                with tempfile.TemporaryDirectory(dir=self.work) as tmp:
                    return functions["readback"](Monitor(), serial, Path(tmp), board, owner[-16:], payload)
            memory_data[dest] = raw
            reports[mode] = capture()
            cases.append(dict(mode=mode, snapshot_bytes=len(raw), snapshot_crc32=crc))
            memory_data[dest] = raw[:-1] + b"1"
            with self.assertRaisesRegex(ValueError, "snapshot CRC32"):
                capture()
            memory_data[dest] = raw
            memory_data[base] = payload[:-1] + b"1"
            with self.assertRaisesRegex(ValueError, "guest changed"):
                capture()
            memory_data[base] = payload
        self.assertEqual(verify_efi.snapshot_checks(cases, reports), reports)
        reports["chosen32"]["sha256"]["packed"] = "a"*64
        with self.assertRaisesRegex(ValueError, "inconsistent QEMU"):
            verify_efi.snapshot_checks(cases, reports)

    def test_memory_capture(self):
        # Fixture outside every physical range in the board DTS. Keep it in the temporary test tree.
        board = read_tree(self.data, UPSTREAM)
        dts = self.work / "capture.dts"
        dtb = self.work / "capture.dtb"
        src = (DEVICE / "dts/madrid.dts").read_text("utf8")
        src += '\n/ { memory@1000000000 { device_type = "memory"; reg = <0x10 0 0 0x20000000>; }; };\n'
        base = 1 << 36
        # Contiguous 128 MiB + 160 MiB available descriptors in reverse order.
        def row(start, pages, kind=7, attr=8):
            return struct.pack("<I4xQQQQ8x", kind, start, 0, pages, attr)
        def report(source, data):
            dts.write_text(source, encoding="utf8")
            return memory.capture(board, compile_tree(dts, SOC, dtb), data, 48, 1, memory.DEFAULT)
        first, second = row(base, 0x8000), row(base + (128 << 20), 0xa000)
        good = report(src, second + first)
        self.assertEqual(good["eligible_descriptor_starts"], 0)
        self.assertEqual((good["dram_banks"], good["fixed_exclusions"],
                          len(good["unresolved_dynamic_requests"]), good["possible_descriptor_starts"]),
                         (1, 64, 12, 1))
        with_reserve = src.replace("/dts-v1/;", "/dts-v1/;\n/memreserve/ 0x1002000000 0x4000;")
        self.assertEqual(report(with_reserve, first + second)["possible_descriptor_starts"], 0)
        with self.assertRaisesRegex(ValueError, "placeholder DRAM"):
            report(src.replace("0x10 0 0 0x20000000", "0x10 0 0 0"), first + second)
        with self.assertRaisesRegex(ValueError, "Madrid endpoint"):
            report(src.replace("goodix9926_firmware_madrid", "unrelated"), first + second)
        start = memory.candidate(base, memory.BASE)
        length = (start + memory.DEFAULT - base) // 4096
        def count(data, protected=()):
            rows = memory.descriptors(data, 48, 1)
            return memory.windows(rows, [(base, base + (512 << 20))], protected, memory.BASE, memory.DEFAULT)
        self.assertEqual(count(row(base, length)), 1)
        for bit in (0x1000, 0x2000, 0x20000, memory.RUNTIME):
            self.assertEqual(count(row(base, length, 7, 8 | bit)), 0)
        self.assertEqual(count(row(base, length - 1)), 0)
        self.assertEqual(count(row(base, length), [(base, start)]), 1)
        self.assertEqual(count(row(base, length), [(start, start+1)]), 0)
        for data in (first, second, row(base, 0x7fff) + second, row(base, 0x8000, 4) + second,
                     row(base, 0x8000, 7, memory.RUNTIME) + second):
            self.assertEqual(count(data), 0)
        for data in (first + first, second[:-1], row(base, 0), row(base+1, 1), row(2**64-4096, 2)):
            with self.assertRaises(ValueError):
                count(data)
        for stride, version in ((32, 1), (48, 2), (0, 1), (41, 1)):
            with self.assertRaises(ValueError):
                memory.descriptors(first, stride, version)
        with self.assertRaisesRegex(ValueError, "unterminated"):
            memory.fdt_reservations(self.data[:40] + struct.pack(">QQ", base, 1) + self.data[56:])

    def test_no_unverified_device_geometry(self):
        self.assertFalse({"first_lba", "last_lba", "lba_bytes", "data_gib", "skip_setup"} & self.board["userdata"].keys())
        self.assertNotIn("userdata", check.BOARD)
        self.assertNotIn("skip_setup", check.BOARD["payload"]["runtime"])
        with self.assertRaisesRegex(Error, "contiguous DRAM"):
            generate(self.dtb, self.board, unique_chip_id="1")

    def test_adt_serialization_in_isolated_fixture(self):
        source, dtb = self.work / "test.dts", self.work / "test.dtb"
        source.write_text('/include/ "madrid.dts"\n/ { memory@1000000000 { device_type = "memory"; '
                          'reg = <0x10 0 0 0x12000000>; }; };\n', encoding="ascii")
        compile_tree(source, SOC, dtb)
        with self.assertRaisesRegex(Error, "unique-chip-id"):
            generate(dtb, self.board)
        nodes = adt_nodes(generate(dtb, self.board, unique_chip_id="1", trust=True))
        check_platform(nodes)
        for name in ("cpus", "arm-io", "defaults", "options"):
            with self.assertRaises(KeyError):
                check_platform({k: v for k, v in nodes.items() if k != "/device-tree/" + name})
        chosen = nodes["/device-tree/chosen"]
        for offset in (0, 16, 32, 2096, 4096):
            bad = bytearray(chosen["nvram-proxy-data"])
            bad[offset] ^= 1
            if offset > 16:
                struct.pack_into("<I", bad, 16, zlib.adler32(bad[20:]))
            corrupted = {**chosen, "nvram-proxy-data": bad}
            with self.assertRaisesRegex(ValueError, "volatile NVRAM"):
                check_platform({**nodes, "/device-tree/chosen": corrupted})
        root, chosen = nodes["/device-tree"], nodes["/device-tree/chosen"]
        self.assertEqual(root["model"], b"iPhone18,3\0")
        self.assertEqual(root["compatible"], b"V57AP\0iPhone18,3\0AppleARM\0xiaomi,madrid\0qcom,art\0qcom,sm8975\0")
        self.assertEqual(chosen["chip-id"], struct.pack("<I", 0x8150))
        self.assertEqual(chosen["board-id"], struct.pack("<I", 8))
        self.assertEqual(check_security_inputs(nodes)["amfi_only_platform_code"], 1)
        path = "/device-tree/chosen"
        for name in ("amfi-only-platform-code", "crypto-hash-method", "osenvironment", "kernel-ctrr-to-be-enabled"):
            invalid = struct.pack("<I", int(name == "kernel-ctrr-to-be-enabled"))
            for wrong in (None, b"", invalid, b"\1", chosen[name]+b"\0"):
                altered = dict(chosen)
                if wrong is None:
                    del altered[name]
                else:
                    altered[name] = wrong
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, name):
                    check_security_inputs(nodes | {path: altered})
        for missing in ("/device-tree/defaults", path+"/manifest-properties"):
            with self.assertRaisesRegex(ValueError, "security node"):
                check_security_inputs({k: v for k, v in nodes.items() if k != missing})
        self.assertEqual(chosen["dram-size"], struct.pack("<Q", 288 << 20))
        volume = check_root(nodes, self.board)
        self.assertEqual(volume, self.board["root"]["os_volume_uuid"])
        match = chosen["root-matching"]
        for wrong in (match[:-1], match+b"\0", match.replace(b"IOMedia", b"IOService"),
                      match.replace(volume.encode(), self.board["root"]["systemos_volume_uuid"].encode())):
            altered = nodes | {"/device-tree/chosen": chosen | {"root-matching": wrong}}
            with self.assertRaisesRegex(ValueError, "root match"):
                check_root(altered, self.board)
        self.assertEqual(nodes["/device-tree/chosen/memory-map"]["TrustCache"], bytes(16))
        self.assertEqual({p.split("/")[-1] for p in nodes if p.startswith("/device-tree/arm-io/")}, {"timer", "intc"})
        self.assertEqual([p for p in nodes if p.startswith("/device-tree/cpus/")], ["/device-tree/cpus/cpu0"])

    def test_root_file_handoff(self):
        source, dtb = self.work / "file.dts", self.work / "file.dtb"
        source.write_text('/include/ "madrid.dts"\n/ { memory@1000000000 { device_type = "memory"; '
                          'reg = <0x10 0 0 0x12000000>; }; };\n', encoding="ascii")
        compile_tree(source, SOC, dtb)
        # XNU looks the property up by this name. No Madrid default may contain it.
        self.assertIn(f'#define MADRID_FILE_PROPERTY "{extents.PROPERTY}"\n',
                      (DEVICE / "drivers/MadridStorage.h").read_text("utf8"))
        self.assertIn(f"MADRID_FILE_EXTENTS = {extents.LIMIT} ", (DEVICE / "drivers/MadridStorage.h").read_text("utf8"))

        chosen = "/device-tree/chosen"

        def tree(board):
            raw = generate(dtb, board, unique_chip_id="1", trust=True)
            return raw.replace(adt_nodes(raw)[chosen]["random-seed"], b"s"*256)
        plain = tree(self.board)
        self.assertNotIn(extents.PROPERTY, adt_nodes(plain)[chosen])
        self.assertNotIn("DeviceTree", adt_nodes(plain)[chosen+"/memory-map"])  # XNU would free the tree.
        largest = [(i, 2+2*i, 1) for i in range(extents.LIMIT)]
        with darwin_loader.parser() as loader:
            for blocks, rows in ((7, [(0, 900, 1), (1, 512, 5), (6, 2, 1)]), (extents.LIMIT, largest)):
                table = extents.pack(blocks, rows)
                result = extents.publish(plain, table)
                nodes = adt_nodes(result)
                self.assertEqual(nodes[chosen].pop(extents.PROPERTY), table)
                self.assertEqual(nodes, adt_nodes(plain))
                # The [adt.chosen.bytes] table of UniXNU's own generator gives the same tree.
                adt = self.board["adt"]
                same = {**adt, "chosen": {**adt["chosen"], "bytes": {extents.PROPERTY: table.hex()}}}
                self.assertEqual(tree({**self.board, "adt": same}), result)
                self.assertTrue(loader.madrid_parse_tree(result, len(result)))
                self.assertFalse(loader.madrid_parse_tree(result, len(result)-4))
                with self.assertRaisesRegex(ValueError, "duplicate"):
                    extents.publish(result, table)
        for bad in (table[:-1], table[:32], b"", table[:40] + b"\xff" + table[41:]):
            with self.assertRaises(ValueError):
                extents.publish(plain, bad)
        for bad in (plain[:-1], plain + bytes(4), b""):
            with self.assertRaises((ValueError, struct.error)):
                extents.publish(bad, table)

        listing, original, output = (self.work / n for n in ("file.json", "file.adt", "file-new.adt"))
        listing.write_text(json.dumps({"size": 8192, "extents": [[0, 40960, 4096, 0], [4096, 8192, 4096, 1]]}), "utf8")
        original.write_bytes(plain)
        command = [sys.executable, DEVICE / "tools/extents.py", listing, "--adt", original]
        self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
        subprocess.run([*command, "--output", output], check=True, stdout=subprocess.PIPE)
        self.assertEqual(output.read_bytes(), extents.publish(plain, extents.pack(2, [(0, 10, 1), (1, 2, 1)])))
        for path in (original, output):
            before = path.read_bytes()
            self.assertNotEqual(subprocess.run([*command, "--output", path], capture_output=True).returncode, 0)
            self.assertEqual(path.read_bytes(), before)


class Packaging(unittest.TestCase):
    def test_bundle_scope(self):
        sha, repo = "1"*40, "Logic-Studio/UniXNU-madrid"
        run = dict(id=12001, head_sha=sha, head_repository={"full_name": repo}, status="completed",
                   conclusion="success", event="push", path=".github/workflows/uefi.yml")
        for key, val in dict(head_sha="f"*40, head_repository={"full_name": "other/fork"},
                             status="queued", conclusion="failure", path="wrong.yml",
                             event="pull_request", id=0).items():
            invalid = {**run, key: val}
            with self.assertRaises(ValueError):
                package_runs.select_run([invalid], repo, sha, "uefi.yml")
            self.assertEqual(package_runs.select_run([invalid, run], repo, sha, "uefi.yml"), 12001)
        meta = dict(repository=repo, revision=sha, runs=dict(hardware=31, efi=32, xnu=33))
        self.assertEqual(bundle.build_id(meta, sha)["revision"], sha)
        with self.assertRaises(ValueError):
            bundle.build_id(meta, "2"*40)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "results"
            out.mkdir()
            args = SimpleNamespace(linked=root / "private")
            for label, names in bundle.FILES.items():
                folder = root / label
                folder.mkdir()
                setattr(args, label, folder)
                for name in (*names, "kernel.macho", "root.trustcache", "boot.img", "donor.ipsw", "QEMU_BOOT.fd",
                             "payload.packed"):
                    (folder / name).parent.mkdir(exist_ok=True)
                    (folder / name).write_bytes(b"sample")
            bundle.copy_products(out, args)
            index = bundle.checksums(out)
            self.assertIn("xnu/madrid.development.macho", index)
            self.assertIn("standalone/madrid.qemu.macho", index)
            self.assertIn("observation/native.json", index)
            self.assertIn("observation/serial.log", index)
            self.assertIn("observation/collection/native.json", index)
            self.assertIn("observation/collection/serial.log", index)
            self.assertIn("observation/span/native.json", index)
            self.assertIn("observation/span/serial.log", index)
            for subdir in ("small", "firmware"):
                for file in ("serial.log", "native.json"):
                    self.assertIn(f"observation/{subdir}/{file}", index)
            self.assertIn("efi/fv/firmware.json", index)
            self.assertIn("efi/fv/firmware.clean.log", index)
            self.assertIn("efi/ufs/read.log", index)
            self.assertIn("efi/ufs/backup.log", index)
            self.assertIn("efi/ufs/ufs.json", index)
            for name in ("kernel.macho", ".trustcache", "boot.img", ".ipsw", ".fd", "payload.packed"):
                self.assertNotIn(name, index)
            (out / "arm/madrid.dtb").write_bytes(b"changed")
            self.assertNotEqual(index, bundle.checksums(out))

    def test_archived_object(self):
        # One deployment load command, without any code.
        raw = struct.pack("<14I", 0xfeedfacf, 0x100000c, 2, 1, 1, 24, 0, 0,
                          0x32, 24, 2, 27 << 16, 0, 0)
        audit = verify_outputs.build_drivers.check_object_data
        self.assertEqual(audit("test.o", raw), sha256(raw).hexdigest())
        for offset in (0, 4, 8, 12, 16, 20, 32, 36, 40, 44):
            bad = bytearray(raw)
            bad[offset] ^= 1
            with self.assertRaises(ValueError):
                audit("test.o", bad)
        for cut in range(len(raw)):
            with self.assertRaises(ValueError):
                audit("test.o", raw[:cut])

    def test_volume_evidence(self):
        with self.assertRaisesRegex(ValueError, "aligned window"):
            darwin_loader.bank_geometry(1 << 36, 256 << 20, 256 << 20, memory.BASE)
        loader = dict(parser_sha256=darwin_loader.PIN, executed=False, mappings=10, base=0xfffffff007004000,
                      bank_bytes=288 << 20, alignment_bytes=0x1004000, bank_tail_bytes=0xffc000,
                      span=16384, entry_offset=4096, window=256 << 20, args_offset=16384, adt_offset=32768,
                      trust_offset=49152, used=147456, remaining=(224 << 20)-147456)
        data = dict(scope="temporary strict V57AP fileset transport test", test_geometry=True,
                    loader=loader, root_volume_uuid=verify_outputs.OS["root"]["os_volume_uuid"],
                    boot_image_created=False, hardware_tested=False, runtime_qualified=False,
                    file_count=4, kernel_bytes=16384, kernel_sha256="a"*64, trust_bytes=95004,
                    trust_cache_sha256=verify_outputs.OS["payload"]["trust_cache_sha256"][0],
                    command_bytes=2, command_limit=999, payload_bytes=192 << 20, uefi_chunks=192,
                    adt_bytes=64, encoded_bytes=40968, encoded_padded_bytes=45056,
                    security_inputs=dict(amfi_only_platform_code=1, crypto_hash_method="sha2-384", kernel_ctrr_to_be_enabled=0,
                                         osenvironment="main", manifest_properties=True),
                    adt_sha256="b"*64, fat_sha256="c"*64, encoded_sha256="d"*64,
                    v4_transport=dict(executable=False, firmware_included=False, dtb_sha256="a"*64,
                                      gzip_bytes=32012, dtb_bytes=2022, padded_bytes=40960))
        def validate(d):
            return verify_outputs.verify_volume(d, 16384, "a"*64, True)
        self.assertEqual(validate(data), 45056)
        for value in (False, True, 0, 2, "1"):
            with self.assertRaisesRegex(ValueError, "ADT security inputs"):
                validate({**data, "security_inputs": {**data["security_inputs"], "amfi_only_platform_code": value}})
        measured = dict(kind=12, file_bytes=16384, mapped_span=16384, sha256="a"*64)
        self.assertEqual(memory.trial_size(measured, data), loader["used"])
        for key, wrong in (("kind", 2), ("kind", 7), ("file_bytes", 1), ("mapped_span", 3), ("sha256", "e"*64)):
            with self.assertRaises(ValueError):
                memory.trial_size({**measured, key: wrong}, data)
        for key in loader:
            with self.subTest(loader_field=key), self.assertRaises(ValueError):
                validate(data | {"loader": {**loader, key: 1}})
        for key, value in (("executable", True), ("firmware_included", True), ("dtb_sha256", ""),
                           ("gzip_bytes", 0), ("padded_bytes", 40959)):
            with self.assertRaises(ValueError):
                validate({**data, "v4_transport": {**data["v4_transport"], key: value}})
        for key, value in dict(test_geometry=False, runtime_qualified=True, hardware_tested=True,
                               boot_image_created=True, adt_sha256="none", trust_cache_sha256="e"*64,
                               root_volume_uuid=verify_outputs.OS["root"]["systemos_volume_uuid"],
                               command_bytes=1, kernel_bytes=16383, kernel_sha256="f"*64, command_limit=1000,
                               uefi_chunks=191, encoded_padded_bytes=40968, encoded_bytes=40967).items():
            with self.subTest(field=key), self.assertRaises(ValueError):
                validate(data | {key: value})

    def test_darwinboot_span_replay(self):
        mib, page, efi = 1 << 20, 16384, 4096
        replay = darwin_loader.replay_span
        base = 1 << 36
        size = memory.DEFAULT
        start = memory.candidate(base, memory.BASE)
        banks = [(base, base+288*mib)]
        used = 96*mib
        self.assertEqual(darwin_loader.span_bytes(used, page-1060), used)
        self.assertEqual(darwin_loader.span_bytes(used, page-1059), used+page)
        def region(lo, hi, kind=7, attr=8):
            return struct.pack("<I4xQQQQ8x", kind, lo, 0, (hi-lo)//efi, attr)
        def rows(*parts):
            return memory.descriptors(b"".join(reversed(parts)), 48, 1)
        end = start+size
        with darwin_loader.parser() as lib:
            # Reproduce the low address bits and length of an isolated
            # template region at a synthetic location. No real board pages.
            low = base+24*mib
            isolated = rows(region(low, low+size))
            self.assertEqual(memory.windows(isolated, banks, [], memory.BASE, size), 0)
            report = replay(lib, isolated, [(low, low+size)], [], used)
            self.assertFalse(report["inside_dram"] or report["allocated"] or report["hardware_tested"])
            self.assertEqual((report["excluded_bytes"], report["head_bytes"]), (0x1804000, 128*mib))
            for length in (128*mib-efi, 128*mib):
                head = rows(region(base, start+length))
                self.assertEqual(replay(lib, head, banks, [], used)["first_choice_found"], length==128*mib)
            # Boot services memory and unmapped gaps stay out. Loader data
            # is included only in the tail. Round the two holes as one CPU page.
            a = start+160*mib
            fragments = rows(region(base, a+efi), region(a+efi, a+2*efi, 4),
                             region(a+2*efi, a+3*efi, 2), region(a+page, end))
            self.assertEqual(memory.windows(fragments, banks, [], memory.BASE, size), 0)
            report = replay(lib, fragments, banks, [(a+efi, a+2*efi)], used)
            self.assertEqual((report["exclusions"], report["excluded_bytes"], report["withheld_16k_bytes"],
                              report["usable_after_head"]), (2, 8192, page, 128*mib-page))
            self.assertTrue(report["inside_dram"])
            self.assertFalse(report["reserved_overlap"] or report["protected_overlap"])
            self.assertTrue(replay(lib, fragments, banks, [(a, a+1)], used)["reserved_overlap"])
            for attr in (memory.RUNTIME, 0x1000, 0x2000, 0x20000):
                flagged = rows(region(base, end, attr=attr))
                self.assertTrue(replay(lib, flagged, banks, [], used)["protected_overlap"])
            parts = [region(base, a)]
            for i in range(65):
                p = a+i*2*page
                parts.extend([region(p, p+efi, 0), region(p+efi, p+2*page)])
            parts.append(region(p+2*page, end))
            merged = replay(lib, rows(*parts), banks, [], used)
            self.assertEqual((merged["exclusions"], merged["merged_bytes"], merged["withheld_16k_bytes"]),
                             (64, 7*efi, 66*page))
            high = rows(region(base, base+3*1024*mib))
            auto = replay(lib, high, banks, [], used)
            self.assertEqual((auto["window_bytes"], auto["head_bytes"]), (3*1024*mib, 144*mib))
            self.assertFalse(auto["inside_dram"])
            self.assertEqual(replay(lib, high, banks, [], used, auto=False)["window_bytes"], size)
            self.assertFalse(replay(lib, high, banks, [], used, floor=base+4096*mib)["first_choice_found"])
            for bad in ([], high*2049, fragments[::-1], fragments*2):
                with self.assertRaises(ValueError):
                    replay(lib, bad, banks, [], used)
            for bad in (0, -page, page-1, size, 1<<64):
                with self.assertRaises(ValueError):
                    replay(lib, high, banks, [], bad)

    def test_darwinboot_collection(self):
        guest = runpy.run_path(str(DEVICE / "tests/qemu/run.py"))
        page = guest["PAGE"]
        raw = guest["synthetic"](bytes(page) + b"Data", 2*page, 3*page)
        container = guest["test_collection"](raw)
        self.assertEqual(container[page:2*page], b"\xa5"*page)
        self.assertEqual(container[2*page:], raw[page:])
        with self.assertRaises(ValueError):
            guest["test_collection"](container)
        with darwin_loader.parser() as loader:
            bare = darwin_loader.kernel(loader, raw)
            parsed = darwin_loader.kernel(loader, container)
            self.assertEqual(bare, dict(base=guest["BASE"], span=3*page, entry_offset=page, mappings=2))
            self.assertEqual(parsed, dict(bare, mappings=3))
            record = 32 + 3*72 + 288
            child = 4096
            for loc, fmt, value in ((record+16, "Q", child+8), (record+8, "Q", guest["BASE"]+page),
                                    (record+32, "B", 0), (child+24, "I", 0), (child+8, "I", 2),
                                    (child+248+272, "Q", guest["BASE"]+page+4),
                                    (child+104+40, "Q", page), (child+104+60, "I", 7),
                                    (child+176+32, "Q", page+4), (104+60, "I", 1)):
                changed = bytearray(container)
                struct.pack_into("<"+fmt, changed, loc, value)
                with self.subTest(loc=loc), self.assertRaisesRegex(ValueError, "ParseKernel"):
                    darwin_loader.kernel(loader, bytes(changed))
            with self.assertRaisesRegex(ValueError, "ParseKernel"):
                darwin_loader.kernel(loader, container[:-1])

    def test_qemu_entry_fixture(self):
        import subprocess
        native = runpy.run_path(str(DEVICE / "tests/qemu/native.py"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "virt.adt"
            for n, ram, owned in ((1, 1536, 768), (2, 1024, 512)):
                subprocess.run([sys.executable, UPSTREAM / "scripts/qemu-entry/make-dt.py", "--armvirt",
                                "--armcpu", "--smp", str(n), "--qemu-vmm-present", "--nvram-proxy",
                                "--crypto-hash-method", "sha2-384", "--amfi-platform-only", "--osenvironment", "main",
                                "--qemu-accel", "tcg", "--dram-size", str(ram << 20),
                                "--owned-memory-size", str(owned << 20), "--output", path],
                               check=True, stdout=subprocess.PIPE)
                initial = path.read_bytes()
                raw = virtual_window.armvirt_text_capability(initial)
                with self.assertRaisesRegex(ValueError, "duplicate"):
                    virtual_window.armvirt_text_capability(raw)
                with self.assertRaisesRegex(ValueError, "virtual XNU"):
                    virtual_window.armvirt_text_capability(initial.replace(b"qemu-entry", b"other-name"))
                nodes = adt_nodes(raw)
                check = native["verify_virt"]
                with self.assertRaisesRegex(ValueError, "kernel-ctrr"):
                    check(adt_nodes(initial), n, ram, owned)
                check(nodes, n, ram, owned)
                config = native["configuration_hash"]
                seed = nodes["/device-tree/chosen"]["random-seed"]
                self.assertEqual(config(raw), config(raw.replace(seed, b"\x55"*256)))
                self.assertNotEqual(config(raw), config(raw.replace(b"qemu-entry", b"other-name")))
                with self.assertRaises(ValueError):
                    config(raw.replace(seed, bytes(256)))
                if owned == 768:
                    new = virtual_window.qemu_span(raw, owned)
                    independent = native["armvirt_tree"](Path(tmp) / "independent.adt")
                    self.assertEqual(config(independent), config(raw))
                    self.assertNotEqual(independent, raw)
                    self.assertEqual(config(virtual_window.qemu_span(independent, owned)), config(new))
                    expanded = adt_nodes(new)
                    props = expanded["/device-tree/chosen"]
                    self.assertEqual(props.pop("darwinboot-memory-excluded"), bytes(1024))
                    self.assertEqual(props.pop("darwinboot-memory-floor"), struct.pack("<Q", 0x6e000000))
                    self.assertEqual(expanded, nodes)
                    for source, size in ((new, owned), (raw, 256)):
                        with self.assertRaises(ValueError):
                            virtual_window.qemu_span(source, size)
                with self.assertRaises(ValueError):
                    check(nodes, 3-n, ram, owned)
                for name, field in (("arm-io/intc", "reg"), ("chosen", "dram-size"),
                                    ("cpus/cpu0", "timebase-frequency"), ("cpus/cpu0", "reg"),
                                    ("chosen", "darwinboot-memory-size"), ("chosen", "amfi-only-platform-code"),
                                    ("chosen", "crypto-hash-method"), ("chosen", "osenvironment")):
                    key = "/device-tree/" + name
                    with self.subTest(field=field), self.assertRaises(ValueError):
                        check({**nodes, key: {**nodes[key], field: b""}}, n, ram, owned)
                if n == 2:
                    with self.assertRaises(ValueError):
                        check({k: v for k, v in nodes.items() if k != "/device-tree/psci"}, n, ram, owned)
        layout = native["virtual_layout"]
        fdt = b"""/dts-v1/;
        / {
            #address-cells = <2>;
            #size-cells = <2>;
            memory@40000000 { device_type = "memory"; reg = <0 0x40000000 0 0x40000000>; };
            psci { compatible = "arm,psci-1.0"; method = "hvc"; };
            gic: intc@8000000 {
                compatible = "arm,gic-v3";
                reg = <0 0x8000000 0 0x10000>, <0 0x80a0000 0 0xf60000>;
                interrupt-controller;
                #address-cells = <0>;
                #interrupt-cells = <3>;
            };
            timer { compatible = "arm,armv8-timer"; interrupt-parent = <&gic>;
                    interrupts = <1 13 4>, <1 14 4>, <1 11 4>, <1 10 4>; };
            uart@9000000 { compatible = "arm,pl011"; reg = <0 0x9000000 0 0x1000>; };
            cpus {
                #address-cells = <1>;
                #size-cells = <0>;
                cpu@0 { device_type = "cpu"; compatible = "arm,cortex-a710"; enable-method = "psci"; reg = <0>; };
                cpu@1 { device_type = "cpu"; compatible = "arm,cortex-a710"; enable-method = "psci"; reg = <1>; };
            };
        };"""
        def compile_fdt(source):
            # Some Windows dtc builds open stdout in text mode.
            with tempfile.TemporaryDirectory() as folder:
                dts = Path(folder) / "qemu.dts"
                dts.write_bytes(source)
                return compile_tree(dts, SOC, dts.with_suffix(".dtb"))
        self.assertEqual(layout(compile_fdt(fdt), nodes, 2)["virtual_timer_ppi"], 27)
        for old, new in ((b'"hvc"', b'"smc"'), (b"0x80a0000", b"0x80c0000"),
                         (b"1 11 4", b"1 12 4"), (b"arm,cortex-a710", b"arm,cortex-a72"),
                         (b"0x40000000>", b"0x60000000>")):
            with self.subTest(fdt=old), self.assertRaises(ValueError):
                layout(compile_fdt(fdt.replace(old, new)), nodes, 2)

    def test_qemu_timeout_identification(self):
        from copy import deepcopy
        decode = runpy.run_path(str(DEVICE / "tests/qemu/guide.py"))["preemption_interval"]
        site = {"format": "%s %s (start: %llu, end: %llu)%s"}
        a, b, start, end = 0xfffffff007004000, 0xfffffff007008000, 464059093, 464248025

        def sample(text, prefix=b"preemption disable timeout exceeded:\0"):
            return {"stack_bytes": struct.pack("<5Q", a, b, start, end, 0).hex(),
                    "stack_pointer_memory": {"0": {"address":hex(a), "bytes":prefix.hex()},
                                             "1": {"address":hex(b), "bytes":text.hex()}}}

        # XNU emits 3.22 for 3022 us, not a decimal number of milliseconds.
        record = sample(b"3.22 ms >= 1.920 ms\0")
        self.assertEqual(decode(record, site, 62500000),
                         dict(type="preemption_disabled", start_ticks=start, end_ticks=end,
                              elapsed_ns=3022912, net_us=3022, threshold_us=1920))
        other = sample(b"gross 3.22 ms, net 2.2 ms >= 1.920 ms\0")
        self.assertEqual(decode(other, site, 62500000)["net_us"], 2002)
        short = sample(b"gross 3022 us, net 984 us >= 900 us\0")
        self.assertEqual(decode(short, site, 62500000)["threshold_us"], 900)
        self.assertIsNone(decode(sample(b"3022 us >= 200 us\0", b"MMIO timeout\0"), site, 62500000))
        wrong = deepcopy(record)
        wrong["stack_pointer_memory"]["1"]["address"] = hex(a)
        for invalid in (wrong, dict(record, stack_bytes="00"), dict(record, stack_pointer_memory={}),
                        sample(b"3.22 ms >= 1.920 ms"), sample(b"3.220 ms >= 1.920 ms\0"),
                        sample(b"3.22 ms >= 4.0 ms\0"), sample(b"3.22 ms >= 0 us\0"),
                        sample(b"gross 3022 us, net 3023 us >= 900 us\0"),
                        dict(record, stack_bytes=struct.pack("<5Q", a, b, end, start, 0).hex())):
            with self.assertRaises(ValueError):
                decode(invalid, site, 62500000)
        with self.assertRaises(ValueError):
            decode(record, {}, 62500000)
        with self.assertRaises(ValueError):
            decode(record, site, 24000000)

    def test_qemu_timing_comparison(self):
        from copy import deepcopy
        guide = runpy.run_path(str(DEVICE / "tests/qemu/guide.py"))
        check = guide["registers"]
        reg = dict(ID_AA64MMFR0_EL1="0x22200101122", TCR_EL1="0x800226519a511",
                   SCTLR_EL1="0xfc54793d", TTBR0_EL1="0x4a9dc000",
                   TTBR1_EL1="0x4a9e0000", CNTFRQ_EL0="0x3b9aca0")
        self.assertEqual(check(reg), reg)
        old = reg.copy()
        old["SCTLR"] = old.pop("SCTLR_EL1")
        self.assertEqual(check(old), reg)
        for bad in (dict(old, SCTLR="0x0"), dict(old, SCTLR_EL1="0x5"),
                    dict(old, SCTLR="0x1ffffffffffffffff"), dict(old, SCTLR="absent")):
            with self.assertRaises(ValueError):
                check(bad)
        for key in reg:
            with self.assertRaises(ValueError):
                check({**reg, key:"0x0"})
            with self.assertRaises(ValueError):
                check({n: v for n, v in reg.items() if n != key})
        for bit in (15, 30):
            with self.assertRaises(ValueError):
                check(dict(reg, TCR_EL1=hex(int(reg["TCR_EL1"], 16) ^ (1 << bit))))
        with self.assertRaises(ValueError):
            check(dict(reg, TTBR1_EL1=reg["TTBR0_EL1"]))
        interval = dict(type="preemption_disabled", start_ticks=100, end_ticks=125100,
                        elapsed_ns=2000000, net_us=2000, threshold_us=1920)
        cases = [dict(smp=n, adt_sha256=str(n)*64, mode=m, registers=reg,
                      preemption=None if m == "icount" else interval,
                      accelerator="tcg" if m == "upstream" else "tcg,thread=single",
                      icount=guide["CLOCK"] if m == "icount" else None, panic_site={"caller": "source"},
                      outcome="missing_image4" if m == "icount" else "kernel_timeout")
                 for n in (1, 2) for m in guide["MODES"]]
        baseline = dict(early_execution_passed=False, panic_site={"caller":"source"})
        compare = guide["compare"]
        self.assertEqual(compare(cases, baseline)["control_timeouts"], 4)
        self.assertEqual(compare([dict(c, outcome="missing_image4", preemption=None)
                                  for c in cases])["control_timeouts"], 0)
        for index, update in ((0, dict(adt_sha256="f"*64)), (0, dict(outcome="observer_timeout")),
                              (0, dict(preemption=None)), (2, dict(preemption=interval)),
                              (0, dict(preemption=dict(interval, end_ticks=125101))),
                              (1, dict(preemption=dict(interval, threshold_us=2001))),
                              (4, dict(preemption=dict(interval, type="unknown"))),
                              (2, dict(outcome="kernel_timeout")), (5, dict(panic_site={"caller":"other"})),
                              (3, dict(mode="single")), (4, dict(icount=guide["CLOCK"]))):
            bad = deepcopy(cases)
            bad[index].update(update)
            with self.assertRaises(ValueError):
                compare(bad, baseline)
        with self.assertRaises(ValueError):
            compare(cases, dict(baseline, early_execution_passed=True))

    def test_qemu_exclusion_counter(self):
        read = runpy.run_path(str(DEVICE / "tests/qemu/native.py"))["excluded_pages"]
        va = 0xfffffff009010000
        image = SimpleNamespace(symbols=lambda: {va: ["_vm_page_excluded_pages"]},
                                segments=[{"name": "__DATA", "va": va, "size": 16384}])
        def reply(msg):
            def command(name, **options):
                self.assertEqual((name, options), ("human-monitor-command", {"command-line": f"x /1wx {va:#x}"}))
                return msg
            return SimpleNamespace(command=command)
        line = f"{va:x}: 0x00000208\r\n"
        self.assertEqual(read(reply(line), image), 520)
        for bad in (line+line, line.replace("10000", "10004"), "Cannot access memory", line.replace("0208", "")):
            with self.assertRaises(ValueError):
                read(reply(bad), image)
        image.segments[0]["name"] = "__TEXT"
        with self.assertRaises(ValueError):
            read(reply(line), image)

    def test_qmp_stop_requires_ack_and_paused_cpu(self):
        monitor = runpy.run_path(str(DEVICE / "tests/qemu/native.py"))["Monitor"]
        replies = [{"QMP": {}}, {"id": "qmp_capabilities", "return": {}}, {"event": "RESUME"},
                   {"id": "cont", "return": {}}, {"event": "STOP"}, {"id": "stop", "return": {}},
                   {"id": "query-status", "return": {"running": False, "status": "paused"}},
                   {"id": "human-monitor-command", "return": "CPU#0\n PC=fffffff007535e3c\n"},
                   {"id": "quit", "return": {}}]

        def sample(events):
            stream = BytesIO()
            data = b"".join(json.dumps(r).encode()+b"\r\n" for r in events)
            control = monitor(SimpleNamespace(stdin=stream, stdout=BytesIO(data)))
            control.command("cont")
            pc = control.stop_pc()
            control.command("quit")
            commands = [json.loads(line) for line in stream.getvalue().splitlines()]
            self.assertEqual([r["execute"] for r in commands],
                             [r["id"] for r in replies if "id" in r])
            self.assertEqual(commands[-2]["arguments"], {"command-line": "info registers"})
            return pc

        self.assertEqual(sample(replies), 0xfffffff007535e3c)
        for index, replacement in ((5, {"id": "stop", "error": {}}),
                                   (5, {"id": "cont", "return": {}}),
                                   (6, {"id": "query-status", "return": {"running": True, "status": "running"}}),
                                   (7, {"id": "human-monitor-command", "return": "unavailable"})):
            with self.assertRaises(ValueError):
                sample(replies[:index]+[replacement]+replies[index+1:])
        with self.assertRaisesRegex(RuntimeError, "closed during stop"):
            sample(replies[:5])

    def test_qemu_peripherals(self):
        qemu = DEVICE/"tests/qemu"
        native = runpy.run_path(str(qemu/"native.py"))
        import peripherals
        args = peripherals.devices()
        self.assertNotIn("-netdev", args)
        self.assertNotIn("-drive", args)
        self.assertNotIn("-blockdev", args)
        self.assertIn("none,id=audio", args)
        network = peripherals.devices(True)
        self.assertEqual(network[network.index("-netdev")+1], "user,id=mn0,restrict=on,ipv6=off")
        self.assertTrue(all("hostfwd" not in argument for argument in network))
        self.assertEqual(native["kernel_command"](), "-v serial=3")
        self.assertIn("armcpu-spi-ipi=0", native["kernel_command"](True))
        self.assertNotIn("armcpu-spi-ipi", native["kernel_config"]().decode())
        sample = dict(_armcpu_smp_requested=1, _armcpu_smp_running=1, _armcpu_smp_conduit=2,
                      _armcpu_smp_step_1=7, _armcpu_smp_psci_rc_1=0, _armcpu_smp_fail_1=0)
        self.assertTrue(peripherals.secondary_ready(sample, 2))
        for key in sample:
            self.assertFalse(peripherals.secondary_ready({k: v for k, v in sample.items() if k != key}, 2))
        self.assertFalse(peripherals.secondary_ready(sample, 4))
        self.assertFalse(peripherals.secondary_ready(dict(sample, _armcpu_smp_fail_1=1), 2))
        line = "DARWINBOOT: video base=0x90000000 display=1 row=3200 width=800 height=600 depth=32"
        frame = dict(width=800, height=600, non_uniform=True)
        self.assertTrue(peripherals.video(line, frame)["handoff"])
        for bad in ("", line.replace("90000000", "0"), line.replace("3200", "3199"),
                    line.replace("32", "24"), line.replace("800", "808")):
            self.assertFalse(peripherals.video(bad, frame)["handoff"])
        self.assertFalse(peripherals.video(line, dict(frame, non_uniform=False))["handoff"])

    def test_xnu_trace_checkpoints(self):
        import runpy
        native = runpy.run_path(str(DEVICE / "tests/qemu/native.py"))
        watch = {0x1100: ["_arm_init"], 0x1200: ["_kernel_bootstrap"], 0x1300: ["_panic"],
                 0x1400: ["_static_if_init"], 0x1500: ["_arm_vm_init"]}
        image = SimpleNamespace(symbols=lambda: watch, section=lambda a: "__text" if a < 0x1600 else None)
        def sample(*addrs):
            return "".join(f"Trace 0: 00000001 [00000000/{a:016x}/00000000/00000000]\n" for a in addrs)
        def result(log):
            return native["analyze"](image, log, 0x1440)
        fault = ("Taking exception 4 [Data Abort] on CPU 0\n...with ESR 0x25/0x96000006\n"
                 "...with FAR 0x1000\n...with ELR 0x1440\n")
        tail = "Linking TBs 00001100 index 0 -> 00001200\n"
        early = result(sample(0x1200) + fault + sample(0x1100) + tail + fault)
        self.assertEqual(early["executed"], ["_arm_init"])
        self.assertFalse(early["kernel_bootstrap_observed"])
        self.assertEqual(len(early["first_faults"]), 1)
        self.assertEqual(early["first_faults"][0]["symbol"], "_static_if_init")
        self.assertEqual(early["stop"]["offset"], 64)
        self.assertFalse(result(sample(0x1200))["kernel_bootstrap_observed"])
        ret = "Exception return from AArch64 EL1 to AArch64 EL1 PC 0x1440\n"
        def retried(suffix):
            return native["analyze"](image, sample(0x1100)+fault+suffix, 0x1440,
                                     exception_returns=True)["first_faults"][0]["retried"]
        self.assertTrue(retried(ret))
        self.assertFalse(retried(ret.replace("1440", "1444")))
        self.assertFalse(retried(fault + ret))
        self.assertFalse(retried(""))
        later = result(sample(0x1100, 0x1400, 0x1400, 0x1500, 0x1200, 0x1300))
        self.assertEqual(len(later["executed"]), 5)
        self.assertTrue(later["kernel_bootstrap_observed"] and later["panic_observed"])

        trap = "Taking exception 1 [Undefined Instruction] on CPU 0\n"
        gaps = result(sample(0x1100) + trap + sample(0x1200) + fault + sample(0x1300))
        self.assertEqual([f["pc"] for f in gaps["first_faults"]], [None, "0x1440"])
        self.assertEqual([e.get("entry", e.get("exception")) for e in gaps["chronology"]],
                         ["_arm_init", "1 [Undefined Instruction] on CPU 0", "_kernel_bootstrap",
                          "4 [Data Abort] on CPU 0", "_panic"])
        self.assertEqual(gaps["watched_without_entry"], ["_arm_vm_init", "_static_if_init"])

        image.data = b"diagnostic %s\0hidden\0"
        image.offset = lambda pc: pc - 0x1000
        image.section = lambda pc: ({"segment": "__TEXT", "name": "__cstring", "va": 0x1000, "size": 14}
                                    if 0x1000 <= pc < 0x100e else None)
        fragment = "PC=1300 X00=1000 X30=1008\n"
        site = native["panic_site"]
        self.assertEqual(site(image, fragment, 0x1300, hex), {"caller": "0x1004", "format": "diagnostic %s"})
        self.assertIsNone(site(image, fragment, 0x1100, hex))
        self.assertIsNone(site(image, "PC=1300 X00=100e X30=2000\n" + "Trace " + fragment, 0x1300, hex))

    def test_v57ap_wait(self):
        sys.path.insert(0, str(DEVICE/"tests/qemu"))
        import v57ap
        import virtio_link
        trace = ("Trace 0: 10 [0/100/0/0]\nPC=100 X30=104\n"
                 "Trace 0: 20 [0/200/0/0]\nPC=200 X30=114\n")
        watch = {0x100: v57ap.ROOT, 0x200: v57ap.WAIT}
        def wait(text):
            return v57ap.root_wait(text, watch, lambda pc: {"symbol": v57ap.ROOT if pc == 0x110 else "other"})
        self.assertIsNone(wait(trace.replace("114", "214")))
        self.assertIsNone(wait(trace.split("\n", 2)[2]))
        row = dict.fromkeys(v57ap.INTERFACES, True)
        row.update(_armdt_platform_defaults_count=1, _armdt_platform_configured=1,
                   _rootvp=False, _armcpu_timer_interrupts=1)
        samples = [dict(row, instructions=i*100, _sched_tick=i) for i in (1, 2)]
        case = dict(executed=list(v57ap.PATH), samples=samples, root_wait=wait(trace),
                    panic_observed=False, unclassified_faults=False, unreturned_faults=0, stop=None)
        self.assertEqual(v57ap.classify(case), "waiting_for_root")
        for change in (dict(unreturned_faults=1), dict(unclassified_faults=True),
                       dict(samples=samples[:1]), dict(root_wait=None), dict(executed=list(v57ap.PATH[1:])),
                       dict(samples=[samples[0], dict(samples[1], _img4if=False)])):
            self.assertNotEqual(v57ap.classify({**case, **change}), "waiting_for_root")
        self.assertEqual(v57ap.classify(dict(case, panic_observed=True)), "kernel_panic")
        self.assertEqual(v57ap.classify(dict(case, panic_observed=True,
                         panic_site={"format": "Failed to mount root device @%s:%d"})), "root_mount_failed")
        anchor = 'kern_return_t\nIOKitBSDInit( void )\n{\n\tIOService::publishResource("IOBSD");'
        source = virtio_link.observer_source(anchor + '\n}\nIOFindBSDRoot()\n')
        self.assertTrue(source.endswith('madrid_qemu_storage_start();\n}\nIOFindBSDRoot()\n'))
        for invalid in ("", anchor+anchor):
            with self.assertRaises((ValueError, RuntimeError)):
                virtio_link.observer_source(invalid)

    def test_source_observation(self):
        from copy import deepcopy
        names = list(boot_observation.SOURCE_PATH)
        absent = sorted(boot_observation.NO_ENTRY)
        import runpy
        self.assertTrue(set(names+absent) <= set(runpy.run_path(str(boot_observation.SCRIPT))["WATCH"]))
        watch = {0x1000+i*256: n for i,n in enumerate(names+absent)}
        pcs = {n: pc for pc, n in watch.items()}
        trap = pcs["_DebuggerTrapWithState"]+8
        events = [{"entry": n, "pc": hex(pc)} for pc,n in watch.items() if n in names]
        reason = "1 [Undefined Instruction] on CPU 0"
        events.insert(-1, {"exception": reason, "pc": hex(trap)})
        fault = {"kind": reason, "ELR": hex(trap), "pc": hex(trap), "symbol": "_DebuggerTrapWithState", "offset": 8}
        caller = {"pc": "0x6040", "symbol": "_trust_cache_runtime_init.cold.3", "offset": 64}
        info = dict(chronology=events, executed=names, first_faults=[fault], watched_without_entry=absent,
                    kernel_bootstrap_observed=True, panic_observed=True, early_execution_passed=False,
                    end="deadline", panic_site={"caller": caller, "format": boot_observation.MISSING},
                    stop={"pc": hex(pcs["_halt_all_cpus"]+16), "symbol": "_halt_all_cpus", "offset": 16})
        classify = boot_observation.classification
        self.assertEqual(classify(info, watch), boot_observation.HALT)
        with self.assertRaises(ValueError):
            classify(info, watch, True)
        pair = deepcopy(info)
        observed = pair["executed"]
        observed.insert(1, "_PE_set_kc_header")
        i = observed.index(boot_observation.BOOTER)
        xml = "__Z16OSUnserializeXMLPKcPP8OSString"
        observed[i:i+1] = [boot_observation.PRELINK, xml, *boot_observation.READERS]
        dual = {**watch, 0xfff0: xml}
        pairs = {n: pc for pc, n in dual.items()}
        pair["watched_without_entry"] = sorted(set(pairs)-set(observed))
        sequence = [{"entry": n, "pc": hex(pairs[n])} for n in observed]
        sequence.insert(-1, next(e for e in events if "exception" in e))
        pair["chronology"] = sequence
        self.assertEqual(classify(pair, dual, True), boot_observation.HALT)
        with self.assertRaises(ValueError):
            classify(pair, dual)
        for method in boot_observation.READERS:
            bad = deepcopy(pair)
            bad["executed"].remove(method)
            bad["chronology"].remove({"entry": method, "pc": hex(pairs[method])})
            bad["watched_without_entry"] = sorted([*bad["watched_without_entry"], method])
            with self.assertRaises(ValueError):
                classify(bad, dual, True)
        for name in ("_img4_interface_register", "_amfi_interface_register", "_load_static_trust_cache",
                     "__ZN6OSKext5startEb", "_kern_timeout_try_panic"):
            bad = deepcopy(info)
            bad["executed"].insert(-4, name)
            bad["chronology"].insert(-5, {"entry": name, "pc": hex(pcs[name])})
            bad["watched_without_entry"].remove(name)
            with self.assertRaisesRegex(ValueError, "panic sequence"):
                classify(bad, watch)
        bad = deepcopy(info)
        for field in ("executed", "chronology"):
            values = bad[field]
            pos = names.index("_mac_policy_initmach")
            values[pos], values[pos+1] = values[pos+1], values[pos]
        with self.assertRaisesRegex(ValueError, "panic sequence"):
            classify(bad, watch)
        for change in (dict(early_execution_passed=True), dict(end="log limit"), dict(first_faults=[]),
                       dict(watched_without_entry=[]), dict(executed=names[:-1]), dict(panic_observed=False),
                       dict(chronology=[events[-2], *events[:-2], events[-1]]), dict(panic_site=None),
                       dict(panic_site={"caller":caller, "format":"different"})):
            with self.assertRaises(ValueError):
                classify({**info, **change}, watch)
        bad = deepcopy(info)
        bad["chronology"][0]["pc"] = "0x1004"
        with self.assertRaises(ValueError):
            classify(bad, watch)
        early = dict(info, early_execution_passed=True, panic_observed=False, panic_site=None,
                     executed=names[:5], watched_without_entry=sorted(absent+names[5:]),
                     chronology=events[:5], first_faults=[], stop={"pc": "0x1414", "symbol": names[4]})
        self.assertEqual(classify(early, watch), boot_observation.EARLY)
        with self.assertRaises(ValueError):
            classify(dict(early, stop=info["stop"]), watch)

        marks = {a:[name] for a,name in watch.items()}
        marks[0x6000] = [caller["symbol"]]
        offset = (pcs["_panic"]-0x6040)//4
        call = 0x94000000 | (offset & 0x03ffffff)
        image = SimpleNamespace(data=boot_observation.MISSING.encode()+b"\0", symbols=lambda:marks,
                                section=lambda a: "__text",
                                read=lambda a,n: struct.pack("<I", 0xe7ffdeff if a == trap else call))
        boot_observation.addresses(image, info, boot_observation.HALT)
        image.read = lambda a,n: struct.pack("<I", 0 if a == trap else call)
        with self.assertRaisesRegex(ValueError, "debugger instruction"):
            boot_observation.addresses(image, info, boot_observation.HALT)
        for word in (call+1, call ^ (1<<31)):
            image.read = lambda a,n: struct.pack("<I", 0xe7ffdeff if a == trap else word)
            with self.assertRaises(ValueError):
                boot_observation.addresses(image, info, boot_observation.HALT)

    @staticmethod
    def timer_trace(negative=False):
        def console(line):
            return "".join(f"pl011_write addr 0x000 value 0x{byte:08x} reg DR\n"
                           for byte in (line+"\n").encode("ascii"))
        if negative:
            return console("MADRID-QEMU headless handoff PASS"), "", console("MADRID-QEMU FAIL 08003")
        pair = ("gicv3_icc_iar1_read GICv3 ICC_IAR1 read cpu 0x0 value 0x1b\n"
                "gicv3_icc_eoir_write GICv3 ICC_EOIR1 write cpu 0x0 value 0x1b\n")
        return console(verify_efi.TIMER), pair, console(verify_efi.IRQ)

    def test_irq_trace_boundaries(self):
        check = verify_efi.irq_window
        start, pair, end = self.timer_trace()
        ack, eoi = pair.splitlines(keepends=True)
        section = start+pair*2+end
        self.assertEqual(check(pair*300+section+pair*2), section.encode("ascii"))
        for events in ("", pair, pair*3, eoi+ack+pair, ack+pair, pair+"unexpected\n"+pair,
                       pair+pair.replace("0x1b", "0x1e"), pair.replace("cpu 0x0", "cpu 0x1")+pair):
            with self.assertRaises(ValueError):
                check(start+events+end)
        for broken in (end+pair*2+start, start+section, section+end, section[1:], section[:-12]):
            with self.assertRaises(ValueError):
                check(broken)
        left, _, right = self.timer_trace(True)
        self.assertEqual(check(pair+left+right, negative=True), (left+right).encode("ascii"))
        with self.assertRaises(ValueError):
            check(left+pair+right, negative=True)

    @staticmethod
    def span_serial():
        # Two 4 KiB EFI reservations partially cover the same 16 KiB CPU page.
        return ["DARWINBOOT: window head=0x3000000 usable=0xFFFE000 excluded ranges=2 of 64",
                "DARWINBOOT: excluded 0x76001000 + 0x1000",
                "DARWINBOOT: excluded 0x76003000 + 0x1000",
                "MADRID-SPAN " + struct.pack("<3Q", 0x6f004000, 256 << 20, 0x70004000).hex(),
                "MADRID-USABLE " + struct.pack("<Q", 0xfffe000).hex(),
                "MADRID-EXCLUDE " + struct.pack("<QQ", 0x76001000, 4096).hex(),
                "MADRID-EXCLUDE " + struct.pack("<QQ", 0x76003000, 4096).hex()]

    def test_window_controls(self):
        common = dict(qemu="same", cpu="cortex-a710", machine="virt", firmware_sha256="firmware",
                      variables_sha256="variables", efi_sha256={}, icount="same", deadline_seconds=60,
                      production_sha256="native", kernel_sha256="executable", panic_site={"offset": 40},
                      early_execution_passed=False)
        direct = dict(common, adt_sha256="a", adt_config_sha256="normal")
        span = dict(common, adt_sha256="b", adt_config_sha256="excluded")
        def check(test, original="normal", changed="excluded"):
            boot_observation.compare_windows(direct, test, original, changed)
        check(span)
        for key in common:
            with self.subTest(key=key), self.assertRaises(ValueError):
                check({**span, key: "different"})
        for key in ("adt_sha256", "adt_config_sha256"):
            with self.assertRaisesRegex(ValueError, "control ADT"):
                check({**span, key: direct[key]})
        with self.assertRaises(ValueError):
            check(span, "excluded", "normal")

    def test_firmware_control(self):
        native = runpy.run_path(str(DEVICE / "tests/qemu/native.py"))
        settings = native["kernel_config"](embedded=True)
        self.assertNotIn(b"[[driver]]", settings)
        self.assertIn(b"[[driver]]", native["kernel_config"]())
        common = dict(qemu="tcg", cpu="cortex-a710", machine="virt", deadline_seconds=90,
                      icount="shift=1", production_sha256="primary", kernel_sha256="standalone",
                      adt_config_sha256="same", efi_sha256={}, panic_site={"offset": 40},
                      early_execution_passed=False, chronology=["first"], first_faults=["one"])
        small = dict(common, adt_sha256="a", firmware_sha256="AAVMF", variables_sha256="template")
        profile = dict(boot_option="0000", firmware_sha256="embedded", control_sha256="plain",
                       volume=dict(module_count=4), modules={}, dtb_sha256="dt", edk2="edk")
        files = {"efi/unixnu/unixnu.toml": sha256(settings).hexdigest(),
                 "efi/unixnu/payloads/kernel.macho": "standalone", "efi/unixnu/payloads/kernel.macho.adt": "b"}
        disk = dict(profile, files=files, packed_sha256="4"*64, packed_bytes=123456)
        boot = dict(common, firmware_sha256="embedded", variables_sha256=None, adt_sha256="b",
                    handoff={"boot_option": "0000"}, embedded=disk)
        def check(**fields):
            boot_observation.compare_firmware(small, {**boot, **fields}, profile, "same", settings)
        check()
        for key in common:
            with self.subTest(key=key), self.assertRaises(ValueError):
                check(**{key: "changed"})
        for change in (dict(adt_sha256="a"), dict(variables_sha256="template"),
                       dict(firmware_sha256="AAVMF"), dict(handoff={"boot_option": "0001"})):
            with self.assertRaises(ValueError):
                check(**change)
        for change in (dict(volume={}), dict(modules={"other": "drive"}), dict(dtb_sha256="other"),
                       dict(files={**files, "bootaa64.efi": "drive"}), dict(packed_bytes=16 << 20),
                       dict(files={**files, "efi/unixnu/unixnu.toml": "other"})):
            with self.assertRaises(ValueError):
                check(embedded={**disk, **change})

    def test_efi_window(self):
        check = virtual_window.guest_window
        serial = "\n".join(self.span_serial() + [virtual_window.PASS])
        before, after = check(serial, True).values()
        self.assertEqual(before, after)
        self.assertEqual((after["excluded_bytes"], after["withheld_16k_bytes"]), (8192, 16384))
        with self.assertRaises(ValueError):
            check(serial, False)
        for a, b in (("FFFE000", "FFFC000"), ("of 64", "of 16"), ("76001000", "70001000"),
                     ("76001000", "76003000"), ("76003000", "76003100"), ("76003000", "80000000")):
            with self.subTest(reason=b), self.assertRaises(ValueError):
                check(serial.replace(a, b), True)
        for pos in (3, 4, 5, 6):
            with self.assertRaises(ValueError):
                check(serial.replace(self.span_serial()[pos], ""), True)
        with self.assertRaises(ValueError):
            check(serial.replace(self.span_serial()[6], self.span_serial()[5]), True)

    def test_guest_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            path = folder / "qemu-mmu16k.clean.log"
            start, pair, end = self.timer_trace()
            gic = folder / "qemu-mmu16k.gic.clean.log"
            gic.write_bytes((start+pair*2+end).encode("ascii"))
            steps = ["DarwinBoot.efi (config): started", "DarwinBootValidation.efi (config): started",
                     "TGran16 2 [supported]", *verify_efi.milestones("mmu16k")]
            def replay(messages):
                path.write_text("\n".join(messages), encoding="utf8")
                return verify_efi.recorded_case(folder, "mmu16k")
            case = replay(steps)
            self.assertEqual((case["cpu"], case["smp"], case["cpu_translation_bytes"]),
                             ("cortex-a710", 2, 16384))
            self.assertEqual(case["virtual_timer_hz"], 62500000)
            self.assertTrue(case["second_cpu_executed"])
            self.assertFalse(case["xnu_smp_tested"])
            self.assertTrue(case["interrupt_delivery_tested"])
            self.assertEqual((case["virtual_timer_ppi"], case["irq_count"]), (27, 2))
            self.assertEqual(case["gic_trace_sha256"], sha256(gic.read_bytes()).hexdigest())
            fileset = folder / "qemu-fileset.clean.log"
            (folder / "qemu-fileset.gic.clean.log").write_bytes(gic.read_bytes())
            collection = [*steps[:3], *self.span_serial(), *verify_efi.milestones("fileset")]
            fileset.write_text("\n".join(collection), encoding="utf8")
            self.assertEqual(verify_efi.recorded_case(folder, "fileset")["irq_count"], 2)
            for invalid in (steps, collection+[verify_efi.COLLECTION], [verify_efi.COLLECTION, *steps]):
                fileset.write_text("\n".join(invalid), encoding="utf8")
                with self.assertRaises(ValueError):
                    verify_efi.recorded_case(folder, "fileset")
            with self.assertRaises(ValueError):
                replay(collection)
            for marker in (verify_efi.SECOND, verify_efi.TIMER, verify_efi.IRQ):
                self.assertNotIn(marker, verify_efi.milestones("headless"))
                for changed in (steps + [marker], [m for m in steps if m != marker]):
                    with self.assertRaises(ValueError):
                        replay(changed)
            for messages in (steps[1:], steps[:-1], steps + steps[-1:], steps[:-2] + steps[-2:][::-1],
                             steps+["ASSERT"], steps+["FAIL"], steps[:2] + steps[3:]):
                with self.assertRaises(ValueError):
                    replay(messages)

    def test_common_harness(self):
        smoke = runpy.run_path(str(DEVICE / "tests/qemu/smoke.py"))
        original = (UPSTREAM / "package/Scripts/smoke.sh").read_text("utf8")
        adapted = smoke["smoke_script"](UPSTREAM / "package")
        self.assertEqual(adapted.count("--no-gop --timeout 40 --finish-on-expect"), 1)
        self.assertIn("shown 4 entries, default 0 'exit'", adapted)
        self.assertEqual(adapted.replace("shown 4 entries, default 0 'exit'", "shown 3 entries, default 0 'exit'")
                         .replace("--no-gop --timeout 40 --finish-on-expect", "--no-gop --timeout 40"), original)
        labels = ("Return to firmware", "Restart", "Power off", "Tools")
        console = "\n".join(f"{i}. {s}  [action]" for i, s in enumerate(labels, 1))
        serial = (console + "\nUNIXNU: menu: shown 4 entries, default 0 'exit'\n"
                  "UNIXNU: boot: entry 'exit' (Return to firmware)\nUNIXNU: action: exit\n")
        smoke["check_actions"](serial)
        for term in (*labels, "default 0", "action: exit"):
            with self.assertRaises(ValueError):
                smoke["check_actions"](serial.replace(term, "?"))

    def test_scanout_samples(self):
        # A PNG with valid chunk CRCs can still have the wrong colors.
        def chunk(kind, data):
            return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind+data))
        header = chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 40, 8, 2, 0, 0, 0))
        original = b"".join(bytes([0, i, 0x02, 0x03, 0x04, 0x05, 0xff]) for i in range(40))
        expected = sha256(original).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "sample.png"
            def write(raw):
                image.write_bytes(b"\x89PNG\r\n\x1a\n" + header +
                                  chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))
            write(original)
            self.assertEqual(verify_efi.screenshot(image, 2, 40, expected), sha256(image.read_bytes()).hexdigest())
            with self.assertRaises(ValueError):
                verify_efi.screenshot(image, 2, 40, reject_rgb=expected)
            for bad in (original[:-1] + b"\xfe", original[:7] + original[:-7],
                        original[:-3] + original[-3:][::-1], original + b"\0"):
                write(bad)
                with self.assertRaises(ValueError):
                    verify_efi.screenshot(image, 2, 40, expected)
        self.assertEqual(set(verify_efi.PANELS), set(verify_efi.CARDS))
        self.assertEqual(sum(w*h for w, h in verify_efi.PANELS.values()), 3751488)
        for name in verify_efi.PANELS:
            self.assertIn(f"qemu-{name.lower()}-scanout.png", bundle.EFI)
            self.assertIn(f"MADRID-QEMU {name} BGRX scanout PASS", verify_efi.milestones(name))

    def test_translated_scanout(self):
        for name, pages in [("DSI-1", 774), ("DSI-2", 143)]:
            width, height = verify_efi.PANELS[name]
            self.assertIn(name, verify_efi.TRANSLATED)
            expected = verify_efi.milestones(name)
            marker = f"MADRID-QEMU {name} {pages} CPU pages and {pages*4} GPU leaves PASS"
            params = (501, 4864, 779) if name == "DSI-1" else (502, 2560, 153)
            self.assertEqual(verify_efi.drawable(name), params)
            self.assertIn(f"MADRID-QEMU {name} NativeMetal wait {params[0]} pitch {params[1]} "
                          f"pages {params[2]} leaves {4*params[2]} retired PASS", expected)
            self.assertLess(expected.index("MADRID-QEMU 16KiB translation start"), expected.index(marker))
            self.assertLess(expected.index(marker), expected.index(f"MADRID-QEMU {name} BGRX scanout PASS"))
            lines = ("DARWINBOOT: ARM64 va=0xFFFFFFF007004000 pa=0x49004000 args=0x490F8000 "
                     "entry=0x49008000 owned=0x10000000\n"
                     f"DARWINBOOT: video base=0x7E990000 display=1 row={4*width} width={width} height={height} depth=32")
            self.assertEqual(verify_efi.translated_scanout(lines, width, height), pages)
            for key, value in [("7E990000", "7E990001"), ("7E990000", "49004000"),
                               ("7E990000", "7fffc000"), ("7E990000", "48ffc000"),
                               ("49004000", "49004100"), ("0x10000000", "0x10000001"),
                               ("display=1", "display=0"), ("row=", "row=1")]:
                with self.assertRaises(ValueError):
                    verify_efi.translated_scanout(lines.replace(key, value), width, height)
            with self.assertRaises(ValueError):
                verify_efi.translated_scanout(lines+"\n"+lines, width, height)

    def test_virtual_ufs_disks(self):
        # Independently walk the full QCOW2 v2 mapping. No host sparse files or real block devices.
        for lun, (last, primary, backup) in synthetic_luns().items():
            raw = virtual_qcow(lun)
            self.assertLess(len(raw), 2 << 20)
            header = struct.unpack_from(">IIQIIQIIQQIIQ", raw)
            magic, version, backing, length, bits, size, crypto, n, l1, refs, refblocks, snaps, directory = header
            self.assertEqual((magic, version, backing, length, bits, size, crypto, refblocks, snaps, directory),
                             (0x514649fb, 2, 0, 0, 16, (last+1)*4096, 0, 1, 0, 0))
            cluster, active = 1 << bits, 1 << 63
            self.assertEqual((l1, refs, len(raw) % cluster), (cluster, 2*cluster, 0))
            block, = struct.unpack_from(">Q", raw, refs)
            self.assertEqual(block, 3*cluster)
            self.assertEqual(raw[block:4*cluster], (b"\0\1"*(len(raw)//cluster)).ljust(cluster, b"\0"))
            mappings = {}
            used = {0, l1, refs, block}
            def entries(start):
                for index, (entry,) in enumerate(struct.iter_unpack(">Q", raw[start:start+cluster])):
                    if entry:
                        address = entry ^ active
                        self.assertTrue(address not in used and address < len(raw) and address % cluster == 0)
                        used.add(address)
                        yield index, address
            for i, table in entries(l1):
                self.assertLess(i, n)
                for j, dest in entries(table):
                    mappings[i*(cluster//8)+j] = dest
            self.assertEqual(used, set(range(0, len(raw), cluster)))
            expected = {}
            for lba, data in regions(lun, last, primary, backup):
                for offset in range(0, len(data), 4096):
                    index, start = divmod(lba*4096+offset, cluster)
                    expected.setdefault(index, bytearray(cluster))[start:start+4096] = data[offset:offset+4096]
            self.assertEqual(expected, {key: raw[pos:pos+cluster] for key, pos in mappings.items()})
            if lun == 4:
                index, start = divmod((last-4)*4096, cluster)
                corrupt = bytearray(raw)
                corrupt[mappings[index]+start] ^= 1
                self.assertEqual(virtual_qcow(4, bad_backup=True), corrupt)
        with self.assertRaises(ValueError):
            virtual_qcow(0, bad_backup=True)

    def test_ufs_el1_records(self):
        test = runpy.run_path(str(DEVICE / "tests/qemu/ufs.py"))
        for case, count in (("read", 16), ("backup", 10), ("length", 1)):
            expected = test["sequence"](case)
            serial = "\n".join(expected)+"\n"
            result = test["check"](serial, case)
            self.assertEqual((result["requests"], result["read_passed"]), (count, case=="read"))
            for wrong in ("read", "backup", "length"):
                if wrong != case:
                    with self.assertRaises(ValueError):
                        test["check"](serial, wrong)
            for bad in (serial.replace("009e", "008a", 1), serial.replace(expected[3], ""),
                        serial + serial, serial.replace("00210000", "00210004", 1)):
                with self.assertRaises(ValueError):
                    test["check"](bad, case)

    def test_ufs_offline_records(self):
        test = runpy.run_path(str(DEVICE / "tests/qemu/ufs.py"))
        cases = {}
        folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="madrid-ufs-records-")))
        for name in ("read", "backup"):
            log = "\n".join(test["sequence"](name))+"\n"
            (folder/(name+".log")).write_bytes(log.encode("ascii"))
            cases[name] = dict(test["check"](log, name), disks=test["disk_hashes"](name))
        report = dict(cases=cases, qemu="QEMU emulator version 11.0.3 (fixture)", source_guest_sha256="a"*64,
                      read_passed=True, hardware_tested=False, boot_passed=False, xnu_executed=False)
        def audit(data):
            (folder/"ufs.json").write_text(json.dumps(data), encoding="utf8")
            return test["audit"](folder)
        self.assertEqual(audit(report), report)
        for key in ("hardware_tested", "boot_passed", "xnu_executed", "read_passed"):
            with self.assertRaises(ValueError):
                audit({**report, key: not report[key]})
        with self.assertRaises(ValueError):
            audit({**report, "cases": {"length": {}}})
        cases["backup"]["disks"] = cases["read"]["disks"]
        with self.assertRaises(ValueError):
            audit(report)
        cases["backup"]["disks"] = test["disk_hashes"]("backup")
        (folder/"backup.log").write_bytes((folder/"read.log").read_bytes())
        with self.assertRaises(ValueError):
            audit(report)

    def test_sparse_lun_descriptor_capacity(self):
        stage = runpy.run_path(str(DEVICE / "tests/qemu/firmware.py"))["sparse_lun_scan"]
        capacity = "UnitDescriptorSize = sizeof (UFS_UNIT_DESC);"
        loop = "  for (Index = 0; Index < 8; Index++) {\n"
        read = "    Status = UfsRwDeviceDesc (Private, TRUE, UfsUnitDesc,"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "MdeModulePkg/Bus/Ufs/UfsPassThruDxe/UfsPassThru.c"
            source.parent.mkdir(parents=True)
            original = "  " + capacity + "\n" + loop + read
            source.write_text(original, encoding="utf8")
            stage(root)
            self.assertEqual(source.read_text("utf8"), loop + "    " + capacity + "\n" + read)
            with self.assertRaises(ValueError):
                stage(root)
            source.write_text(original*2, encoding="utf8")
            with self.assertRaises(ValueError):
                stage(root)

    def test_ufs_probe_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            log = folder / "qemu-ufs.clean.log"
            trace = ["DarwinBoot.efi (config): started", "DarwinBootValidation.efi (config): started",
                     "TGran16 2 [supported]", *verify_efi.milestones("ufs")]
            log.write_text("\n".join(trace), encoding="utf8")
            result = verify_efi.recorded_case(folder, "ufs")
            self.assertEqual(result["logical_units"], [0, 4])
            self.assertEqual(result["scsi"], {"read_capacity16": 2, "read16": 14,
                                               "matched_gpt_bytes": 81920, "matched_pages": 2})
            self.assertEqual(result["root_windows"], ["OS", "SystemOS"])
            self.assertFalse(result["root_filesystem_mounted"])
            self.assertEqual((result["root_sector_bytes"], result["root_page_reads"]), (512, 4))
            self.assertEqual(result["read_page_bytes"] - result["tail_bytes"], 4096)
            self.assertTrue(result["virtual_media"])
            for marker in verify_efi.UFS:
                for bad in ([s for s in trace if s != marker], trace + [marker]):
                    log.write_text("\n".join(bad), encoding="utf8")
                    with self.assertRaises(ValueError):
                        verify_efi.recorded_case(folder, "ufs")

    def test_diskless_handoff_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for name in verify_efi.RAMDISKS:
                path = folder / f"qemu-{name}.clean.log"
                granule = "TGran16 2 [supported]" if name == "chosen64" else "TGran16 0 [NOT supported]"
                trace = ["DarwinBoot.efi (config): started", "DarwinBootValidation.efi (config): started",
                         granule, *verify_efi.milestones(name)]
                trace.insert(4, "MADRID-DXE Mu RELEASE SHA256 " + "ab"*32)
                trace.insert(7, "MADRID-SNAPSHOT 000000009f000000 00006000 C3456789")
                def replay(messages):
                    path.write_text("\n".join(messages), encoding="utf8")
                    return verify_efi.recorded_case(folder, name)
                case = replay(trace)
                self.assertTrue(case["read_only"])
                self.assertEqual(case["block_bytes"] * case["blocks"], 16 << 20)
                self.assertEqual((case["boundary_lba"] + 1) * case["block_bytes"], case["chunk_bytes"])
                self.assertEqual(case["initrd_cell_bits"], int(name[-2:]))
                self.assertLess(0x40000000 + (case["vm_ram_mib"] << 20), 0xa70ff000)
                self.assertTrue(case["live_efi_map"] and case["fdt_reservations"])
                self.assertEqual(case["resolved_dynamic_requests"], 12)
                self.assertEqual(case["driver_sha256"], "ab"*32)
                self.assertEqual(case["pei_placement"], "QEMU fw_cfg")
                self.assertTrue(case["pei_allocation_and_replay"])
                self.assertEqual((case["snapshot_bytes"], case["snapshot_crc32"]), (24576, 0xc3456789))
                self.assertEqual(case["cpu_translation_bytes"], 16384 if name == "chosen64" else None)
                for index in range(3, len(trace)):
                    with self.assertRaises(ValueError):
                        replay(trace[:index] + trace[index+1:])
                other = next(k for k in verify_efi.RAMDISKS if k != name)
                for bad in (trace + [f"MADRID-RAMDISK {other} PASS"], trace + [trace[4]], trace + [trace[7]],
                            trace[:7] + [trace[7].replace("9f000000", "9ffff000")] + trace[8:],
                            trace[:7] + [trace[7].replace("00006000", "00400008")] + trace[8:],
                            trace[:4] + [trace[4][:-1]] + trace[5:],
                            trace[:3] + verify_efi.milestones(other), trace + ["MADRID-RAMDISK FAIL"]):
                    with self.assertRaises(ValueError):
                        replay(bad)

    def test_runtime_signing_pages(self):
        request = {"target": "ios27", "gpu_backend": "native", "page_size": 16384}
        env = {"UNIXNU_PAGE_SIZE": "16384"}
        runtime.validate(request, env)
        for changed in (dict(page_size=4096), dict(gpu_backend="m2v"), dict(skip_setup=True)):
            with self.assertRaises(ValueError):
                runtime.validate(request | changed, env)
        with self.assertRaises(ValueError):
            runtime.validate(request, {"UNIXNU_PAGE_SIZE": "4096"})

    def test_userdata_only_for_exact_reference(self):
        data = [(36, "userdata", 4870151, 257824761)]
        primary, backup = synthetic_gpt(data)
        self.assertEqual(check.compare_gpt(primary, backup, 0),
                         dict(first_lba=4870151, last_lba=257824761, lba_bytes=4096))
        for parts in ([(35, "userdata", 4870151, 257824761)], [(36, "userdata", 4870151, 128000000)],
                      [*data, (37, "overlap", 4870151, 4870152)], [*data, (1, "userdata", 10, 12)]):
            with self.assertRaises(ValueError):
                check.compare_gpt(*synthetic_gpt(parts), 0)
        with self.assertRaises(ValueError):
            check.compare_gpt(primary, synthetic_gpt(data, guid=b"E"*16)[1], 0)
        for index in (8, 4096 + 3):
            bad = primary.copy()
            bad[index] ^= 1
            with self.assertRaises(ValueError):
                check.compare_gpt(bad, backup, 0)

    def test_upstream_root_manifest(self):
        from contextlib import chdir
        from unittest.mock import patch
        from unixnu import userdata
        for objects in ((), ((b"OS.hashes", b"first object"), (b"SystemOS.hashes", b"second object"))):
            with tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                header, disks = root_fixture(objects)
                windows = verify_outputs.OS["userdata"]["windows"]
                self.assertEqual([w["name"] for w in windows], ["OS", "SystemOS"])
                names = {w["component"]: data for w, data in zip(windows, disks, strict=True)}
                # Exercise only the pinned formatter. Supply tiny in-memory inputs
                # and a 6 MiB synthetic partition unrelated to any device geometry.
                device = dict(first_lba=128, last_lba=1663, lba_bytes=4096, windows=windows)
                args = SimpleNamespace(object=[])
                for name, data in objects:
                    filename = name.decode("ascii")
                    (work/filename).write_bytes(data)
                    args.object.append(filename+"="+filename)
                ctx = SimpleNamespace(work=work, board={"userdata": device}, args=args)
                source = SimpleNamespace(member=names.__getitem__, disk_image=lambda k: Path(k), remote=False)
                def blocks(path, n):
                    self.assertEqual(len(names[path.name]), n)
                    yield names[path.name]
                with chdir(work), patch.multiple(userdata, Ipsw=lambda _: source, log=lambda _: None,
                                                tool=lambda *_: None, image_size=lambda p: len(names[p.name]),
                                                disk_blocks=blocks):
                    userdata.build(ctx)
                _, image, report = userdata.paths(ctx)
                meta = json.loads(report.read_bytes())
                self.assertEqual(meta["image_bytes"], image.stat().st_size)
                self.assertEqual(meta["manifest_sha256"], sha256(header).hexdigest())
                with image.open("rb") as stream:
                    self.assertEqual(stream.read(4096), header)
                    for i, payload in enumerate(disks, 1):
                        stream.seek(i << 20)
                        self.assertEqual(stream.read(len(payload)), payload)

    def test_readonly_storage_media(self):
        disks = synthetic_luns()
        media = {}
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for lun, (last, a, b) in disks.items():
                (folder / f"lun{lun}-primary.bin").write_bytes(a)
                (folder / f"lun{lun}-backup.bin").write_bytes(b)
                media[f"lun{lun}"] = dict(block_bytes=4096, last_block=last)
                parts = regions(lun, last, a, b)
                self.assertEqual(parts[1][0], 1)
                self.assertEqual(parts[-1][0], last-4)
                self.assertLess(sum(len(d) for _, d in parts), 1 << 20)
            result = check.storage(folder, media)
            self.assertTrue(result["media_checked"] and result["gpt_checked"])
            self.assertFalse(result["hardware_tested"] or check.storage(folder)["media_checked"])
            first, last = result["lun0"]["first_lba"], result["lun0"]["last_lba"]
            self.assertEqual((first % 4, (last-first+1) % 4), (3, 3))
            for key in media:
                for field, value in (("block_bytes", 512), ("last_block", 1),
                                     ("last_block", float(media[key]["last_block"]))):
                    bad = {**media, key: {**media[key], field: value}}
                    with self.assertRaisesRegex(ValueError, "inconsistent media"):
                        check.storage(folder, bad)
            for bad in ([], {}, {"lun0": media["lun0"]}, {**media, "lun1": {}}):
                with self.assertRaises(ValueError):
                    check.storage(folder, bad)
            a, b = synthetic_gpt([(36, "userdata", 4870151, 257824761)], guid=b"MadridVirtDisk04")
            (folder / "lun0-primary.bin").write_bytes(a)
            (folder / "lun0-backup.bin").write_bytes(b)
            with self.assertRaisesRegex(ValueError, "duplicate disk GUID"):
                check.storage(folder, media)

    def test_file_extents(self):
        block, flags = 4096, extents.ENCRYPTED | extents.ENCODED | extents.MERGED
        # The second and third pieces touch on disk, so they become one row.
        data = {"file": "/data/root.img", "size": 7*block, "extents": [
            [0, 900*block, block, flags], [block, 512*block, 2*block, flags], [3*block, 514*block, 3*block, flags],
            [6*block, 2*block, block, flags | extents.LAST]]}
        rows = [(0, 900, 1), (1, 512, 5), (6, 2, 1)]
        self.assertEqual(extents.listing(data), (7, rows))
        table = extents.pack(7, rows)
        self.assertEqual((len(table), extents.unpack(table)), (32 + 3*12, (7, rows)))
        self.assertEqual(extents.span(), 252954611)

        def changed(index, column, value):
            items = [list(r) for r in data["extents"]]
            items[index][column] = value
            return {**data, "extents": items}
        for bad in ([], {}, {**data, "size": 7*block+1}, {**data, "size": 8*block}, {**data, "size": True},
                    {**data, "size": 0}, {**data, "extents": []}, {**data, "extents": data["extents"][1:]},
                    {**data, "extents": data["extents"] + [[7*block, 40*block, block, 0]]},
                    changed(0, 0, block), changed(0, 1, 900*block+512), changed(0, 1, -block),
                    changed(0, 1, 513*block), changed(0, 2, 0), changed(0, 2, float(block)), changed(0, 1, 0),
                    changed(3, 1, block), changed(3, 1, extents.span()*block),
                    # Encoded without encryption, delayed, inline, unwritten and shared.
                    *(changed(0, 3, x) for x in (extents.ENCODED, 0x4, 0x200, 0x800, 0x2000))):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                extents.listing(bad)
        for at in range(len(table)):
            bad = bytearray(table)
            bad[at] ^= 1
            with self.assertRaises(ValueError):
                extents.unpack(bytes(bad))
        with tempfile.TemporaryDirectory() as tmp:
            source, output = Path(tmp) / "extents.json", Path(tmp) / "root.extents"
            source.write_text(json.dumps(data), encoding="utf8")
            command = [sys.executable, DEVICE / "tools/extents.py", source, "--output", output]
            text = subprocess.check_output(command, text=True)
            self.assertIn("28672 bytes in 3 extents of 1 to 5 blocks", text)
            self.assertEqual(output.read_bytes(), table)
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
            self.assertEqual(output.read_bytes(), table)

    def test_slot_pairs(self):
        rows, offset = [], 6
        for name, mib in (("boot", 96), ("init_boot", 8), ("vendor_boot", 128)):
            for side in "ab":
                length = mib * 256
                rows.append((len(rows)+1, name+"_"+side, offset, offset+length-1))
                offset += length
        self.assertEqual(len(check.compare_gpt(*synthetic_gpt(rows), 4)), 6)
        with self.assertRaises(ValueError):
            check.compare_gpt(*synthetic_gpt(rows[:-1]), 4)
        rows[-1] = (*rows[-1][:3], offset - 2)
        with self.assertRaises(ValueError):
            check.compare_gpt(*synthetic_gpt(rows), 4)

    def test_uefi_chunks(self):
        unit = 1 << 20
        size = unit + 512
        # Deliberately opaque payloads. This unit test exercises the envelope only.
        encoded = bytearray(struct.pack("<8sQII4I", b"UNXNFAT1", size, unit, 2, 40, 10, 56, 11))
        for raw, data in [(unit, b"xy"), (512, b"abc")]:
            encoded.extend(struct.pack("<II", len(data), raw) + data)
            encoded.extend(bytes(-len(encoded) % 8))
        self.assertEqual(check.chunk_table(encoded, size), 2)
        for pos in (0, 8, 16, 20, 24, 28, 32, 36, 40, 44, 50, 56, 60, 70):
            changed = bytearray(encoded)
            changed[pos] ^= 1
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                check.chunk_table(changed, size)
        for truncated in (encoded + bytes(8), encoded[:21], encoded[:28], encoded[:33],
                          encoded[:41], encoded[:59], encoded[:-1]):
            with self.assertRaises(ValueError):
                check.chunk_table(truncated, size)
        with self.assertRaises(ValueError):
            check.chunk_table(encoded, size - 512)

    def test_v4_transport_readback(self):
        from test_volume import transport
        # Opaque bytes exercise the Android and chunk boundaries only.
        encoded = struct.pack("<8sQIIIIII", b"UNXNFAT1", 512, 1 << 20, 1, 32, 11, 3, 512) + b"abc" + bytes(5)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            tree = compile_tree(DEVICE / "dts/madrid.dts", SOC, work / "madrid.dtb")
            item = transport(work, encoded, tree, 512)
            self.assertEqual(item["dtb_sha256"], sha256(tree).hexdigest())
            self.assertFalse(item["executable"] or item["firmware_included"])
        # This non-executable buffer models section sizes and a firmware
        # containing a second copy of the literal transport magic.
        prefix = bytearray(128)
        prefix[56:60] = b"ARM\x64"
        prefix[80:88] = b"UNXNFAT1"
        struct.pack_into("<Q", prefix, 16, len(prefix)+4096)
        span = bytes(prefix) + encoded + bytes(4096-len(encoded))
        kernel = gzip.compress(span, mtime=0) + tree
        header = bytearray(4096)
        struct.pack_into("<8s4I", header, 0, b"ANDROID!", len(kernel), 0, 0, 1584)
        struct.pack_into("<I", header, 40, 4)
        struct.pack_into("<I", header, 1580, 31)
        raw = bytes(header) + kernel + bytes(-len(kernel) % 4096) + b"x"*31 + bytes(4096-31) + b"tail"
        meta = {"payload_bytes": 512}
        build = dict(header_version=4, ramdisk_bytes=0, ramdisk_encoding="uefi-chunks", shim_bytes=64,
                     selected_fd_sha256=sha256(prefix[64:]).hexdigest(), ramdisk_decoded_bytes=512,
                     kernel_sha256=sha256(kernel).hexdigest(), dtb_sha256=sha256(tree).hexdigest(),
                     image_sha256=sha256(raw).hexdigest(), image_bytes=len(raw))
        layout, packed = check.inspect_boot(raw, meta, build)
        self.assertEqual(packed, encoded)
        self.assertEqual(layout["included_trailer_bytes"], 4)
        self.assertEqual(layout["signature_bytes"], 31)
        self.assertTrue(layout["boot_report_checked"])
        self.assertFalse(layout["fat_digest_checked"])
        for unsafe in (b"UNXNRDK1", struct.pack("<Q", 0xa70ff000)):
            other = gzip.compress(span[:64] + unsafe + span[72:], mtime=0) + tree
            changed = bytearray(header)
            struct.pack_into("<I", changed, 8, len(other))
            with self.assertRaisesRegex(ValueError, "ADSP/SLPI"):
                check.inspect_boot(bytes(changed) + other + bytes(-len(other) % 4096) + bytes(4096), meta)
        for key in build:
            with self.subTest(key=key), self.assertRaises(ValueError):
                check.inspect_boot(raw, meta, {**build, key: 1})
        for pos in (24, 45, 1584, 4096, 4100+12, 4096+len(kernel)-len(tree), len(raw)-5):
            bad = bytearray(raw)
            bad[pos] ^= 1
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                check.inspect_boot(bad, meta)
        for payload in (span[:-1], span[:-1]+b"x", span + bytes(4096), span.replace(encoded, bytes(len(encoded)))):
            with self.assertRaises(ValueError):
                check.embedded(payload, 512)
        # Two apparently end-aligned tables inside one file must never be chosen by position alone.
        second = span[128:]
        wide = bytearray(second + second)
        struct.pack_into("<I", wide, 28, 4096+11)
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            check.embedded(wide, 512)
        with self.assertRaises(ValueError):
            check.unpack(kernel + tree)
        with self.assertRaises(ValueError):
            check.inspect_boot(raw, {"payload_bytes": 1024})

    def test_padded_v4_size(self):
        header = bytearray(4096)
        struct.pack_into("<8s4I", header, 0, b"ANDROID!", 4097, 0, 0, 1584)
        struct.pack_into("<I", header, 40, 4)
        self.assertEqual(check.android_v4(header, 12288), 12288)
        struct.pack_into("<I", header, 1580, 10)
        with self.assertRaises(ValueError):
            check.android_v4(header, 12288)
        self.assertEqual(check.android_v4(header, 16384), 16384)
        self.assertEqual(check.budget(100597760, 65536), 0)
        for n, tail in [(100597761, 0), (100597760, 65537), (0, 0), (1, -1)]:
            with self.assertRaises(ValueError):
                check.budget(n, tail)

    def test_encoded_command(self):
        self.assertEqual(check.command_size(" ".join(check.BOARD["payload"]["kernel_args"])), 2)
        self.assertEqual(check.command_size("a"*999), 999)
        for text in ("a"*1000, "-v\x00bad", "测试"):
            with self.assertRaises(ValueError):
                check.command_size(text)

    def test_stock_partition_sizes(self):
        meta = json.loads((DEVICE / "evidence/stock.json").read_bytes())
        self.assertEqual(len(meta["bases"]), 4)
        for part in ("boot", "init_boot", "vendor_boot"):
            self.assertEqual(meta["partitions"][part]["size"], check.LAYOUT["slots"][part])
            self.assertEqual(len(bytes.fromhex(meta["partitions"][part]["sha256"])), 32)

    def test_full_ota_reconstruction(self):
        data = b"v" * 32
        digest = sha256(data).digest()
        operation = b"\x08\x00\x18\x20\x32\x04\x08\x00\x10\x01\x42\x20" + digest
        part = {7: [b"\x08\x20\x12\x20" + digest], 8: [operation]}
        def read():
            return stock.reconstruct(BytesIO(data), 0, 32, part, "boot", 32)
        self.assertEqual(read(), data)
        part[8].append(operation)
        with self.assertRaisesRegex(ValueError, "extent"):
            read()
        part[8] = [operation[:-1]+bytes([operation[-1] ^ 1])]
        with self.assertRaisesRegex(ValueError, "digest"):
            read()

    def test_invalid_metadata(self):
        for blob in (b"\x80", b"\x00", b"\x0a\x02a", b"\x08"+b"\x80"*9+b"\x02"):
            with self.assertRaises(ValueError):
                stock.fields(blob)
        with self.assertRaises(ValueError):
            stock.fdt(b"\xd0\r\xfe\xed")

    def test_sparse_operation_ranges(self):
        # Two zero-fill extents in reverse order. Split a read across their boundary.
        info = b"\x08\x80\x40\x12\x20" + sha256(bytes(8192)).digest()
        zero = b"\x08\x06\x32\x04\x08"
        ops = [zero + bytes([start, 0x10, 1]) for start in (1, 0)]
        part = firmware.Partition(BytesIO(), {7: [info], 8: ops}, 0, 0)
        self.assertEqual(part.read(4091, 15), bytes(15))
        with self.assertRaises(ValueError):
            part.read(8191, 2)
        with self.assertRaises(ValueError):
            firmware.Partition(BytesIO(), {7: [info], 8: ops[:1]*2}, 0, 0)

    def test_ambiguous_fat_entry(self):
        row = bytearray(32)
        row[:11] = b"MODEM   MDT"
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            firmware.Fat16.entries(row + row)


if __name__ == "__main__":
    unittest.main()

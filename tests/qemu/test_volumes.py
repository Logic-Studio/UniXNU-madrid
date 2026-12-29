"""Hermetic checks for the APFS observer and disk overlays. Does not start QEMU or need Apple files."""
from hashlib import sha256, sha384
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import uuid

import native
import peripherals
import boot_events
import block_events
import cow_media
import dodge_media
import fvboot
import init_trace
import ipsw_media
import launch_media
import media_audit
import root_review
import ufs_media
import v57ap
import virtio_link
import virtio_relink
import virtio_read
import volumes


def checksummed(raw):
    mod = (1 << 32)-1
    data = struct.unpack_from("<1022I", raw, 8)
    a = sum(data) % mod
    b = sum((len(data)-i)*v for i, v in enumerate(data)) % mod
    struct.pack_into("<II", raw, 0, mod-(a+b)%mod, b or mod)
    return raw


class QueueMonitor:
    def __init__(self):
        self.rows = [{"device": d, "inserted": {"drv": "raw", "ro": True, "image": {"virtual-size": size}}}
                     for d, size in (("v57os", 4096), ("v57systemos", 8192))]
        self.stats = [{"device": r["device"], "stats": dict(rd_bytes=512, rd_operations=1, wr_bytes=0,
                                                            wr_operations=0)} for r in self.rows]

    def command(self, name):
        return {"query-block": self.rows, "query-blockstats": self.stats}[name]


class MediaTests(unittest.TestCase):
    def test_direct_and_lun_io_fields(self):
        class Kernel:
            def __init__(self, whole):
                names = [*v57ap.INTERFACES, *v57ap.COUNTERS, *v57ap.DRIVER, *sorted(virtio_link.IO_SYMBOLS)]
                if whole:
                    names.extend((v57ap.LUN_STAGE, v57ap.SYSTEMOS_STAGE))
                self.slots = {i*8: [name] for i, name in enumerate(names, start=1)}

            def symbols(self):
                return self.slots

            def section(self, pc):
                name, = self.slots[pc & ~7]
                if name in (*v57ap.INTERFACES, "_kernel_task", "_PAGE_SHIFT_CONST"):
                    return dict(segment="__DATA_CONST", name="__const")
                return dict(segment="__DATA", name="__common")

        for whole in (False, True):
            image = Kernel(whole)
            fields = v57ap.snapshot_fields(image, virtio=True, luns=whole)
            self.assertEqual({k for k in fields if k.startswith("_madrid_qemu_io_")}, virtio_link.IO_SYMBOLS)
            self.assertEqual(v57ap.LUN_STAGE in fields, whole)
            self.assertEqual(v57ap.SYSTEMOS_STAGE in fields, whole)
            with self.assertRaises(ValueError):
                v57ap.snapshot_fields(image, virtio=True, luns=not whole)
            del image.slots[fields["_madrid_qemu_io_received"][0]]
            with self.assertRaisesRegex(ValueError, "peripheral counters"):
                v57ap.snapshot_fields(image, virtio=True, luns=whole)

    def test_dodge_modes(self):
        from types import SimpleNamespace
        flags = dict(armvirt=True, virtio_kernel=True, os_image=True, systemos_image=True,
                     dodge_seed=True, dodge_store=True, virtual_luns=False, read_only=False)
        self.assertTrue(dodge_media.selected(SimpleNamespace(**flags)))
        self.assertFalse(dodge_media.selected(SimpleNamespace()))
        self.assertTrue(dodge_media.selected(SimpleNamespace(**flags, dodge_system_overlays=True)))
        with self.assertRaisesRegex(ValueError, "Data pair"):
            dodge_media.selected(SimpleNamespace(dodge_system_overlays=True))
        for key, value in flags.items():
            with self.subTest(flag=key), self.assertRaises(ValueError):
                dodge_media.selected(SimpleNamespace(**{**flags, key: not value}))

    def test_data_disk_graph(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, monitor = Path(tmp), QueueMonitor()
            devices = object.__new__(dodge_media.Disks)
            devices.system = None
            devices.files = [root/"os", root/"systemos"]
            devices.work, firmware = root/"data", root/"firmware"
            devices.originals = {"v57os": {}, "v57systemos": {}}
            devices.records = dict(devices.originals, v57data={})
            monitor.rows.clear()
            nodes = []
            for name, path in zip(("v57os", "v57systemos", "pflash0", "v57data"),
                                  (*devices.files, firmware, devices.work), strict=True):
                path.write_bytes(bytes(4096))
                node = dict(file=str(path), ro=name != "v57data")
                nodes.append(node)
                monitor.rows.append(dict(device=name, inserted=dict(node, drv="raw", image={"virtual-size": 4096},
                                         cache={"writeback": False, "no-flush": False})))
            monitor.stats.append(dict(device="v57data", stats=dict(rd_bytes=512, rd_operations=1,
                                                                  wr_bytes=4096, wr_operations=1)))
            call = monitor.command
            monitor.command = lambda n: nodes if n == "query-named-block-nodes" else call(n)
            def inspect():
                return devices.inspect(monitor, firmware=firmware, variables=None)

            self.assertEqual(inspect()["v57data"]["wr_bytes"], 4096)
            self.assertEqual(sum("readonly=off" in value for value in devices.drives()), 1)
            data = monitor.rows[-1]["inserted"]
            for target, field, bad in ((data, "ro", True), (data["cache"], "no-flush", True),
                                       (data, "file", str(firmware)), (nodes[0], "ro", False),
                                       (monitor.stats[1]["stats"], "wr_operations", 1),
                                       (monitor.rows[0]["inserted"], "ro", False)):
                old = target[field]
                target[field] = bad
                with self.subTest(field=field), self.assertRaises(ValueError):
                    inspect()
                target[field] = old

    @staticmethod
    def writable_pair(folder, monitor):
        disks = object.__new__(cow_media.Disks)
        disks.sizes = {"v57os": 4096, "v57systemos": 8192}
        disks.files = [folder/(key+".dmg") for key in disks.sizes]
        disks.top = {key: folder/(key+".qcow2") for key in disks.sizes}
        disks.sources = {k: ("raw", f) for k, f in zip(disks.sizes, disks.files, strict=True)}
        nodes = []
        for row in monitor.rows:
            key = row["device"]
            src, top = disks.sources[key][1], disks.top[key]
            src.touch()
            top.touch()
            nodes.extend([dict(file=str(src), drv="file", ro=True), dict(file=str(top), drv="file", ro=False)])
            disk = row["inserted"]
            disk.update(file=str(top), backing_file=str(src), drv="qcow2", ro=False,
                        cache={"writeback": False, "no-flush": False})
            disk["image"]["backing-image"] = {"format": "raw", "virtual-size": disks.sizes[key]}
        call = monitor.command
        monitor.command = lambda n: nodes if n == "query-named-block-nodes" else call(n)
        monitor.stats[0]["stats"].update(wr_bytes=512, wr_operations=1)
        return disks, nodes

    def test_dodge_writable_pair(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, monitor = Path(tmp), QueueMonitor()
            devices = object.__new__(dodge_media.Disks)
            devices.system, nodes = self.writable_pair(root, monitor)
            devices.files, devices.originals = devices.system.files, devices.system.sizes
            devices.work, firmware = root/"data.apfs", root/"firmware"
            devices.records = dict(devices.originals, v57data=4096)
            for key, path in (("v57data", devices.work), ("pflash0", firmware)):
                path.write_bytes(bytes(4096))
                node = dict(file=str(path), drv="file", ro=key == "pflash0")
                nodes.append(node)
                medium = dict(node, drv="raw", image={"virtual-size": 4096},
                              cache={"writeback": False, "no-flush": False})
                monitor.rows.append(dict(device=key, inserted=medium))
            monitor.stats.append(dict(device="v57data", stats=dict(rd_bytes=0, rd_operations=0,
                                                                  wr_bytes=4096, wr_operations=1)))
            def inspect():
                return devices.inspect(monitor, firmware=firmware, variables=None)

            self.assertEqual(sum("readonly=off" in arg for arg in devices.drives()), 3)
            self.assertEqual(sum("format=qcow2" in arg for arg in devices.drives()), 2)
            rows = inspect()
            self.assertEqual(rows["v57os"]["wr_bytes"], 512)
            self.assertEqual(rows["v57data"]["wr_bytes"], 4096)
            os_view, data = monitor.rows[0]["inserted"], monitor.rows[-2]["inserted"]
            for target, field, bad in ((nodes[0], "ro", False), (nodes[-1], "ro", False),
                                       (os_view, "backing_file", str(devices.work)),
                                       (os_view["cache"], "no-flush", True), (data, "file", str(devices.files[0]))):
                old = target[field]
                target[field] = bad
                with self.subTest(field=field), self.assertRaises(ValueError):
                    inspect()
                target[field] = old

    def test_writable_graph(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder, monitor = Path(tmp), QueueMonitor()
            disks, nodes = self.writable_pair(folder, monitor)
            self.assertEqual(disks.inspect(monitor)["v57os"]["wr_bytes"], 512)
            with self.assertRaises(ValueError):
                volumes.statistics(monitor, disks.sizes)
            first = monitor.rows[0]["inserted"]
            for target, field, bad in ((first, "ro", True), (first["cache"], "no-flush", True),
                                       (first["cache"], "writeback", True), (nodes[0], "ro", False),
                                       (first, "backing_file", str(disks.files[1])),
                                       (first["image"]["backing-image"], "format", "qcow2")):
                old = target[field]
                target[field] = bad
                with self.assertRaises(ValueError):
                    disks.inspect(monitor)
                target[field] = old
            other = folder/"other"
            other.touch()
            nodes.append(dict(file=str(other), drv="file", ro=False))
            with self.assertRaises(ValueError):
                disks.inspect(monitor)

    def test_block_reads(self):
        records = {k: {"bytes": 65536, "superblocks": [8192]} for k in ("v57os", "v57systemos")}
        def stats(n, sectors):
            return dict(rd_operations=n, rd_bytes=sectors*512, wr_operations=0, wr_bytes=0)

        def read(unit, sector, count):
            return f"virtio_blk_handle_read vdev 0x1234{unit} req 0000abcd sector {sector} nsectors {count}\n"

        entry = "Trace 0: 0xd00d [100/00000000ffff0000/00/00]\n"
        collect = block_events.collect
        counts = {"v57os": stats(2, 16), "v57systemos": stats(1, 8)}
        trace = read(3, 1, 1) + read(2, 0, 8) + read(1, 0, 8) + entry + read(1, 16, 8)
        report = collect(trace, records, counts, entry=0xffff0000, esp=True)
        self.assertEqual(report["queues"]["v57os"]["firmware"], {"requests": 1, "bytes": 4096})
        self.assertEqual(report["guest_apfs"]["v57os"],
                         {"requests": 1, "container_superblock": False, "volume_superblocks": 1})
        self.assertEqual(report["guest_apfs"]["v57systemos"]["requests"], 0)
        self.assertNotIn("1234", str(report))
        self.assertNotIn("abcd", str(report))
        for bad in (trace.replace(entry, ""), trace.replace("vdev", "invalid"), trace.replace("sector 16", "sector 127"),
                    trace + read(1, 0, 1), trace + read(4, 1, 1)):
            self.assertIsNone(collect(bad, records, counts, entry=0xffff0000, esp=True))
        identical = dict.fromkeys(records, stats(1, 8))
        self.assertIsNone(collect(read(1, 16, 8)+read(2, 0, 8), records, identical, entry=None))
        same = collect(read(1, 0, 8)+read(2, 0, 8), records, identical, entry=None)
        self.assertTrue(all(r["container_superblock"] for r in same["guest_apfs"].values()))
        identical["v57os"] = dict(stats(1, 8), wr_operations=1)
        self.assertIsNone(collect(read(1, 0, 8)+read(2, 0, 8), records, identical, entry=None))
        identical["v57os"]["wr_bytes"] = 4096
        writes = read(1, 16, 8).replace("handle_read", "handle_write")
        result = collect(read(1, 0, 8)+read(2, 0, 8)+writes, records, identical, entry=None)
        self.assertEqual(result["guest_apfs"]["v57os"]["write_bytes"], 4096)
        self.assertNotIn("write_bytes", result["guest_apfs"]["v57systemos"])
        self.assertIsNone(collect(trace+writes, records, counts, entry=0xffff0000, esp=True))

    def test_data_disk_io(self):
        records = {k: {"bytes": 65536, "superblocks": [8192]} for k in ("v57os", "v57systemos", "v57data")}
        single = dict(rd_operations=1, rd_bytes=4096, wr_operations=0, wr_bytes=0)
        counts = {"v57os": single, "v57systemos": dict(single, rd_operations=2, rd_bytes=8192),
                  "v57data": dict(single, wr_operations=2, wr_bytes=8192)}

        def event(unit, sector, op="read"):
            return f"virtio_blk_handle_{op} vdev 0x{unit} req abcd sector {sector} nsectors 8\n"

        entry = "Trace 0: 0xd00d [100/00000000ffff0000/00/00]\n"
        reads = event(3, 16) + event(2, 0) + event(1, 0) + event(2, 16)
        trace = event(3, 8, "write") + entry + reads + event(3, 24, "write")
        collect = block_events.collect
        result = collect(trace, records, counts, entry=0xffff0000)
        self.assertEqual(result["queues"]["v57data"]["firmware"],
                         dict(requests=0, bytes=0, write_requests=1, write_bytes=4096))
        self.assertEqual(result["queues"]["v57data"]["guest"],
                         dict(requests=1, bytes=4096, write_requests=1, write_bytes=4096))
        self.assertEqual(result["guest_apfs"]["v57data"],
                         dict(requests=1, container_superblock=False, volume_superblocks=1,
                              write_requests=1, write_bytes=4096))
        self.assertTrue(result["guest_apfs"]["v57os"]["container_superblock"])
        self.assertNotIn("write_bytes", result["guest_apfs"]["v57os"])
        self.assertNotIn("write_bytes", result["guest_apfs"]["v57systemos"])
        # With equal read totals and no writes, OS and Data cannot be distinguished.
        self.assertIsNone(collect(reads, records, dict(counts, v57data=single), entry=None))
        for bad in (trace.replace("sector 24", "sector 127"), trace.replace(event(3, 24, "write"), ""),
                    trace + event(4, 0)):
            self.assertIsNone(collect(bad, records, counts, entry=0xffff0000))
        self.assertIsNone(collect(trace, records, counts, entry=0xffff0000, esp=True))
        self.assertIsNone(collect(trace, records, counts, entry=0xffff0000,
                                   capacities={k: v["bytes"] for k, v in records.items()}))
        records["unknown"] = records.pop("v57data")
        counts["unknown"] = counts.pop("v57data")
        self.assertIsNone(collect(trace, records, counts, entry=0xffff0000))

    def test_root_io(self):
        points = {4: "_vfs_mountroot", 8: "bsd_init.mountroot_return",
                  12: "_VNOP_IOCTL", 16: "bsd_init.rootauth_return"}

        def trace(pc, lr=16):
            return (f"Trace 0: 0xd00d [100/{pc:016x}/00/00]\n"
                    f"PC={pc:x} X01=0000000080046833 X30={lr:x}\n")

        read = "virtio_blk_handle_read vdev 0x1 req 0x2 sector 0 nsectors 8\n"
        log = (read + trace(4) + read + trace(12, 20) + trace(8) + read.replace("read", "write") +
               trace(12) + trace(16) + read)
        count = block_events.root_io
        self.assertEqual(count(log, points, True), {"mountroot": {"read": 1, "write": 0},
                                                   "after_mount": {"read": 0, "write": 1},
                                                   "rootauth": {"read": 0, "write": 0}})
        self.assertIsNone(count(log, points, False))
        for bad in (log.replace("80046833", "80046832"), log+log, log.replace(trace(16), "")):
            self.assertIsNone(count(bad, points, True))

    def test_lun_reads(self):
        records = {k: {"bytes": 65536, "superblocks": [8192]} for k in ("v57os", "v57systemos")}
        base = ufs_media.FIRST * ufs_media.SECTOR + ufs_media.MIB
        capacity = {"d0": base+2*65536, "d4": 8192}
        counts = {"d0": dict(rd_operations=2, rd_bytes=8192, wr_bytes=0, wr_operations=0),
                  "d4": dict(rd_operations=1, rd_bytes=4096, wr_bytes=0, wr_operations=0)}
        trace = "".join(f"virtio_blk_handle_read vdev {unit} req abcd sector {offset//512} nsectors 8\n"
                        for unit, offset in ((2, 0), (1, base), (1, base+65536+8192)))
        tracked = media_audit.trace_inputs(records, {name: dict(checkpoint_block=2) for name in records})
        report = block_events.collect(trace, tracked, counts, entry=None, capacities=capacity)
        self.assertFalse(report["guest_apfs"]["v57os"]["original_metadata_reads"]["checkpoint"])
        self.assertTrue(report["guest_apfs"]["v57systemos"]["original_metadata_reads"]["checkpoint"])
        self.assertTrue(report["guest_apfs"]["v57os"]["container_superblock"])
        self.assertFalse(report["guest_apfs"]["v57systemos"]["container_superblock"])
        self.assertEqual(report["guest_apfs"]["v57systemos"]["volume_superblocks"], 1)
        self.assertIsNone(block_events.collect(trace, dict(records, v57data=records["v57os"]), counts,
                                               entry=None, capacities=capacity))

    def test_launch_libraries(self):
        # One executable mapping with aliases, a cycle and an unindexed weak import.
        header = bytearray(1024)
        header[:16] = b"dyld_v1  arm64e\0"
        struct.pack_into("<II", header, 16, 0x230, 1)
        struct.pack_into("<Q", header, 0x230, 0x1000)
        struct.pack_into("<II", header, 0x188, 0x300, 1)
        struct.pack_into("<16sQ32s", header, 0x300, b"A"*16, 0x1000, b".01")
        code = bytearray(4096)
        code[:16], code[88:104] = header[:16], b"A"*16
        struct.pack_into("<II", code, 16, 0x230, 1)
        struct.pack_into("<QQQII", code, 0x230, 0x2000, len(code), 0, 5, 5)
        index = {"/A": 0x2400, "/B": 0x2800, "/alias": 0x2800}

        def library(name, links):
            va = index[name]
            start = va-0x2000
            commands = struct.pack("<II16sQQQQ16x", 0x19, 72, b"__TEXT", va, 512, start, 512)
            commands += struct.pack("<II16s", 0x1b, 24, name.encode())
            for op, path in [(0xd, name), *links]:
                commands += struct.pack("<III12x8s", op, 32, 24, path.encode())
            struct.pack_into("<6I", code, start, 0xfeedfacf, 0x100000c, 0x80000002, 6, 3+len(links), len(commands))
            code[start+32:start+32+len(commands)] = commands

        library("/A", [(0xc, "/alias"), (0x80000018, "/weak")])
        library("/B", [(0x8000001f, "/A")])
        opened = []

        def read(path):
            opened.append(path)
            return bytes(code)

        def walk():
            return launch_media.library_graph(bytes(header), index, {"/A": "required"}, read)

        report = walk()
        self.assertEqual(opened, [launch_media.CACHE+".01"])
        self.assertEqual(set(report["images"]), {"/A", "/B"})
        self.assertEqual(report["commands"], dict(required=2, weak=1, reexport=1))
        self.assertEqual(report["unindexed"], [dict(parent="/A", name="/weak", link="weak")])
        for offset in (88, 0x230+28, 0x400, 0x800+32+40):
            code[offset] ^= 4
            with self.assertRaises(ValueError):
                walk()
            code[offset] ^= 4
        header[0x300+24] = ord("/")
        with self.assertRaises(ValueError):
            walk()

    def test_init_trace(self):
        # The DEVELOPMENT path may report ENOENT before the release path succeeds.
        class Text:
            def section(self, pc):
                if 0x2000 <= pc < 0x2100:
                    return dict(segment="__TEXT", name="__cstring", va=0x2000, size=0x100)

            def read(self, pc, count):
                return (init_trace.PATHS[pc == 0x2040].encode("ascii") + b"\0")[:count]

        watch = {4: "init.lookup_return", 8: "_load_init_program", 12: init_trace.CALL,
                 16: "init.path_return", 20: "init.path_return", 24: "init.loader_return"}

        def call(pc, x0, x2=0, lr=0):
            return f"Trace 0: a [0/{pc:x}/0/0]\nPC={pc:x} X00={x0:x} X02={x2:x} X30={lr:x}\n"

        prefix = call(4, 7) + call(8, 7) + call(12, 7, 0x2040, 16) + call(16, 2)
        entry = call(12, 7, 0x2000, 20)
        tail = call(20, 0) + call(24, 0) + "Exception return from AArch64 EL1 to AArch64 EL0 PC 0x12\n"
        svc = "Taking exception 2 [SVC] on CPU 0\n...from EL0 to EL1\n...with ESR 0x15/0x56000080\n"
        # exec can replace the original process. The saved PID 1 result must match the caller.
        def read(fragment):
            return init_trace.observe(Text(), fragment, watch, 99)

        result = read(prefix + entry + tail + svc)
        self.assertTrue(result["release_exec"] and result["entered_el0"] and result["el0_svc"])
        self.assertEqual([row["errno"] for row in result["attempts"]], [2, 0])
        self.assertFalse(read(svc + prefix + entry + tail)["el0_svc"])
        self.assertFalse(read(prefix + call(12, 6, 0x2000, 20) + tail)["release_exec"])
        self.assertFalse(read(prefix + call(12, 7, 0x2000, 16) + tail)["release_exec"])
        self.assertFalse(read(prefix + call(12, 7, 0, 20) + tail)["release_exec"])
        self.assertFalse(read(prefix + entry + call(20, 80) + tail)["release_exec"])

    def test_storage_link_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()/"inputs"
            base.mkdir()
            donor = base/"donor"
            donor.write_bytes(b"fixture")
            for name in (*virtio_relink.AUXILIARY, "madrid.development.macho"):
                (base/name).touch()
            proof = {"development": {"sha256": "test"}}
            reference = {"sha256": "reference"}
            digest = sha256(b"fixture").hexdigest()

            def build(command, *, check):
                self.assertTrue(check)
                folder = Path(command[4])
                folder.mkdir()
                (folder/"kernel.macho").write_bytes(b"fixture")
                (folder/"prelink.json").write_text('{"sha256":"' + digest + '"}')
                (folder/"frameworks.json").write_text("{}")

            with (patch.object(virtio_relink, "identity", return_value=(proof, reference)),
                  patch.object(virtio_relink, "mapping"),
                  patch.dict(virtio_relink.SPEC, kernelcache_sha256=digest),
                  patch.object(virtio_relink.subprocess, "run", side_effect=build) as launch):
                for times, opts in ((1, {}), (2, {"repeat": True})):
                    launch.reset_mock()
                    target = base.parent/("linked-" + str(times))
                    virtio_relink.link(base, base, donor, target, **opts)
                    self.assertEqual(launch.call_count, times)
                    record = virtio_relink.report(target, "qemu-relink")
                    self.assertIs(record["repeated"], times == 2)

    def test_lun_parent(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent, variant = Path(tmp)/"device", Path(tmp)/"virtual"
            for folder in (parent, variant):
                folder.mkdir()
                (folder/"MadridRootDevice.o").write_bytes(b"root")
                (folder/"root-device.json").write_bytes(b"report")
                (folder/"madrid.release.noctf").write_bytes(b"reference")
            (variant/virtio_link.QEMU_ROOT).write_bytes(b"overlay")
            proof = {"root_object_sha256": sha256(b"root").hexdigest(),
                     "overlay_object_sha256": sha256(b"overlay").hexdigest()}
            reference = {"sha256": sha256(b"reference").hexdigest()}
            with patch.object(virtio_relink, "identity", return_value=(proof, reference)) as identity:
                self.assertEqual(virtio_relink.root_object(parent, variant), b"overlay")
                identity.assert_called_once_with(parent, variant)
                for path in variant.iterdir():
                    content = path.read_bytes()
                    path.write_bytes(b"other")
                    with self.assertRaises(ValueError):
                        virtio_relink.root_object(parent, variant)
                    path.write_bytes(content)
                for wrong in ({}, {"root_object_sha256": "0"*64}):
                    identity.return_value = wrong, reference
                    with self.assertRaises(ValueError):
                        virtio_relink.root_object(parent, variant)

    def test_boot_markers(self):
        address = 0xfffffff000000000
        memory = bytearray(4096)

        class Monitor:
            def command(self, name, **options):
                _, size, base = options["command-line"].split()
                count = int(size[1:-2])
                start = int(base, 16)-address
                if name != "human-monitor-command" or not 0 < count <= 128 or start < 0:
                    raise AssertionError("unexpected access")
                return "\n".join(f"{address+i:x}: 0x{int.from_bytes(memory[i:i+8], 'little'):016x}"
                                 for i in range(start, start+count*8, 8))

        struct.pack_into("<Q", memory, 0, address+32)
        struct.pack_into("<IIIIQ", memory, 32, boot_events.MAGIC, 2048, 50, 0, address+2048)
        memory[-5:] = b"Got b"
        data = b"oot device = private-name\nBSD root: private-name\n"
        memory[3820:3828] = b"nx_mount"
        memory[2048:2048+len(data)] = data
        collect = boot_events.collect
        self.assertEqual(collect(Monitor(), address), {"boot_device": 1, "bsd_root": 1, "apfs_nx_mount": 1})
        self.assertEqual(boot_events.labels(b"unsealed unrelated\nAppleAPFS: snapshot private, not sealed\n"),
                         {"apfs_snapshot": 1, "apfs_unsealed": 1})
        status = boot_events.labels(
            b"apfs_root_hash_manifest failed with error no such file or directory\n"
            b"fs_lookup_root_snapshot_name failed to get root snapshot name from DT\n"
            b"APFS failed default root snapshot XID no such file or directory\n"
            b"APFS mount failed to find named root snapshot\n"
            b"root volume root hash authentication is required\n"
            b"root volume root hash authentication is not required\n")
        self.assertEqual({name: status.get(name) for name in boot_events.MOUNT_WORDS},
                         dict.fromkeys(boot_events.MOUNT_WORDS, 1))
        self.assertNotIn("root_hash_manifest_not_found",
                         boot_events.labels(b"APFS root hash manifest\nfailed error no file directory\n"))
        for field, value in ((32, 0), (36, 1 << 24), (40, 2048), (44, 2048)):
            old = memory[field:field+4]
            struct.pack_into("<I", memory, field, value)
            self.assertIsNone(collect(Monitor(), address))
            memory[field:field+4] = old
        self.assertIsNone(collect(Monitor(), 0))
        with patch.object(Monitor, "command", return_value="bad record"):
            self.assertIsNone(collect(Monitor(), address))
        self.assertIsNone(boot_events.window(Monitor(), address, boot_events.LIMIT+8))
        self.assertIsNone(boot_events.window(Monitor(), (1 << 64)-8, 16))

    def test_ipsw_media(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"source.dmg"
            original = b"original"*1024
            path.write_bytes(original)
            digest, manifest = sha256(original).hexdigest(), sha384(original).digest()
            image = SimpleNamespace(chunks=None, path=path, size=len(original),
                                    blocks=lambda: iter((original[:512], original[512:])))
            def check(apple=manifest):
                return ipsw_media.read_disk(image, path.parent, len(original), digest, apple)
            self.assertEqual(check()["name"], "source.dmg")
            self.assertEqual(list(path.parent.iterdir()), [path])
            image.chunks = [1, 2]
            path.write_bytes(b"encoded")
            with self.assertRaises(ValueError):
                check(bytes(48))
            self.assertEqual(list(path.parent.iterdir()), [path])
            raw = path.parent/check()["name"]
            self.assertEqual(raw.read_bytes(), original)
            self.assertEqual(path.read_bytes(), b"encoded")
            with self.assertRaises(FileExistsError):
                check()
            raw.write_bytes(b"unrelated")
            image.blocks = lambda: iter((original[:512],))
            with self.assertRaises(ValueError):
                check()
            self.assertEqual(raw.read_bytes(), b"unrelated")

    def test_restore_handoff(self):
        def node(name, *children, extra=b""):
            props = struct.pack("<32sI", b"name", len(name)) + name + bytes(-len(name) % 4)
            return struct.pack("<II", 1+bool(extra), len(children)) + props + extra + b"".join(children)

        entry = struct.pack("<32sI", b"boot-manifest-hash", 0x80000030) + bytes(48)
        chosen = node(b"chosen", extra=entry)
        tree = node(b"device-tree", chosen)
        status = root_review.restore_handoff(tree)
        self.assertEqual((status["boot_manifest_hash"], status["boot_manifest_hash_bytes"]), ("empty", 48))
        self.assertNotIn("os_root_match", status)
        # The live tree parser must not start accepting flagged or truncated lengths.
        with self.assertRaises(ValueError):
            native.adt_nodes(tree)
        for invalid in (tree[:-1], tree+b"\0", node(b"device-tree", chosen, chosen)):
            with self.assertRaises(ValueError):
                root_review.restore_handoff(invalid)

    def test_root_review(self):
        os = root_review.OS
        inputs = {"v57"+key: dict(sha256=os["root"][key+"_image_sha256"], uuid=os["root"][key+"_volume_uuid"])
                  for key in ("os", "systemos")}
        trust = os["payload"]["trust_cache_sha256"][0]
        program = dict(bytes=3, uuid="offline", sha256=sha256(b"abc").hexdigest())
        files = dict(volumes=inputs, trust_sha256=trust, launchd=program, dyld=program)
        boot = dict(profile=root_review.PROFILE, restore_archive_sha256=os["ipsw"]["archive_sha256"],
                    volumes_rechecked=True, volumes=inputs, trust_sha256=trust, apfs_layout=dict.fromkeys(inputs),
                    revision="test", kernel_sha256="test", qemu="test", synthetic_gpt=False, live_handoff=None,
                    root_returns=dict(findroot=[0], mountroot=[0], rootauth=[]), root_io=None, boot_markers=None,
                    panic_observed=False, init_program=None)
        result = root_review.review(boot, files, {})
        self.assertIsNone(result["disks"]["v57os"]["guest"])
        self.assertEqual(result["guest"]["root_returns"]["rootauth"], [])
        self.assertIsNone(result["guest"]["init_program"])
        self.assertIsNone(result["offline_libraries"])
        libraries = dict(images={"lib": {}}, subcaches={".01": "example"}, commands={"required": 1}, unindexed=[])
        files["systemos_cache"] = dict(libraries=libraries)
        result = root_review.review(boot, files, {})
        self.assertEqual(result["offline_libraries"]["images"], 1)
        self.assertIsNone(result["guest"]["init_program"])
        for bad in (dict(files, trust_sha256=""), dict(files, volumes={})):
            with self.assertRaises(ValueError):
                root_review.review(boot, bad, {})

    def test_live_handoff(self):
        def node(props, children=()):
            return (struct.pack("<II", len(props), len(children)) +
                    b"".join(struct.pack("<32sI", key.encode(), len(val)) + val + bytes(-len(val) % 4)
                             for key, val in props.items()) + b"".join(children))

        start = 0xfffffff000001000

        class Image:
            def symbols(self):
                return {start-24: ["_DTRootNode"], start-16: ["_DTSize"], start-8: ["_DTEnd"]}

            def section(self, pc):
                return {"segment": "__DATA_CONST"}

        class Monitor:
            def command(self, name, **options):
                _, size, base = options["command-line"].split()
                width = 4 if size.endswith("wx") else 8
                count = int(size[1:-2])
                a = int(base, 16)-start+24
                if a < 0 or a+count*width > len(memory):
                    raise AssertionError("read outside the declared range")
                return "\n".join(f"{start+i-24:x}: 0x{int.from_bytes(memory[i:i+width], 'little'):0{width*2}x}"
                                 for i in range(a, a+count*width, width))

        table = node({"name": b"memory-map\0", "TrustCache": b"1"*16})
        for digest in (None, bytes(48), b"A"*48):
            props = {"name": b"chosen\0", "root-matching": b"OS\0"}
            if digest is not None:
                props["boot-manifest-hash"] = digest
            raw = node({"name": b"device-tree\0"}, [node(props, [table])])
            memory = bytearray(struct.pack("<QQQ", start, len(raw), start+len(raw))+raw)
            result = boot_events.live_handoff(Monitor(), Image(), b"OS\0")
            self.assertEqual(result["boot_manifest_hash"],
                             "absent" if digest is None else "populated" if any(digest) else "empty")
            self.assertTrue(result["os_root_match"] and result["trust_cache_mapped"])
            self.assertFalse(result["snapshot_key"])
            memory[16] ^= 8
            self.assertIsNone(boot_events.live_handoff(Monitor(), Image(), b"OS\0"))

    def test_whole_lun_transport(self):
        text = "  native_virtio_read_checkpoint(this);\n  registerService();\n  return true;"
        result = virtio_link.whole_lun_transport(text)
        self.assertNotIn("registerService()", result)
        self.assertIn("madrid_qemu_capture(this, provider, capacity", result)
        self.assertIn("unit->readSectors(sector, bytes)", result)
        self.assertIn("unit->writeSectors(sector, bytes)", result)
        self.assertIn("readOnly ? nullptr", result)
        for changed in ("", text+text, text.replace("registerService()", "start()")):
            with self.assertRaises(ValueError):
                virtio_link.whole_lun_transport(changed)

    def test_publication_requests(self):
        watch = {0x400 + 4*i: label for i, label in enumerate(v57ap.PUBLICATION)}
        addresses = {label: pc for pc, label in watch.items()}
        ranges = {"storage": (0x1000, 0x2000), "apfs": (0x3000, 0x4000)}

        def event(caller, kind=1, device=0xa01, label="_devfs_make_node"):
            pc = addresses[label]
            return (f"Trace 0: 0x4000 [0000/{pc:016x}/0000/0000]\n"
                    f" PC={pc:016x} X00={device:x} X01={kind:x} X30={caller+4:x}\n")

        trace = event(0x1000) + event(0x1ffc, 0) + event(0x1ffc, 0)
        trace += event(0x2000) + event(0x3ffc, 1) + event(0x3000, 0, 0xa00)
        trace += event(0x3000, label="_vfs_fsadd") + event(0x1001)
        trace += event(0x1000).replace(" PC=", " OTHER=")
        trace += event(0x1000).split(" PC=")[0] + event(0x2ffc)
        report = v57ap.publication_calls(trace, watch, ranges)
        self.assertEqual(report["storage"], dict(calls={"_devfs_make_node": 3},
                                                char_requests=1, block_requests=1, paired_requests=1))
        self.assertEqual(report["apfs"], dict(calls={"_devfs_make_node": 2, "_vfs_fsadd": 1},
                                             char_requests=1, block_requests=1, paired_requests=0))
        with self.assertRaises(ValueError):
            v57ap.publication_calls(trace, {}, ranges)

    def test_firmware_comparison(self):
        profile = dict(guest_sha256="a"*64, dtb_sha256="b"*64, firmware_sha256="c"*64)
        replacement = dict(profile, firmware_sha256="d"*64)
        with tempfile.TemporaryDirectory() as tmp:
            base, extra = (Path(tmp)/name for name in ("base", "companion"))
            names = (*v57ap.APPLICATIONS, fvboot.DRIVER)
            for folder in (base, extra):
                (folder/"fv").mkdir(parents=True)
                for name in (*names, "fv/firmware.json", "uefi-test.json"):
                    (folder/name).write_bytes(name.encode())
            with patch.object(fvboot, "audit_profile", side_effect=[profile, replacement]):
                report = v57ap.compare_firmware(base, extra)
                self.assertEqual(report["bundle_firmware_sha256"], profile["firmware_sha256"])
                self.assertTrue(report["fixed_efi_and_dtb"])
            for key in ("guest_sha256", "dtb_sha256"):
                altered = dict(replacement, **{key: "e"*64})
                with patch.object(fvboot, "audit_profile", side_effect=[profile, altered]), self.assertRaises(ValueError):
                    v57ap.compare_firmware(base, extra)
            for name in names:
                (extra/name).write_bytes(b"another product")
                with patch.object(fvboot, "audit_profile", side_effect=[profile, replacement]), self.assertRaises(ValueError):
                    v57ap.compare_firmware(base, extra)
                (extra/name).write_bytes(name.encode())

    def test_firmware_bounds(self):
        self.assertEqual(fvboot.payload_limit(64), 16 << 20)
        self.assertEqual(fvboot.payload_limit(192), 32 << 20)
        for size in (0, 128, 256):
            with self.assertRaises(ValueError):
                fvboot.payload_limit(size)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload = root/"payload.packed"
            with payload.open("xb") as f:
                f.truncate(29 << 20)
            with self.assertRaises(ValueError):
                fvboot.placement(root, root, payload)
            boot = fvboot.placement(root, root, payload, fileset=True)
            self.assertEqual(struct.unpack("<QQ", (root/"placement.bin").read_bytes()), (0x60000000, 0x61d00000))
            self.assertTrue(any("readonly=on" in a and "QEMU_BOOT.fd" in a for a in boot))
            with payload.open("wb") as f:
                f.truncate(32 << 20)
            with self.assertRaises(ValueError):
                fvboot.placement(root, root, payload, fileset=True)

    def test_pinned_source(self):
        blob = b"driver\nsource\n"
        pin = sha256(blob).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)/"source.cpp"
            for raw in (blob, b"driver\r\nsource\r\n"):
                src.write_bytes(raw)
                self.assertEqual(virtio_link.pinned_source(src, pin), blob)
                self.assertEqual(src.read_bytes(), raw)
            for raw in (b"driver\r\nsource\n", b"driver\rsource\n", b"driver\nsource", b"drv\nsource\n"):
                src.write_bytes(raw)
                with self.assertRaises(ValueError):
                    virtio_link.pinned_source(src, pin)

    def test_ufs_container(self):
        records = {"v57"+name: {"bytes": size, "sha256": v57ap.OS["root"][name+"_image_sha256"]}
                   for name, size in volumes.IMAGES}
        page, size = ufs_media.root_header(records)
        self.assertEqual((len(page), size), (4096, 16503537664))
        self.assertEqual(sha256(page).hexdigest(), "12372fb6a093cce2932d61dee1d7cbc0a1122635cfa3e005a1d5cad2a0b322f7")
        self.assertEqual(page[4064:], sha256(page[:4064]).digest())
        digest, size1 = virtio_read.fixture_header(records, "digest")
        identity, size2 = virtio_read.fixture_header(records, "identity")
        self.assertEqual(size1, size)
        self.assertEqual(size2, size)
        self.assertEqual(page, virtio_read.fixture_header(records, None)[0])
        self.assertEqual(page[:4064], digest[:4064])
        self.assertNotEqual(sha256(digest[:4064]).digest(), digest[4064:])
        self.assertEqual(sha256(identity[:4064]).digest(), identity[4064:])
        self.assertEqual(page[80:112], bytes.fromhex(records["v57os"]["sha256"]))
        self.assertNotEqual(page[80:112], identity[80:112])
        self.assertEqual(page[:80]+page[112:4064], identity[:80]+identity[112:4064])
        with self.assertRaises(ValueError):
            virtio_read.fixture_header(records, "unknown")
        with self.assertRaises(ValueError):
            ufs_media.root_header(dict(records, v57os=dict(records["v57os"], bytes=512)))
        for gap in (-512, 0, 1, 1 << 40):
            with self.assertRaises(ValueError):
                ufs_media.zero_extent(gap)

    def test_ufs_extents(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(volumes, "IMAGES",
                (("os", 1 << 20), ("systemos", 2 << 20))):
            work = Path(temp)
            files = [work/"left.bin", work/"right.bin"]
            records = {}
            for path, (name, length) in zip(files, volumes.IMAGES, strict=True):
                path.write_bytes(bytes(length))
                records["v57"+name] = dict(bytes=length, sha256=sha256(bytes(length)).hexdigest())
            header, total = ufs_media.root_header(records)
            capacity = ufs_media.compose(work, files, header, total)
            self.assertEqual(capacity, {"d0": 257824767*4096, "d4": 200001*4096})
            rows = (work/"lun0.vmdk").read_text("ascii").splitlines()
            self.assertNotIn("", rows)
            entries = [row.split() for row in rows if row.startswith("RW ")]
            self.assertEqual(len(entries), 7)
            sizes = [int(r[1])*512 for r in entries]
            self.assertEqual(sum(sizes), capacity["d0"])
            self.assertEqual(sum(sizes[:2]), 4870151*4096)
            self.assertEqual(sum(sizes[2:5]), total)
            self.assertEqual((work/"header.bin").read_bytes()[:4096], header)
            for i, name in ((1, "leading"), (5, "trailing")):
                data = (work/(name+".vmdk")).read_bytes()
                self.assertEqual(data[:4], b"KDMV")
                self.assertEqual(struct.unpack_from("<Q", data, 12)[0]*512, sizes[i])
                self.assertLessEqual(len(data), 131072)
                self.assertFalse(any(data[512:]))

    def test_smp_autostart(self):
        profile = " ".join(peripherals.scheduling_clock())
        self.assertIn("interval=100", profile)
        self.assertIn("hubport,id=rrclock", profile)
        self.assertNotRegex(profile, r"tap|user|socket|forward|virtio-net|hostfwd")
        state = dict(_armcpu_smp_requested=1, _armcpu_smp_running=1, _armcpu_smp_conduit=2,
                     _armcpu_smp_step_1=3, _armcpu_smp_psci_rc_1=0, _armcpu_smp_fail_1=0,
                     _armcpu_smp_seen_mpidr_1=0x80000001, _armcpu_core_sgi_1=29)
        self.assertTrue(peripherals.secondary_ready(dict(state, _armcpu_core_timer_1=0), 2))
        self.assertFalse(peripherals.secondary_ready(dict(state, _armcpu_core_sgi_1=0), 2))
        self.assertTrue(peripherals.secondary_ready(state, 2))
        for key in state:
            self.assertFalse(peripherals.secondary_ready({k:v for k,v in state.items() if k != key}, 2))
        for key, value in (("seen_mpidr", 2), ("step", 5), ("fail", 1), ("psci_rc", 1)):
            self.assertFalse(peripherals.secondary_ready({**state, "_armcpu_smp_"+key+"_1": value}, 2))

    def test_smp_timeout_origin(self):
        def locate(pc):
            if pc == 0x300:
                return dict(symbol="_caller", pc=hex(pc), offset=8)
            return dict(pc=hex(pc))

        class CPUs:
            def command(self, name, **params):
                return "PC=00000300 X30=304" if params["cpu-index"] == 0 else "PC=777 X30=678"

        caller = dict(symbol="_caller", offset=8)
        self.assertEqual(peripherals.cpu_positions(CPUs(), 2, locate),
                         [dict(position=caller, caller=caller), {}])
        trace = ("Trace 1: 0x108 [0/100/4/0]\n PC=00000100 X00=1 X01=111 X04=1d4c0 X30=304\n"
                 "Trace 0: 0x109 [0/200/4/0]\n PC=00000200 X00=2 X04=7000 X30=660\n")
        watch = {0x100: "_kern_timeout_try_panic"}
        result = peripherals.timeout_site(trace, watch, locate)
        self.assertEqual(result, dict(cpu=1, function=watch[0x100], kind="preemption",
                                      threshold_ticks=120000, caller=caller))
        self.assertIsNone(peripherals.timeout_site(trace.replace("PC=00000100", "PC=101"), watch, locate))
        self.assertIsNone(peripherals.timeout_site(trace, {}, locate))
        unknown = peripherals.timeout_site(trace.replace("X00=1", "X00=fa"), watch, locate)
        self.assertNotIn("threshold_ticks", unknown)

    def test_monitor(self):
        records = {"v57os": dict(bytes=4096), "v57systemos": dict(bytes=8192)}
        self.assertEqual(set(volumes.inspect(QueueMonitor(), records)), set(records))
        for mutation in (lambda q: q.rows.pop(), lambda q: q.rows.append(q.rows[0]),
                         lambda q: q.rows[1]["inserted"].update(ro=False),
                         lambda q: q.rows[1]["inserted"].update(backing_file="disk"),
                         lambda q: q.rows[0]["inserted"].update(drv="qcow2"),
                         lambda q: q.rows[0]["inserted"]["image"].update({"virtual-size": 0}),
                         lambda q: q.stats[0]["stats"].update(wr_operations=1),
                         lambda q: q.stats[1]["stats"].update(unmap_operations=1),
                         lambda q: q.stats.pop()):
            q = QueueMonitor()
            mutation(q)
            with self.assertRaises(ValueError):
                volumes.inspect(q, records)

    def test_apfs_checkpoint_ring(self):
        from io import BytesIO

        def container(xid, slot):
            block = bytearray(4096)
            struct.pack_into("<QQII4sIQ", block, 8, 1, xid, 0x80000001, 0, b"NXSB", 4096, 8)
            struct.pack_into("<IIQQ6I", block, 104, 4, 2, 1, 5, (slot+1) % 4, 1, (slot-1) % 4, 2, 0, 1)
            return block

        def disk():
            # Block zero has an older transaction. The newest descriptor
            # follows its map around the end of the four-block ring.
            blocks = [container(4, 2), container(5, 0), bytearray(4096), container(4, 2),
                      bytearray(4096), bytearray(4096), bytearray(4096), bytearray(4096)]
            struct.pack_into("<QQIIII", blocks[4], 8, 4, 5, 0x4000000c, 0, 1, 1)
            struct.pack_into("<IIIIQQQ", blocks[4], 40, 0x80000011, 0, 4096, 0, 0, 33, 5)
            struct.pack_into("<QQII", blocks[5], 8, 33, 5, 0x80000011, 0)
            return blocks

        def inspect(blocks):
            raw = b"".join(checksummed(b) if any(b) else b for b in blocks)
            return media_audit.checkpoint(BytesIO(raw), len(raw))

        current, details = inspect(disk())
        self.assertEqual(media_audit.value(current, 16), 5)
        self.assertEqual((details["block_zero_xid"], details["checkpoint_block"], details["checkpoint_map_block"]),
                         (4, 1, 4))
        for index, at, fmt, bad in ((1, 16, "<Q", 4), (0, 104, "<I", 0x80000004),
                                    (1, 136, "<I", 2), (4, 32, "<I", 0), (4, 72, "<Q", 6),
                                    (5, 16, "<Q", 4), (1, 72, "<Q", 3)):
            blocks = disk()
            struct.pack_into(fmt, blocks[index], at, bad)
            with self.subTest(index=index, at=at), self.assertRaises(ValueError):
                inspect(blocks)

    def test_apfs_snapshot_leaf(self):
        from io import BytesIO
        vol, node = bytearray(4096), bytearray(4096)
        struct.pack_into("<Q", vol, 16, 25)
        struct.pack_into("<I", vol, 124, 0x40000002)
        struct.pack_into("<Q", vol, 152, 1)
        struct.pack_into("<QQIIHHI", node, 8, 1, 23, 0x40000002, 16, 3, 0, 0)
        struct.pack_into("<I", node, 4096-36, 4096)
        struct.pack_into("<Q", node, 4096-8, 1)

        def check():
            return media_audit.snapshots(BytesIO(bytes(4096)+checksummed(node)), 8192, vol)

        self.assertEqual(check()["snapshot_tree_keys"], 0)
        struct.pack_into("<Q", vol, 968, 19)
        with self.assertRaises(ValueError):
            check()
        struct.pack_into("<Q", vol, 216, 1)
        with self.assertRaises(ValueError):
            check()
        struct.pack_into("<I", node, 36, 2)
        struct.pack_into("<Q", node, 4096-16, 2)
        self.assertEqual(check()["snapshots"], 1)
        struct.pack_into("<I", node, 28, 11)
        with self.assertRaises(ValueError):
            check()

    def test_active_metadata_reads(self):
        records = {key: dict(bytes=65536, superblocks=[4096, 8192]) for key in block_events.ROOTS}
        layout = dict(v57os=dict(checkpoint_block=4, active_volume_block=2, snapshot_tree_block=3))
        tracked = media_audit.trace_inputs(records, layout)
        self.assertNotIn("metadata_offsets", records["v57os"])
        io = [(4096, 8192, True, "read"), (8192, 12288, False, "read"), (12288, 12800, True, "read"),
              (16384, 20480, True, "read")]

        def report():
            seen = block_events.summarize(dict(v57os=io, v57systemos=[]), tracked, False)
            return seen["guest_apfs"]["v57os"]["original_metadata_reads"]

        self.assertEqual(report(), dict(checkpoint=True, active_volume=False, snapshot_tree=False))
        io.append((8192, 12288, True, "read"))
        self.assertTrue(report()["active_volume"])
        io.append((9728, 10240, False, "write"))
        self.assertIsNone(report()["active_volume"])

    def test_superblock_identity(self):
        # This two-block fixture is never accepted as a profile volume or attached to a VM.
        def block(magic):
            raw = bytearray(4096)
            raw[32:36] = magic
            struct.pack_into("<IQ", raw, 36, 4096, 2)
            if magic == b"APSB":
                raw[240:256] = uuid.UUID(int=42).bytes
            return checksummed(raw)
        raw = block(b"NXSB") + block(b"APSB")
        pin = sha256(raw).hexdigest()
        volume = str(uuid.UUID(int=42)).upper()
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp)/"root"
            f.write_bytes(raw)
            record = volumes.verify(f, 8192, pin, volume)
            self.assertEqual(record["superblocks"], [4096])
            self.assertEqual(volumes.verify(f, 8192, pin, volume, apple_digest=sha384(raw).digest()), record)
            with self.assertRaises(ValueError):
                volumes.verify(f, 8192, pin, volume, apple_digest=bytes(48))
            for size, digest, identity in ((4096, pin, volume), (8192, "0"*64, volume),
                                          (8192, pin, str(uuid.UUID(int=1)))):
                with self.assertRaises(ValueError):
                    volumes.verify(f, size, digest, identity)
            with self.assertRaises(ValueError):
                volumes.verify_pair(f, f)
            with self.assertRaises(ValueError):
                volumes.verify_pair(f, None)
            for index in (8, 4104):
                changed = raw.copy()
                changed[index] ^= 1
                f.write_bytes(changed)
                with self.assertRaises(ValueError):
                    volumes.verify(f, len(raw), sha256(changed).hexdigest(), volume)
            path = Path(tmp)/"bad,readonly=off"
            path.write_bytes(raw)
            with self.assertRaises(ValueError):
                volumes.drives(f, path)

    def test_ioctl(self):
        trace = "Trace 0: 00000 [00/00001238/0/0]\nPC=1238 X00=0000000000000050\n"
        self.assertEqual(v57ap.root_results(trace, 0x1238), [80])
        self.assertEqual(v57ap.root_results(trace, 0x1230), [])
        wrong = trace.replace("PC=1238", "PC=1234")
        self.assertEqual(v57ap.root_results(wrong, 0x1238), [None])
        self.assertEqual(v57ap.root_results(trace.replace("X00", "X01"), 0x1238), [None])
        self.assertEqual(v57ap.root_results(trace.replace("Trace ", "Linking "), 0x1238), [])
        retry = trace.replace("0050", "0000").replace("X00", "X0")
        self.assertEqual(v57ap.root_results(trace+wrong+retry, 0x1238), [80, None, 0])

    def test_root_returns(self):
        code = bytearray(96)

        class Kernel:
            def symbols(self):
                return {32: ["_bsd_init"], 512: [v57ap.ROOT], 768: ["_vfs_mountroot"], 1024: ["_VNOP_IOCTL"]}

            def function_starts(self):
                return [32, 96]

            def read(self, pc, count):
                return code[pc:pc+count]

        for pc, target in ((32, 512), (40, 768), (48, 1024), (84, 1024)):
            struct.pack_into("<I", code, pc, 0x94000000 | (target-pc)//4)
        code[64:72] = bytes.fromhex("61068d528100b072")
        self.assertEqual(v57ap.root_returns(Kernel()), dict(findroot=36, mountroot=44, rootauth=88))
        code[64] ^= 1
        with self.assertRaises(ValueError):
            v57ap.root_returns(Kernel())
        code[64] ^= 1
        struct.pack_into("<I", code, 44, 0x94000000 | (768-44)//4)
        with self.assertRaises(ValueError):
            v57ap.root_returns(Kernel())

    def test_runtime_pages(self):
        row = dict(_kernel_task=True, _page_size=16384, _page_shift=14, _PAGE_SHIFT_CONST=14)
        self.assertTrue(v57ap.runtime_pages(row))
        for name, value in (("_kernel_task", False), ("_kernel_task", 1), ("_page_size", 4096),
                            ("_page_shift", 12), ("_PAGE_SHIFT_CONST", 12)):
            self.assertFalse(v57ap.runtime_pages(dict(row, **{name: value})))
        self.assertFalse(v57ap.runtime_pages({}))

    def test_whole_disk(self):
        storage, apfs = v57ap.STORAGE, v57ap.boot_extensions.APFS
        rows = {n: dict(OSBundleRequired="Local-Root", IOKitPersonalities={}) for n in (storage, apfs)}
        def add(bundle, cls, provider, fields=None, name=None):
            item = dict(CFBundleIdentifier=bundle, IOPersonalityPublisher=bundle, IOClass=cls,
                        IOProviderClass=provider, **(fields or {"IOResourceMatch": "IOBSD"}))
            rows[bundle]["IOKitPersonalities"][name or cls] = item
            return item
        transport = add(storage, "IOBlockStorageDriver", "IOBlockStorageDevice",
                        {"IOPropertyMatch": {"device-type": "Generic"}})
        add(storage, "IOMediaBSDClient", "IOMedia")
        scheme = add(apfs, "AppleAPFSContainerScheme", "IOMedia",
                     {"IOPropertyMatch": [{"Whole": True}]}, "AppleAPFSContainerSchemeWholeDisk")
        add(apfs, "AppleAPFSMediaBSDClient", "AppleAPFSMedia")
        client = add(apfs, "AppleAPFSVolumeBSDClient", "AppleAPFSVolume")
        v57ap.storage_matches(rows)
        for entry, field, wrong in ((scheme, "IOPropertyMatch", [{"Whole": False}]),
                                    (scheme, "IOPersonalityPublisher", storage),
                                    (transport, "IOProviderClass", "IOMedia"),
                                    (client, "IOResourceMatch", "IOKit"),
                                    (rows[apfs], "OSBundleRequired", "Console")):
            with patch.dict(entry, {field: wrong}), self.assertRaises(ValueError):
                v57ap.storage_matches(rows)
        del rows[apfs]["IOKitPersonalities"]["AppleAPFSContainerSchemeWholeDisk"]
        with self.assertRaises(ValueError):
            v57ap.storage_matches(rows)

    def test_map_bounds(self):
        from io import BytesIO
        raw = BytesIO(bytes(4096))
        for address in (-1, 0, 1):
            with self.assertRaises(ValueError):
                media_audit.physical(raw, 4096, address, 0x4000000b)
        self.assertEqual(raw.tell(), 4096)
        with self.assertRaises(ValueError):
            media_audit.lookup(raw, 4096, 0, 1026, 12, 13)

    def test_milestones(self):
        entries = [*v57ap.PATH, "_madrid_qemu_storage_start", "_native_virtio_read_checkpoint"]
        sample = dict.fromkeys(v57ap.INTERFACES, True)
        sample.update(_madrid_qemu_storage_stage=7, _madrid_qemu_storage_error=0,
                      _madrid_qemu_storage_disks=2, _madrid_qemu_storage_nubs=32, _native_virtio_ready=1,
                      _native_virtio_read_requests=2, _native_virtio_read_failures=0, _rootvnode=False)
        info = dict(executed=entries, samples=[sample], outcome="waiting_for_root", virtio_kernel=True,
                    unreturned_faults=0, unclassified_faults=False, panic_observed=False, root_wait=True,
                    after_boot={"v57os": {"rd_bytes": 512}, "v57systemos": {"rd_bytes": 512}}, rootauth_errno=None)
        check = v57ap.disk_outcome
        third = dict(info, dodge_data={}, after_boot=dict(info["after_boot"], v57data={"rd_bytes": 512}))
        self.assertEqual(check(third), "transport_incomplete")
        third["samples"] = [dict(sample, _madrid_qemu_storage_disks=3, _native_virtio_read_requests=3)]
        self.assertEqual(check(third), "transport_ready_waiting_for_root")
        self.assertEqual(check(dict(info, virtio_kernel=False)), "no_transport_control")
        self.assertEqual(check(info), "transport_ready_waiting_for_root")
        luns = dict(info, synthetic_gpt=True, executed=[*entries, *v57ap.LUN_PATH])
        self.assertEqual(check(luns), "virtual_lun_setup_incomplete")
        luns["samples"] = [dict(sample, **{v57ap.LUN_STAGE: 5})]
        self.assertEqual(check(luns), "systemos_media_unconfirmed")
        luns["samples"][0][v57ap.SYSTEMOS_STAGE] = 3
        self.assertEqual(check(luns), "systemos_media_unconfirmed")
        luns["samples"][0][v57ap.SYSTEMOS_STAGE] = 4
        self.assertEqual(check(luns), "transport_ready_waiting_for_root")
        self.assertEqual(check(dict(luns, executed=entries)), "virtual_lun_setup_incomplete")
        for name in ("_native_virtio_ready", "_madrid_qemu_storage_disks", "_madrid_qemu_storage_nubs",
                     "_native_virtio_read_requests"):
            self.assertEqual(check(dict(info, samples=[dict(sample, **{name: 0})])), "transport_incomplete")
        self.assertEqual(check(dict(info, samples=[dict(sample, _madrid_qemu_storage_error=1)])),
                         "storage_setup_incomplete")
        info["findroot_return"] = 0
        self.assertEqual(check(info), "root_device_selected")
        entries.append("_vfs_mountroot")
        self.assertEqual(check(info), "mount_started")
        self.assertEqual(check(dict(info, mountroot_errno=6)), "root_mount_failed")
        info["mountroot_errno"] = 0
        self.assertEqual(check(info), "root_mounted")
        sample["_rootvnode"] = True
        self.assertEqual(check(info), "root_vnode_set")
        self.assertEqual(check(dict(info, mountroot_errno=None, rootauth_errno=0)), "mount_started")
        self.assertEqual(check(dict(info, findroot_return=None, rootauth_errno=0)), "mount_started")
        self.assertEqual(check(dict(info, rootauth_errno=80)), "root_authentication_rejected")
        self.assertEqual(check(dict(info, rootauth_errno=0)), "root_authentication_passed")
        entries.append("_load_init_program")
        self.assertEqual(check(dict(info, rootauth_errno=0)), "init_load_attempted")
        self.assertEqual(check(dict(info, rootauth_errno=80)), "root_authentication_rejected")
        self.assertEqual(native.COMMAND, "-v serial=3")


if __name__ == "__main__":
    unittest.main()

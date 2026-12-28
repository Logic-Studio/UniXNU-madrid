"""Check the PE32+ AArch64 EFI driver envelope before publishing it."""
import argparse
import hashlib
from pathlib import Path
import re
import struct
import virtual_window
import uuid
import zlib
import hid_trace

from wiring import require


def inspect(data, *, application=False):
    require(len(data) > 0x40 and data[:2] == b"MZ", "DOS header")
    start, = struct.unpack_from("<I", data, 60)
    require(start + 24 <= len(data) and data[start:start+4] == b"PE\0\0", "PE header")
    machine, count, _, _, _, size, flags = struct.unpack_from("<HHIIIHH", data, start + 4)
    require(machine == 0xaa64 and count and flags & 2, "AArch64 executable")
    header = start + 24
    sections = header + size
    require(size >= 112 and sections + 40 * count <= len(data), "PE bounds")
    magic, = struct.unpack_from("<H", data, header)
    entry, = struct.unpack_from("<I", data, header + 16)
    subsystem, = struct.unpack_from("<H", data, header + 68)
    require(magic == 0x20b and subsystem == (10 if application else 11) and entry, "EFI subsystem or entry")
    code = 0
    for i in range(count):
        at = sections + 40 * i
        virtual_size, address, raw, offset = struct.unpack_from("<4I", data, at + 8)
        attributes, = struct.unpack_from("<I", data, at + 36)
        require(not raw or offset + raw <= len(data), "truncated EFI section")
        if address <= entry < address + min(virtual_size, raw) and attributes & 0x20000000:
            code += 1
    require(code == 1, "entry point outside executable section")
    return hashlib.sha256(data).hexdigest()


def inspect_ramdisk(data):
    """Distinguish the Madrid DXE from both the upstream driver and a probe."""
    digest = inspect(data)
    require(4096 <= len(data) <= 256 << 10, "unexpected RAM disk image size")
    owner = uuid.UUID("374e9c21-5cd4-4286-b306-e333b6d7e412").bytes_le
    disk = uuid.UUID("a9c6827c-1bd8-410c-885a-c46500f7d836").bytes_le
    required = (owner, disk, b"linux,initrd-start\0", b"linux,initrd-end\0", b"iommu-addresses\0",
                b"/reserved-memory\0", b"qcom,dsp-iova-format\0")
    forbidden = (b"UNXNRDK1", struct.pack("<Q", 0xa70ff000), b"MADRID-DXE ", b"MADRID-RAMDISK ")
    require(all(value in data for value in required) and not any(value in data for value in forbidden),
            "wrong RAM disk handoff or test code in RELEASE")
    return digest


def release_driver(binary, cases=None):
    from stage_ramdisk import DRIVER, DRIVER_GUID, MU
    digest = inspect_ramdisk(binary)
    if cases is not None:
        observed = [(c["mode"], c["driver_sha256"]) for c in cases if "driver_sha256" in c]
        require(observed == [(name, digest) for name in RAMDISKS], "Mu release driver differs from guest")
    return {"file": DRIVER, "sha256": digest, "bytes": len(binary),
            "mu": MU, "file_guid": DRIVER_GUID}


def screenshot(path, width, height, expected_rgb=None, *, reject_rgb=None):
    # Check the complete unfiltered RGB image emitted by the pinned QMP runner.
    data = path.read_bytes()
    require(data.startswith(b"\x89PNG\r\n\x1a\n"), "screendump format")
    at = 8
    for kind in (b"IHDR", b"IDAT", b"IEND"):
        size = int.from_bytes(data[at:at+4], "big")
        block = data[at+4:at+8+size]
        crc = int.from_bytes(data[at+8+size:at+12+size], "big")
        require(block[:4] == kind and zlib.crc32(block) == crc, "screendump CRC")
        if kind == b"IHDR":
            require(block[4:] == struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0), "screen size")
        elif kind == b"IDAT":
            stride = width*3 + 1
            pixel = zlib.decompressobj()
            raw = pixel.decompress(block[4:], stride*height+1)
            require(pixel.eof and not pixel.unused_data and len(raw) == stride*height
                    and not any(raw[::stride]), "RGB scanlines")
            require(sum(raw[row*stride+1:(row+1)*stride] != raw[1:stride]
                        for row in range(height)) > 32, "blank display")
            digest = hashlib.sha256(raw).hexdigest()
            require(digest != reject_rgb, "unexpected scanout in the EFI menu")
            if expected_rgb is not None:
                require(digest == expected_rgb, "scanout RGB mismatch")
        else:
            require(size == 0, "trailing screen data")
        at += size + 12
    require(at == len(data), "trailing PNG data")
    return hashlib.sha256(data).hexdigest()


PANELS = {"DSI-1": (1208, 2624), "DSI-2": (596, 976)}
# Native host rendering of chart.c, SHA-256 of all RGB rows with zero PNG
# filter bytes. The oracle is independent of the AArch64 blitter and QMP.
CARDS = {"DSI-1": "d8697fa9cf6756cb8a38481be48bc708532d5949b8626267b1d898230bf8f980",
         "DSI-2": "5c1d2a9fd2dfe3f082c31e3482b66bfee4fe4a3a464b5b7e9155af97ee0b9056"}
RAMDISKS = ("chosen32", "chosen64")
TIMED = ("mmu16k", "fileset")
CASES = ("headless", *TIMED, "GOP", *PANELS, "ufs", *RAMDISKS)
TRANSLATED = (*TIMED, *PANELS, "ufs", "chosen64")
COLLECTION = "MADRID-QEMU synthetic MH_FILESET absolute offsets and EL1 entry PASS"
SECOND = "MADRID-QEMU Cortex-A710 PSCI HVC CPU1 context and virtual timer PASS"
TIMER = "MADRID-QEMU CPU0 62500000 Hz masked virtual timer after 16KiB switch PASS"
IRQ = "MADRID-QEMU CPU0 GICv3 virtual timer PPI 27 IRQ and EOI twice PASS"
UFS = ("MADRID-UFS QEMU PCI 1b36:0013 PASS", "MADRID-UFS LUN0 4096-byte primary and backup PASS",
       "MADRID-UFS LUN4 after absent LUNs 1-3 PASS",
       "MADRID-UFS LUN4 4096-byte primary and backup PASS", "MADRID-UFS sda36 and six slot budgets PASS",
       "MADRID-UFS SCSI RC16 x2 and READ16 x8 match 81920 GPT bytes PASS",
       "MADRID-UFS SCSI READ16 x2 match Block IO first and tail PASS",
       "MADRID-UFS SHNGROOT OS and SystemOS 512-byte sectors across 16KiB pages PASS",
       "MADRID-UFS 16KiB first, tail and stale generation PASS")


def scanout_pages(width, height):
    return (width * height * 4 + 16383) // 16384


def drawable(name):
    width, height = PANELS[name]
    stride = (width*4 + 255) & ~255
    pages = (height*stride + 16383) // 16384
    return 501 if name == "DSI-1" else 502, stride, pages


def translated_scanout(serial, width, height):
    frames = re.findall(r"DARWINBOOT: video base=0x([0-9a-fA-F]+) display=1 row=(\d+) "
                        r"width=(\d+) height=(\d+) depth=32\b", serial)
    kernels = re.findall(r"DARWINBOOT: ARM64 va=0x[0-9a-fA-F]+ pa=0x([0-9a-fA-F]+) "
                         r"args=0x[0-9a-fA-F]+ entry=0x[0-9a-fA-F]+ owned=0x([0-9a-fA-F]+)\b", serial)
    require(len(frames) == len(kernels) == 1, "ambiguous virtual memory geometry")
    fb, row, w, h = frames[0]
    start = int(fb, 16)
    end = start + 16384 * scanout_pages(width, height)
    kernel, size = (int(field, 16) for field in kernels[0])
    require((int(row), int(w), int(h)) == (width*4, width, height), "ramfb geometry")
    require(not ((start | kernel) % 16384) and size == 256 << 20
            and 0x40000000 <= kernel < kernel + size <= 0x80000000
            and 0x40000000 <= start < end <= 0x80000000
            and (end <= kernel or start >= kernel + size), "overlapping or unaligned virtual scanout")
    return (end - start) // 16384


def irq_window(text, *, negative=False):
    """Keep the guest's UART-delimited GIC trace. EDK II also handles PPI 27."""
    start, end = (("MADRID-QEMU headless handoff PASS", "MADRID-QEMU FAIL 08003")
                  if negative else (TIMER, IRQ))
    pattern = re.compile(r"^pl011_write addr 0x0+ value 0x([0-9a-f]+) reg DR$", re.M)
    writes = list(pattern.finditer(text))
    uart = bytes(int(m[1], 16) & 255 for m in writes)
    left, right = (s.encode("ascii")+b"\n" for s in (start, end))
    require(uart.count(left) == uart.count(right) == uart.count(left+right) == 1, "UART IRQ markers")
    offset = uart.index(left)
    rows = text[writes[offset].start():writes[offset+len(left+right)-1].end()].splitlines()
    # No other text may be published. Only reads of IAR1, matching EOIs
    # and optional split deactivations are allowed between the two lines.
    for group, tag in ((rows[:len(left)], left), (rows[-len(right):], right)):
        require(len(group) == len(tag) and all((m := pattern.fullmatch(row)) and int(m[1], 16) == b
                                               for row, b in zip(group, tag)), "IRQ UART framing")
    actions = rows[len(left):-len(right)]
    ack = "gicv3_icc_iar1_read GICv3 ICC_IAR1 read cpu 0x0 value 0x1b"
    eoi = "gicv3_icc_eoir_write GICv3 ICC_EOIR1 write cpu 0x0 value 0x1b"
    deactivate = "gicv3_icc_dir_write GICv3 ICC_DIR write cpu 0x0 value 0x1b"
    require(actions == [] if negative else actions in ([ack, eoi]*2, [ack, eoi, deactivate]*2),
            "wrong virtual timer interrupt sequence")
    return ("\n".join(rows)+"\n").encode("ascii")


def milestones(name):
    require(name in CASES, "unknown guest")
    gop = name not in ("headless", *TIMED)
    expected = [
        "DARWINBOOT: loader v2 installed EL1",
        "DARWINBOOT-VALIDATION: 33 rejected requests; firmware retained PASS",
        "DARWINBOOT-VIDEO-VALIDATION: 8 malformed/unsupported GOP field sets refused PASS",
        "DARWINBOOT: inputs validated; exiting boot services",
        "MADRID-QEMU EL1 entry",
        "MADRID-QEMU boot_args ADT DTB and 16KiB alignment PASS",
        "MADRID-QEMU GOP handoff PASS" if gop else "MADRID-QEMU headless handoff PASS",
    ]
    if name in PANELS:
        width, height = PANELS[name]
        expected.insert(3, f"row={width*4} width={width} height={height} depth=32")
        expected += [f"MADRID-QEMU {name} geometry {width}x{height} PASS"]
    elif gop:
        expected += ["MADRID-QEMU generic geometry PASS"]
    if name == "ufs":
        expected[:0] = UFS
    if name in RAMDISKS:
        expected[:0] = ["MADRID-DXE Mu RELEASE PE32 byte comparison PASS",
                        "MADRID-RAMDISK PEI independent placement and replay checks PASS",
                        "MADRID-DXE live handoff accepted",
                        "MADRID-RAMDISK PI list, FDT and memory map captured",
                        "MADRID-RAMDISK ownership, overlap and overflow PASS",
                        "MADRID-RAMDISK live EFI descriptor and reserved pages PASS",
                        "MADRID-RAMDISK FastRPC IOVA and physical reservations PASS",
                        "MADRID-RAMDISK FDT bank and reservation boundaries PASS",
                        "MADRID-RAMDISK twelve resolved dynamic allocations PASS",
                        "MADRID-RAMDISK packed table rejection PASS",
                        "MADRID-RAMDISK vendor block 32768 x 512 read-only PASS",
                        "MADRID-RAMDISK LBA 2047+2 CRC and bounds PASS",
                        f"MADRID-RAMDISK {name} PASS",
                        "MADRID-RAMDISK FAT application PASS"]
    if name == "fileset":
        expected[5:5] = [COLLECTION, virtual_window.PASS]
    if name in TIMED:
        expected.append(SECOND)
    if name in TRANSLATED:
        expected += ["MADRID-QEMU 16KiB translation start",
                     "MADRID-QEMU EL1 16KiB MMU and four inactive 4KiB GPU leaves PASS"]
        if name in TIMED:
            expected.extend((TIMER, IRQ))
    else:
        expected += ["MADRID-QEMU control without 16KiB translation"]
    if name in PANELS:
        pages = scanout_pages(width, height)
        value, stride, source = drawable(name)
        expected += [f"MADRID-QEMU {name} {pages} CPU pages and {4*pages} GPU leaves PASS",
                     f"MADRID-QEMU {name} NativeMetal wait {value} pitch {stride} pages {source} leaves {source*4} retired PASS",
                     f"MADRID-QEMU {name} BGRX scanout PASS"]
    return expected + root_markers() + hid_trace.markers() + ["MADRID-QEMU portable drivers PASS"]


def snapshot_record(serial):
    records = re.findall(r"^MADRID-SNAPSHOT ([0-9a-fA-F]{16}) ([0-9a-fA-F]{8}) ([0-9a-fA-F]{8})\r?$",
                         serial, re.MULTILINE)
    require(len(records) == serial.count("MADRID-SNAPSHOT") == 1, "unique QEMU PI snapshot")
    addr, size, crc = (int(value, 16) for value in records[0])
    require(addr % 4096 == 0 and 0x40000000 <= addr <= 0xa0000000 - (4 << 20)
            and 192 <= size <= 4 << 20 and not size % 8, "QEMU PI snapshot bounds")
    return addr, size, crc


def snapshot_checks(cases, captures):
    """Check the private QMP readback summaries against both guest serial logs."""
    require(set(captures) == set(RAMDISKS), "diskless capture set")
    for name in RAMDISKS:
        case, = [c for c in cases if c["mode"] == name]
        report = captures[name]
        require(report["scope"] == "ArmVirt" and report["hardware_tested"] is False
                and report["loadable"] is False and report["cells_bits"] == int(name[-2:])
                and report["reserved_pages"] == (report["packed_bytes"] + 4095) // 4096
                and 48 <= report["packed_bytes"] < 16 << 20 and report["resolved_requests"] == 12
                and report["logical_bytes"] == (16 << 20) and report["chunks"] == 16
                and report["version"] == 1 and 40 <= report["stride"] <= 4096 and report["stride"] % 8 == 0
                and report["descriptors"] >= 3 and report["hobs"] >= 5
                and 8*report["hobs"] + 48 <= report["hob_bytes"] <= 1 << 20
                and 40 <= report["fdt_bytes"] <= 1 << 20 and report["fdt_bytes"] % 8 == 0
                and report["hob_bytes"] + report["fdt_bytes"] + 48 +
                report["stride"] * report["descriptors"] == case["snapshot_bytes"]
                and report["snapshot_crc32"] == case["snapshot_crc32"], "PI snapshot dimensions or checksum")
        hashes = report["sha256"]
        placement = struct.pack("<QQ", 0x60000000, 0x60000000 + report["packed_bytes"])
        require(set(hashes) == {"fdt", "hobs", "map", "placement", "packed"}
                and hashes["placement"] == hashlib.sha256(placement).hexdigest()
                and all(re.fullmatch("[0-9a-f]{64}", v) for v in hashes.values()), "PI snapshot digests")
    a, b = (captures[k] for k in RAMDISKS)
    require(a["packed_bytes"] == b["packed_bytes"] and a["sha256"]["fdt"] != b["sha256"]["fdt"]
            and all(a["sha256"][k] == b["sha256"][k] for k in ("placement", "packed")),
            "inconsistent QEMU packed volumes")
    return captures


def root_markers():
    result = []
    for index, sectors, start, count, tag in ((0, 33, 31, 2, 0x20), (1, 35, 3, 32, 0x80)):
        expected = b"".join(bytes([tag + block])*512 for block in range(start, start+count))
        result.append("MADRID-ROOT " + struct.pack("<IQIII", index, sectors, start, len(expected),
                                                   zlib.crc32(expected)).hex())
    return result


def check_roots(serial, executed=True):
    lines = [line for line in serial.splitlines() if "MADRID-ROOT" in line]
    require(lines == (root_markers() if executed else []), "root volume read trace")


def recorded_case(directory, name):
    expected = milestones(name)
    source = directory / f"qemu-{name.lower()}.clean.log"
    blob = source.read_bytes()
    serial = blob.decode("utf8")
    hid_trace.check_serial(serial)
    check_roots(serial)
    translated = name in TRANSLATED
    gop = name not in ("headless", *TIMED)
    require(serial.count(COLLECTION) == int(name == "fileset"), "incorrect synthetic fileset mode")
    window = virtual_window.guest_window(serial, name == "fileset")
    require(serial.count(SECOND) == serial.count(TIMER) == serial.count(IRQ) == int(name in TIMED),
            "missing or misplaced virtual CPU test")
    require(serial.count("MADRID-UFS ") == (len(UFS) if name == "ufs" else 0), "unexpected UFS probe")
    require(serial.count(" BGRX scanout PASS") == int(name in PANELS), "unexpected scanout")
    require(serial.count(" NativeMetal wait ") == int(name in PANELS), "unexpected drawable")
    require(serial.count(" GPU leaves PASS") == int(translated) + int(name in PANELS)
            and serial.count("MADRID-QEMU 16KiB translation start") == int(translated)
            and serial.count("control without 16KiB translation") == int(not translated), "mixed MMU results")
    require(serial.count("MADRID-DXE live handoff accepted") == int(name in RAMDISKS), "DXE acceptance")
    require(serial.count("MADRID-SNAPSHOT") == int(name in RAMDISKS), "unexpected PI snapshot")
    drivers = re.findall(r"^MADRID-DXE Mu RELEASE SHA256 ([0-9a-f]{64})\r?$", serial, re.MULTILINE)
    require(len(drivers) == int(name in RAMDISKS) and serial.count("MADRID-DXE ") == 3*len(drivers),
            "unique firmware volume binary comparison")
    require(serial.count("MADRID-RAMDISK ") == sum(m.startswith("MADRID-RAMDISK ") for m in expected),
            "unexpected RAM disk test or handoff")
    require("ASSERT" not in serial and "FAIL" not in serial and
            all(serial.count(f"{driver}.efi (config): started") == 1
                for driver in ("DarwinBoot", "DarwinBootValidation")), "firmware or guest failure")
    require(serial.count("TGran16 ") == 1, "ambiguous CPU translation granule")
    require(("TGran16 1 [supported]" in serial or "TGran16 2 [supported]" in serial)
            if translated else "TGran16 0 [NOT supported]" in serial, "CPU translation granule")
    pos = 0
    for marker in expected:
        idx = serial.find(marker, pos)
        require(idx >= pos and serial.count(marker) == 1, "out-of-order or duplicate QEMU handoff: " + marker)
        pos = idx + len(marker)
    case = {"mode": name, "cpu": "cortex-a710" if name in TIMED else "max" if translated else "cortex-a72",
            "cpu_translation_bytes": 16384 if translated else None,
            "milestones": expected, "invalid_window": 0x400200000,
            "unavailable_window": 0x200200000 if gop else 0x40000000,
            "serial_sha256": hashlib.sha256(blob).hexdigest()}
    if name in TIMED:
        trace = (directory/f"qemu-{name}.gic.clean.log").read_bytes()
        if window:
            case["memory"] = window
        require(irq_window(trace.decode("ascii")) == trace, "unfiltered virtual interrupt trace")
        case["gic_trace_sha256"] = hashlib.sha256(trace).hexdigest()
        case.update(smp=2, second_cpu_executed=True, virtual_timer_hz=62500000,
                    interrupt_delivery_tested=True, virtual_timer_ppi=27, irq_count=2, xnu_smp_tested=False)
    if name in PANELS:
        width, height = PANELS[name]
        require(f"UNIXNU: ui: graphics {width}x{height}," in serial, "menu resolution")
        shot = directory / f"qemu-{name.lower()}.png"
        card = directory / f"qemu-{name.lower()}-scanout.png"
        pages = translated_scanout(serial, width, height)
        value, stride, source = drawable(name)
        case.update(width=width, height=height, row_bytes=width*4,
                    texture_pitch=stride, texture_cpu_pages=source, texture_inactive_gpu_leaves=4*source,
                    producer_fence=value, producer="synthetic CPU", gpu_commands_submitted=False,
                    scanout_cpu_pages=pages, scanout_inactive_gpu_leaves=4*pages,
                    screenshot_sha256=screenshot(shot, width, height, reject_rgb=CARDS[name]),
                    visible_pixels=width*height,
                    scanout_sha256=screenshot(card, width, height, CARDS[name]),
                    scanout_rgb_sha256=CARDS[name])
        require(case["screenshot_sha256"] != case["scanout_sha256"], "unchanged menu")
    if name == "ufs":
        case.update(virtual_media=True, logical_units=[0, 4], block_bytes=4096, read_page_bytes=16384,
                    tail_bytes=12288, slot_count=6, scsi={"read_capacity16": 2, "read16": 14,
                                                        "matched_gpt_bytes": 81920, "matched_pages": 2})
        case.update(root_windows=["OS", "SystemOS"], root_sector_bytes=512, root_page_reads=4,
                    root_filesystem_mounted=False)
    if name in RAMDISKS:
        _, size, crc = snapshot_record(serial)
        case.update(read_only=True, block_bytes=512, blocks=32768, chunk_bytes=1 << 20,
                    snapshot_bytes=size, snapshot_crc32=crc,
                    boundary_lba=2047, boundary_blocks=2, initrd_cell_bits=int(name[-2:]),
                    vm_ram_mib=1536, explicit_ownership=True, live_efi_map=True, fdt_reservations=True,
                    resolved_dynamic_requests=12, driver_sha256=drivers[0],
                    pei_placement="QEMU fw_cfg", pei_allocation_and_replay=True)
    return case


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    group = cli.add_mutually_exclusive_group()
    group.add_argument("--application", action="store_true")
    group.add_argument("--ramdisk", action="store_true")
    cli.add_argument("driver", type=Path)
    args = cli.parse_args()
    data = args.driver.read_bytes()
    print(inspect_ramdisk(data) if args.ramdisk else inspect(data, application=args.application), args.driver.name)

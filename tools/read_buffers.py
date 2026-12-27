"""Compare QEMU storage reads at the IOKit destination and BSD completion.

No guest writes. Keep addresses, intermediate digests and disk blocks out of
the report. Only the serialized Madrid 24A446 read path is recognized.
"""
from collections import Counter
import hashlib
import struct

from extract import check
import root_handoff
from root_media import WINDOWS

DRIVER = "_ZN17NativeVirtioBlock16doAsyncReadWriteEP18IOMemoryDescriptoryyP19IOStorageAttributesP19IOStorageCompletion"
SECTORS = "_ZN17NativeVirtioBlock11readSectorsEyj"
WRITE = "_ZN18IOMemoryDescriptor10writeBytesEyPKvy"
GENERAL = "_ZN25IOGeneralMemoryDescriptor10writeBytesEyPKvy"
PAGE = 16384
BLOCK = 4096
# XNU bsd/sys/buf.h
B_READ = 1


def physical(request, segments):
    """Read only the described ranges in this QEMU virt guest's 2 GiB DRAM."""
    check(segments and all(0 < size <= BLOCK and 0x40000000 <= addr <= 0xc0000000 - size
                           for addr, size in segments) and sum(n for _, n in segments) <= BLOCK,
          "invalid QEMU transfer range")
    check(request("qqemu.PhyMemMode") == "0", "expected virtual reads")
    data = bytearray()
    try:
        check(request("Qqemu.PhyMemMode:1") == "OK", "cannot select physical reads")
        for addr, size in segments:
            for offset in range(0, size, 2048):
                count = min(2048, size - offset)
                reply = request(f"m{addr + offset:x},{count:x}")
                check(len(reply) == 2 * count and not reply.startswith("E"), "short physical read")
                data.extend(bytes.fromhex(reply))
        return data
    finally:
        check(request("Qqemu.PhyMemMode:0") == "OK" and request("qqemu.PhyMemMode") == "0",
              "cannot restore virtual reads")


def layout(read, names):
    """Only accept BTI c, LDR w0/x0,[x0,#imm], RET for the plain buf accessors."""
    fields = {}
    for field in ("size", "count", "resid", "device", "blkno", "lblkno", "dataptr", "error"):
        width = 8 if field in ("blkno", "lblkno", "dataptr") else 4
        head, ins, ret = struct.unpack("<III", read(names["buf_" + field], 12))
        check(head == 0xd503245f and ret == 0xd65f03c0 and
              ins & 0xffc003ff == (0xf9400000 if width == 8 else 0xb9400000), "unexpected buf accessor")
        fields[field] = ((ins >> 10 & 0xfff) * width, width)
    # buf_flags loads w8 from +76, then masks its public subset.
    check(read(names["buf_flags"], 20) == bytes.fromhex("5f2403d5 084c40b9 69ff9b52 0001090a c0035fd6"),
          "unexpected buf_flags accessor")
    fields["flags"] = (76, 4)
    spans = [i for offset, size in fields.values() for i in range(offset, offset + size)]
    check(0 < min(spans) and max(spans) < 256 and len(set(spans)) == len(spans), "bad BSD field layout")
    return fields


def completed(read, fields, ptr):
    check(root_handoff.MIN_VA <= ptr <= (1 << 64) - 256 and ptr % 8 == 0, "bad BSD buffer")
    data = read(ptr, max(offset + n for offset, n in fields.values()))
    row = {key: int.from_bytes(data[off:off + n], "little") for key, (off, n) in fields.items()}
    address = row["dataptr"]
    check(row["flags"] & B_READ and row["error"] == row["resid"] == 0 and
          row["count"] == row["size"] == BLOCK and row["blkno"] == row["lblkno"]
          and root_handoff.MIN_VA <= address <= (1 << 64) - BLOCK, "expected completed 4 KiB block read")
    # Equal logical and physical numbers alone do not establish the disk offset.
    # The request ordinal, QEMU sector and driver byte range must also agree.
    return row["device"], row["blkno"], root_handoff.digest(read, address, BLOCK)


def checkpoint_blocks(cp):
    return {0, cp["map_block"], cp["nx_block"], *cp["ephemeral"], cp["omap"], cp["tree"], cp["apsb"]}


def reconcile(trace, events, copies, buffers, disks, volumes):
    """Account for every verified block. The driver's two startup sector reads
    have separate first-sector checks and never pass through writeBytes.
    """
    first = [(e["reads"], e["role"]) for e in events if e["event"] == "first_read"]
    check([r for _, r in first] == ["SystemOS", "OS"] and len(dict(first)) == 2, "wrong first sectors")
    check(len(trace) == len(copies) + 2 and set(copies).isdisjoint(dict(first)) and
          set(copies).union(dict(first)) == set(range(1, len(trace) + 1)), "missing or extra read")
    for number, role in first:
        check(trace[number - 1] == (role, 0, BLOCK), "wrong initial request")
    check(buffers and buffers.keys() <= copies.keys() and
          len({device for device, _, _ in buffers.values()}) == 1, "unexpected BSD completion set")
    summary = {}
    for role in ("SystemOS", "OS"):
        whole, bsd, widths = set(), set(), Counter()
        completions = segments = copied = crosses = 0
        with disks[role].open("rb") as raw:
            for number, (label, start, length, digest, parts, cross) in copies.items():
                if label != role:
                    continue
                disk, off, size = trace[number - 1]
                check(disk == role and size == BLOCK and 0 < length <= BLOCK and
                      off <= start < start + length <= off + size, "trace and copy disagree")
                raw.seek(start)
                original = raw.read(length)
                check(len(original) == length and hashlib.sha256(original).digest() == digest,
                      "guest destination differs from raw disk")
                widths[str(length)] += 1
                copied += length
                segments += parts
                crosses += cross
                if length == BLOCK:
                    whole.add(off // BLOCK)
                if number in buffers:
                    _, block, content = buffers[number]
                    check(role == "OS" and length == BLOCK and block * BLOCK == start and
                          content == digest.hex(), "BSD and IOKit reads disagree")
                    completions += 1
                    bsd.add(block)
        required = checkpoint_blocks(volumes[role]["apfs"]["checkpoint"])
        check(required <= whole and (role != "OS" or required <= bsd), "missing APFS checkpoint contents")
        summary[role] = dict(descriptors=sum(widths.values()), bytes=copied, lengths=dict(widths),
                             segments=segments, cross_page=crosses, distinct_whole_blocks=len(whole),
                             metadata_blocks=len(required), bsd_completed=completions, bsd_distinct=len(bsd))
    check(sum(row["descriptors"] for row in summary.values()) == len(copies) and
          summary["OS"]["bsd_completed"] == len(buffers), "unaccounted reads")
    return summary

class Observer:
    def __init__(self):
        self.pending, self.copies, self.buffers = {}, {}, {}
        self.trace = []
        self.sites = set()

    def arm(self, image, names, request, read, blocks):
        check(not self.sites, "repeated transfer observer")
        self.request, self.read, self.blocks = request, read, blocks
        self.fields = layout(read, names)
        self.driver = root_handoff.direct_call(image, names, DRIVER, SECTORS)
        self.copy = root_handoff.direct_call(image, names, WRITE, "copypv")
        # At +40 from the native read, BLRAA x8, x16 calls the descriptor's
        # virtual writeBytes. X0 is then compared with the requested length.
        self.write = self.driver + 40
        self.done = self.write + 4
        check(read(self.write, 8) == bytes.fromhex("10093fd7 1f0015eb"), "unexpected writeBytes call")
        self.bsd = names["buf_biodone"]
        self.next_pc = {self.driver: {names[SECTORS]}, self.write: {names[WRITE], names[GENERAL]},
                        self.done: {self.done + 4}, self.copy: {names["copypv"]}, self.bsd: {self.bsd + 4}}
        self.sites = set(self.next_pc)
        check(len(self.sites) == 5, "overlapping transfer stops")

    def visit(self, regs, number):
        pc, sp = regs[32], regs[31]
        check(root_handoff.MIN_VA <= sp and sp % 16 == 0 and pc in self.sites, "unknown transfer stop")
        if pc == self.bsd:
            check(number not in self.buffers, "ambiguous BSD completion")
            self.buffers[number] = completed(self.read, self.fields, regs[0])
        elif pc == self.driver:
            check(sp not in self.pending and regs[0] in self.blocks, "unknown block device")
            role = ("SystemOS", "OS")[self.blocks.index(regs[0])]
            pos, n = regs[1] * 512, regs[2] & 0xffffffff
            check(0 < n <= BLOCK and n % 512 == 0 and pos + n <= WINDOWS[role]["size"] and
                  pos % BLOCK + n <= BLOCK, "expected one verified block")
            self.pending[sp] = dict(role=role, start=pos, size=n)
        elif pc == self.write:
            item = self.pending.get(sp)
            check(item and "src" not in item and item["size"] == regs[3] and
                  root_handoff.MIN_VA <= regs[2] <= (1 << 64) - regs[3], "unexpected descriptor copy")
            item.update(src=regs[2], number=number, segments=[], filled=0)
        elif pc == self.copy:
            src, dst, n = regs[:3]
            # Other IOKit callers share this site. Only the verified buffer
            # owned by this driver, in order and on this stack, counts.
            hits = [(stack, row) for stack, row in self.pending.items()
                    if "src" in row and row["src"] + row["filled"] == src]
            if hits:
                (stack, item), = hits
                check(0 < stack - sp <= 8192 and 0 < n <= item["size"] - item["filled"] and
                      len(item["segments"]) < 8, "bad destination segment")
                item["segments"].append((dst, n))
                item["filled"] += n
        elif pc == self.done:
            item = self.pending.pop(sp, None)
            check(item and item.get("filled") == regs[0] == item["size"] and
                  item["number"] not in self.copies, "short or repeated copy")
            source = root_handoff.digest(self.read, item["src"], item["size"])
            sink = physical(self.request, item["segments"])
            digest = hashlib.sha256(sink)
            check(len(sink) == item["size"] and digest.hexdigest() == source, "changed descriptor contents")
            pages = {page for addr, n in item["segments"] for page in (addr // PAGE, (addr + n - 1) // PAGE)}
            self.copies[item["number"]] = (item["role"], item["start"], len(sink), digest.digest(),
                                           len(item["segments"]), len(pages) > 1)

    def confirm(self, info, disks, media):
        check(not self.pending, "unfinished descriptor copy")
        transfers = self.trace
        if "root_io" in info:
            transfers = before_ioctl(self.trace, info)
        else:
            check(len(transfers) == info["counts"]["native_virtio_verified_blocks"], "unobserved transfers")
        return reconcile(transfers, info["serial"]["events"], self.copies, self.buffers, disks, media["volumes"])


def before_ioctl(trace, info):
    """Copy stops end at ioctl entry. Bind that prefix to independent, idle QMP queues."""
    guest = bool(info["serial"].get("single_device"))
    call, returned = info["root_io"]
    check(call["event"] == "ioctl_call" and returned["event"] == "ioctl_return", "unpaired I/O samples")
    # read_ranges already excluded the single-device manifest transfer.
    def boundary(sample):
        count = sample["counts"]["native_virtio_read_requests"] - int(guest)
        size = sample["counts"]["native_virtio_verified_blocks"] * BLOCK
        check(0 < count <= len(trace) and sum(n for _, _, n in trace[:count]) == size, "wrong trace boundary")
        if guest:
            expected = {w["name"]: (w["reads"], w["bytes"]) for w in sample["container"]["windows"]}
        else:
            expected = {name: (q["completed"], q["bytes_read"]) for name, q in sample["queues"].items()}
        check(set(expected) == set(WINDOWS), "wrong trace volumes")
        for name, totals in expected.items():
            lengths = [n for role, _, n in trace[:count] if role == name]
            check(totals == (len(lengths), sum(lengths)), "wrong volume transfer prefix")
        return count

    count = boundary(call)
    check(count <= boundary(returned) <= boundary(info) == len(trace), "inconsistent read timeline")
    check(all(n == BLOCK for _, _, n in trace[:count]), "multi-block copy before root ioctl")
    return trace[:count]

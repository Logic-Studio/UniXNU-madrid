"""Observe the IOKit media handoff in the 24A446 QEMU storage experiment."""
import re
import struct

from extract import check
import root_handoff
from root_media import WINDOWS

PROPERTY = "_ZN15IORegistryEntry11setPropertyEPKcS1_"
REGISTER = "_ZN9IOService15registerServiceEj"
ROOT = "_ZN9IOService12setRootMediaEPS_"
STATE = "_ZNK9IOService8getStateEv"
# IOService::getState in the arm64e DEVELOPMENT kernel. Verify it before using
# the state field, and stop on drift instead of guessing the object layout.
GET_STATE = bytes.fromhex("5f2403d5 004840b9 c0035fd6")  # bti c, ldr w0,[x0,#72], ret
ACTIVE = 0x1e  # Registered, Matched, FirstPublish, FirstMatch
INACTIVE = 1


def published(properties, registered, state, order, root, bsd, device, flags):
    """Tie the same instance to both successful properties and registration."""
    volumes = {}
    used = set()
    for role, spec in WINDOWS.items():
        matches = [obj for obj, row in properties.items() if row.get("UUID") == spec["uuid"]]
        check(len(matches) == int(role in order), "missing or ambiguous volume: " + role)
        if not matches:
            continue
        obj, = matches
        name = properties[obj].get("BSD Name", "")
        check(re.fullmatch(r"disk[0-9]+s[0-9]+", name) and name not in used, "missing or duplicate BSD name")
        used.add(name)
        check(obj in registered, "registerService missing for " + role)
        value = state(obj)
        check(value & (ACTIVE | INACTIVE) == ACTIVE, "incomplete IOService state for " + role)
        check((obj == root) == (role == "OS"), "unexpected root service")
        volumes[role] = dict(uuid=spec["uuid"], bsd=name, state=value, selected=obj == root)
    check(volumes["OS"]["bsd"] == bsd and 0 < device < 0xffffffff and flags == 0, "unexpected local root")
    return dict(volumes=volumes, bsd=bsd, device=device, flags=flags)


def confirm(record, order, bsd, counts):
    check(set(record["volumes"]) == set(order) and record["bsd"] == bsd, "different mounted root")
    check(record["device"] == counts["native_owner_root_mount_device"] ==
          counts["native_owner_root_selected_device"], "media selection and root audit disagree")


def record_return(properties, pending, pc, sp, result):
    check((pc, sp) in pending, "unexpected property continuation")
    obj, key, value = pending.pop((pc, sp))
    check(result & 0xffffffff == 1, "setProperty failed")
    fields = properties.setdefault(obj, {})
    check(fields.setdefault(key, value) == value, "conflicting value for media property")


def thread(status):
    hit = re.fullmatch(r"T05thread:([0-9a-fA-F]{1,2});", status)
    check(hit and 1 <= int(hit[1], 16) <= 8, "unrecognized QEMU CPU stop")
    return hit[1]


def step(request, cpu):
    # A plain 's' can resume other CPUs while a breakpoint is out.
    check(thread(request("vCont;s:" + cpu)) == cpu, "wrong CPU stepped")


def snapshot(properties, registered, state, order, root, name):
    """An independent volume may still be matching when XNU selects its root."""
    result = {}
    for role in order:
        matches = [obj for obj, row in properties.items() if row.get("UUID") == WINDOWS[role]["uuid"]]
        check(len(matches) <= 1, "ambiguous selection")
        if matches:
            obj, = matches
            result[role] = dict(bsd=properties[obj].get("BSD Name"), state=state(obj),
                                registration_called=obj in registered, selected=obj == root)
    check("OS" in result and result["OS"]["selected"] and result["OS"]["bsd"] == name,
          "setRootMedia does not select the observed OS service")
    return result


START = "_ZN17NativeVirtioBlock5startEP9IOService"
FIRST = "native_virtio_read_checkpoint"
READY = "madrid_qemu_systemos_checkpoint"


def systemos_slot(order):
    # QEMU virt fills the 32 MMIO buses from the highest slot down.
    # Keep slot 30 empty for the deliberate OS-only timeout control.
    check(tuple(order) in (("OS", "SystemOS"), ("SystemOS", "OS"), ("OS",)), "unsupported MMIO order")
    return 31 if order[0] == "SystemOS" else 30


class Sequence:
    """Observe actual driver starts, first reads and the SystemOS publication decision."""
    sequence = (FIRST, READY, START, FIRST)

    def __init__(self, order, record):
        self.single = record.get("single_device", False)
        check(not self.single or tuple(order) == ("OS", "SystemOS"), "wrong partition order")
        self.slot = 31 if self.single else systemos_slot(order)
        self.events = record["events"]
        self.blocks = []
        self.initial = None
        check(record["slot"] == self.slot and not self.events, "unexpected publication record")

    def hit(self, reason, args, fields, registered, state, counter):
        obj, slot, error = args
        # The checkpoint passes two 32-bit integers in W1 and W2.
        slot, error = slot & 0xffffffff, error & 0xffffffff
        position = len(self.events)
        devices = counter("verified_devices", 4)
        reads = counter("verified_blocks", 8)
        if reason == READY and error:
            self.events.append(dict(event="refused", slot=slot, error=error, devices=devices, reads=reads))
            raise ValueError(f"SystemOS was not ready on slot {slot}, error {error}")
        # Watch both driver entries from the beginning of the transport.
        # IOFindBSDRoot may occur on either side of the initial read.
        if position == 0 and reason == START:
            check(self.initial is None and not devices and not reads and obj >= root_handoff.MIN_VA,
                  "repeated or late first driver")
            self.initial = obj
            return
        check(position < len(self.sequence) and reason == self.sequence[position],
              f"unexpected {reason} at event {position}, devices {devices}, blocks {reads}")
        system = position < 2
        role = "SystemOS" if system else "OS"
        expected = self.slot if system or self.single else 61 - self.slot
        check(obj >= root_handoff.MIN_VA, "missing service")
        if reason == START:
            check(obj not in self.blocks and devices == len(self.blocks), "premature or repeated block start")
            self.blocks.append(obj)
            row = dict(event="start")
        elif reason == FIRST:
            # These are shared per-driver counters. Serial publication is
            # required so that no other block instance updates them here.
            sectors = counter("sectors", 8)
            mmio = counter("mmio_physical", 8)
            check(devices == (1 if system else 2) and sectors * 512 == WINDOWS[role]["size"]
                  and mmio == 0xa000000 + 512 * expected, "wrong device count, capacity or MMIO slot")
            if system:
                check(reads == 1 and self.initial == obj, "wrong initial block instance")
                self.blocks.append(obj)
            else:
                check(obj == self.blocks[-1], "wrong OS block instance")
            first = counter("first_sector_sha256", 32).to_bytes(32, "little").hex()
            row = dict(event="first_read", sectors=sectors, mmio=hex(mmio), first_sector=first,
                       entry_observed=not system or self.initial is not None)
        else:
            check(slot == expected and devices == 1 and self.blocks[0] in registered and obj in registered,
                  "SystemOS service or window not registered")
            uuids = [key for key, value in fields.items() if "UUID" in value
                     and value["UUID"] in (WINDOWS["SystemOS"]["uuid"], WINDOWS["OS"]["uuid"])]
            check(uuids == [obj] and fields[obj]["UUID"] == WINDOWS["SystemOS"]["uuid"],
                  "SystemOS does not uniquely precede OS")
            value = state(obj)
            check(value & (ACTIVE | INACTIVE) == ACTIVE and reads > 1, "SystemOS matching incomplete")
            row = dict(event="ready", state=value, uuid=fields[obj]["UUID"], slot=slot)
        self.events.append(dict(row, role=role, devices=devices, reads=reads))

    def finish(self, registered):
        check(len(self.events) == len(self.sequence) and len(self.blocks) == 2 and
              all(block in registered for block in self.blocks), "incomplete sequential publication")


def check_sectors(serial, media):
    observed = [row for row in serial["events"] if row["event"] == "first_read"]
    check([row["role"] for row in observed] == ["SystemOS", "OS"] and
          all(row["first_sector"] == media["volumes"][row["role"]]["first_sector"] for row in observed),
          "driver first sectors do not match the raw inputs")


class EarlyTrace:
    """One stream of real IOKit events, split at the firmware observer's root lookup stop."""

    def __init__(self, buffers=None):
        self.stream = None
        self.buffers = buffers

    def begin(self, request, info, image, stage5):
        from xnu_chain import memory_reader
        check(self.stream is None, "repeated publication observer")
        names = stage5.symbols(image)
        self.ioctl = root_handoff.callsite(image, names)
        reserved = {names[key] for key in ("IOFindBSDRoot", "panic", "unixnu_fileset_unmapped")}
        self.stream = _walk(request, memory_reader(request), image, names, info["order"], reserved,
                            self.ioctl, info["serial"], buffers=self.buffers)
        status = next(self.stream)
        check(isinstance(status, str) and status.startswith("T05"), "missing pre-root stop")
        return status

    def finish(self, reserved, ioctl, vfs=None):
        check(self.stream is not None and self.ioctl == ioctl, "different root observer")
        result = self.stream.send((set(reserved), vfs))
        self.stream.close()
        check(isinstance(result, dict), "missing volume publication")
        return result


def trace(request, read, image, names, order, reserved, ioctl, vfs=None):
    """Unordered volumes retain the existing IOFindBSDRoot observation interval."""
    result, = _walk(request, read, image, names, order, reserved, ioctl, None, vfs)
    return result


def _walk(request, read, image, names, order, reserved, ioctl, serial, vfs=None, *, buffers=None):
    """Leave the VM stopped at bsd_init's root ioctl for the existing audit."""
    def state(obj):
        return u32(obj + 72)

    def registers():
        return struct.unpack_from("<33Q", bytes.fromhex(request("g")))

    def point(pc, mode):
        check(root_handoff.MIN_VA <= pc < (1 << 64) - 4 and pc % 4 == 0 and pc not in reserved,
              "invalid or conflicting media breakpoint")
        check(request(f"{mode}1,{pc:x},4") == "OK", "media breakpoint failed")

    def u32(pointer):
        return struct.unpack("<I", read(pointer, 4))[0]

    def string(pointer, limit):
        data = read(pointer, limit)
        return data.split(b"\0", 1)[0].decode("ascii", "replace") if b"\0" in data else ""

    check("s" in request("vCont?").split(";")[1:], "QEMU per-CPU stepping required")
    lookup = names["IOFindBSDRoot"]
    fatal = {names[k] for k in ("panic", "unixnu_fileset_unmapped")}
    if serial is not None:
        entry = names["madrid_qemu_storage_start"]
        point(entry, "Z")
        status = request("c")
        thread(status)
        pc = registers()[32]
        point(entry, "z")
        if pc in fatal:
            yield status
            return
        check(pc == entry, "expected storage start before root lookup")
        start = None
    else:
        start = registers()
        check(start[32] == lookup and start[1] == 32, "unexpected BSD root arguments")
    prop, register = names[PROPERTY], names[REGISTER]
    select = root_handoff.direct_call(image, names, "IOFindBSDRoot", ROOT)
    check(read(names[STATE], len(GET_STATE)) == GET_STATE, "unexpected IOService::getState")
    # This build's string setter has one shared return. A breakpoint in a
    # caller can also fire on an unrelated invocation on another CPU.
    body = read(prop, 184)
    ret = bytes.fromhex("ff0f5fd6")
    check(body.endswith(ret) and body.count(ret) == 1, "unexpected string setter return")
    finish = prop + len(body) - 4
    stops = {prop, register, select, finish}
    check(len(stops) == 4, "overlapping media breakpoints")
    extra = {}
    if serial is not None:
        sequence = Sequence(order, serial)
        first_return = root_handoff.direct_call(image, names, START, FIRST) + 4
        serial["first_read_return"] = hex(first_return)
        extra = {names[key]: key for key in sequence.sequence}
        check(len(extra) == 3 and not stops.intersection(extra), "overlapping publication breakpoints")
        stops.update(extra)
        if buffers:
            buffers.arm(image, names, request, read, sequence.blocks)
            check(not buffers.sites.intersection(stops | reserved), "overlapping buffer stops")
            stops.update(buffers.sites)

    def counter(name, width):
        return int.from_bytes(read(names["native_virtio_" + name], width), "little")

    for pc in (prop, register):
        check(read(pc, 4) == bytes.fromhex("7f2303d5"), "unexpected IOService entry")
    for pc in stops:
        point(pc, "Z")

    properties, pending, registered = {}, {}, set()
    selection = None
    for _ in range(4096 if serial is not None else 1024):
        status = request("c")
        cpu = thread(status)
        regs = registers()
        obj, lr, sp, pc = regs[0], regs[30], regs[31], regs[32]
        if start is None and pc in fatal:
            yield status
            return
        if start is None and pc == lookup:
            check(regs[1] == 32, "unexpected BSD root arguments")
            start = regs
            serial["at_lookup"] = dict(events=len(sequence.events), start_seen=sequence.initial is not None,
                                       devices=counter("verified_devices", 4), reads=counter("verified_blocks", 8))
            # Return without resuming. Mu's observer reads the real lookup
            # registers, console and platform counters, then removes its stop.
            reserved, vfs = yield status
            check(not stops.intersection(reserved) and registers() == start, "root handoff changed the stop")
            continue
        if pc == select:
            check(start is not None, "early media selection")
            selection = (obj, string(start[0], start[1]), u32(start[2]), u32(start[3]))
            initial = snapshot(properties, registered, state, order, *selection[:2])
            point(select, "z")
            stops.remove(select)
            if vfs:
                check(not stops.intersection(vfs.sites), "VFS and media breakpoints overlap")
                for address in vfs.sites:
                    point(address, "Z")
            continue
        if vfs and pc in vfs.sites:
            check(selection, "VFS stop before media selection")
            point(pc, "z")
            vfs.visit(regs, cpu)
            continue
        if pc == ioctl:
            check(selection and not pending, "incomplete root selection or unfinished media property calls")
            for address in stops:
                point(address, "z")
            result = published(properties, registered, state, order, *selection)
            result["at_selection"] = initial
            if extra:
                sequence.finish(registered)
            yield result
            return
        check(pc in stops, "unplanned stop during volume publication")
        if buffers and pc in buffers.sites:
            buffers.visit(regs, counter("verified_blocks", 8))
        elif pc in extra:
            if extra[pc] == FIRST:
                check(lr == first_return, "first read outside NativeVirtioBlock::start")
            sequence.hit(extra[pc], regs[:3], properties, registered, state, counter)
        elif pc == prop:
            check(all(stack != sp for _, stack in pending), "reused live property stack")
            key = string(regs[1], 10)
            if key in ("UUID", "BSD Name"):
                check(lr not in stops and lr >= root_handoff.MIN_VA and lr % 4 == 0
                      and sp >= root_handoff.MIN_VA and sp % 16 == 0,
                      "invalid property return")
                pending[lr, sp] = obj, key, string(regs[2], 40)
        elif pc == register:
            registered.add(obj)
        point(pc, "z")
        step(request, cpu)
        after = registers()
        point(pc, "Z")
        if pc == finish:
            if any(stack == sp for _, stack in pending):
                check(after[31] == sp and after[0] == obj, "changed return state")
                record_return(properties, pending, after[32], sp, after[0])
        elif buffers and pc in buffers.sites:
            check(after[32] in buffers.next_pc[pc], "unexpected I/O continuation")
        else:
            check(after[32] == pc + 4, "unexpected media continuation")
    raise ValueError("BSD root selection not observed")

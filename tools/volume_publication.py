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


def trace(request, read, image, names, order, reserved, ioctl):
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
    start = registers()
    check(start[32] == names["IOFindBSDRoot"] and start[1] == 32, "unexpected BSD root arguments")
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
    for pc in (prop, register):
        check(read(pc, 4) == bytes.fromhex("7f2303d5"), "unexpected IOService entry")
    for pc in stops:
        point(pc, "Z")

    properties, pending, registered = {}, {}, set()
    selection = None
    for _ in range(1024):
        cpu = thread(request("c"))
        regs = registers()
        obj, lr, sp, pc = regs[0], regs[30], regs[31], regs[32]
        if pc == select:
            selection = (obj, string(start[0], start[1]), u32(start[2]), u32(start[3]))
            initial = snapshot(properties, registered, state, order, *selection[:2])
            point(select, "z")
            stops.remove(select)
            continue
        if pc == ioctl:
            check(selection and not pending, "incomplete root selection or unfinished media property calls")
            for address in stops:
                point(address, "z")
            result = published(properties, registered, state, order, *selection)
            result["at_selection"] = initial
            return result
        check(pc in stops, "unplanned stop during volume publication")
        if pc == prop:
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
        else:
            check(after[32] == pc + 4, "unexpected media continuation")
    raise ValueError("BSD root selection not observed")

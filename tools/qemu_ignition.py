"""Observe D93AP Image4 service matching and ignition in an unmodified QEMU guest."""
from dataclasses import dataclass
import re
import struct

from qemu_mount import counted_lines

MATCH = "__ZN9IOService15serviceMatchingEPKcP12OSDictionary"
WAIT = "__ZN9IOService22waitForMatchingServiceEP12OSDictionaryy"


@dataclass(frozen=True)
class Sites:
    oid: int
    handler: int
    frame_size: int
    dispatch_return: int
    close: int
    close_return: int
    gate: int
    gate_return: int
    service_name: int
    match: int
    service: int
    # Return addresses of serviceMatching and waitForMatchingService, in pairs.
    pairs: dict

    def addresses(self):
        return {self.handler, self.dispatch_return, self.close, self.gate,
                self.gate_return, self.match, self.service, *self.pairs, *self.pairs.values()}


def locate(image, symbols, layout):
    """Resolve sites from the emitted fileset and its own unstripped XNU."""
    from kc_image import Image, scan
    module = Image(image.data, image.entries["com.apple.security.AppleImage4"][1])
    delta = int(layout["new"], 16) - int(layout["old"], 16)

    def symbol(name):
        addr, = [a for a, names in symbols.items() if name in names]
        return addr + delta

    def string(name):
        section, = [s for s in module.sections if s["name"] == "__cstring"]
        raw = b"\0" + image.read(section["va"], section["size"])
        target = b"\0" + name + b"\0"
        if raw.count(target) != 1:
            raise ValueError("ambiguous Image4 string")
        return section["va"] + raw.index(target)

    def segment(name):
        s, = [s for s in module.segments if s["name"] == name]
        return range(s["va"], s["va"] + s["filesize"])

    data, text = segment("__DATA"), segment("__TEXT_EXEC")
    fixups = image.fixups()
    name = string(b"ignition_blob")
    field, = [a for a, f in fixups.items() if f[0] == name and a in data]
    # XNU 12377 sysctl_oid: oid_name at 40, oid_handler at 48.
    oid = field - 40
    handler = fixups[field + 8][0]
    if oid not in data or field + 15 not in data or handler not in text or handler + 255 not in text:
        raise ValueError("invalid Image4 sysctl bounds")
    # PACIBSP followed by SUB SP, SP, #imm. Relate this frame to the wait.
    pac, sub = struct.unpack("<II", image.read(handler, 8))
    frame_size = (sub >> 10) & 4095
    if pac != 0xd503237f or sub & 0xffc003ff != 0xd10003ff or not frame_size:
        raise ValueError("unexpected ignition handler frame")
    calls, refs, _ = scan(image.read(text.start, len(text)), text.start)
    targets = {pc: dest for pc, dest, link in calls if link}
    gate = symbol("_lck_mtx_gate_wait")
    close = symbol("_lck_mtx_gate_close")
    gate_pc, = [pc for pc, dest in targets.items() if dest == gate and handler <= pc < handler + 256]
    close_pc, = [pc for pc, dest in targets.items() if dest == close]

    # The authenticated indirect call in sysctl_root. Its return PC is shared
    # with other OIDs, so also require the entry OID, LR and matching SP below.
    root = symbol("_sysctl_root")
    end = min(a + delta for a in symbols if a + delta > root)
    code = image.read(root, end - root)
    ret, = [root + i + 4 for i in range(0, len(code), 4)
            if struct.unpack_from("<I", code, i)[0] & 0xfffffc00 == 0xd73f0800]

    service_name = string(b"IOAESAccelerator")
    match, service = symbol(MATCH), symbol(WAIT)
    pairs = {pc + 12: pc + 24 for pc, ref, kind in refs
             if ref == service_name and kind == "add" and targets.get(pc + 8) == match
             and targets.get(pc + 20) == service}
    if not pairs:
        raise ValueError("missing Image4 service call pair")
    return Sites(oid, handler, frame_size, ret, close, close_pc + 4, gate, gate_pc + 4,
                 service_name, match, service, pairs)


PC = re.compile(r"\s*PC=([0-9a-fA-F]+)\s+X00=([0-9a-fA-F]+)\s+X01=([0-9a-fA-F]+)\b")
FRAME = re.compile(r"\bX30=([0-9a-fA-F]+)\s+SP=([0-9a-fA-F]+)\b")


def frames(lines, addresses):
    pending = None
    for line, count in counted_lines(lines):
        if "PC=" in line:
            pc = PC.match(line)
            pending = None
            if pc and int(pc[1], 16) in addresses:
                pending = tuple(int(x, 16) for x in pc.groups())
        elif pending and (frame := FRAME.search(line)):
            yield (*pending, int(frame[1], 16), int(frame[2], 16), count)
            pending = None


def observe(lines, sites):
    """Track the first matching request. Never infer a return from elapsed time."""
    result = dict(ioaes_wait_svc=None, ioaes_return_nonnull=None,
                  ignition_svc=None, same_gate_wait=False, gate_return=False,
                  handler_errno=None)
    closed = set()
    matching = lookup = waiting = request = gate_sp = None
    for pc, x0, x1, lr, sp, count in frames(lines, sites.addresses()):
        if not sp:
            continue
        if pc == sites.close and lr == sites.close_return and x0 and x1:
            closed.add((x0, x1))
        elif pc == sites.match and x0 == sites.service_name and lr in sites.pairs:
            matching = (lr, sp)
        elif (pc, sp) == matching:
            lookup = (sites.pairs[pc], sp, x0) if x0 else None
            matching = None
        elif pc == sites.service and (lr, sp, x0) == lookup and result["ioaes_wait_svc"] is None:
            result["ioaes_wait_svc"] = count
            waiting = (lr, sp)
        elif (pc, sp) == waiting:
            result["ioaes_return_nonnull"] = bool(x0)
            waiting = None
        elif (pc == sites.handler and x0 == sites.oid and lr == sites.dispatch_return
              and count and request is None):
            result["ignition_svc"] = count
            request = sp
        elif (request and result["handler_errno"] is None and pc == sites.gate and lr == sites.gate_return
              and sp == request - sites.frame_size and (x0, x1) in closed):
            result["same_gate_wait"] = True
            gate_sp = sp
        elif pc == sites.gate_return and sp == gate_sp and result["handler_errno"] is None:
            result["gate_return"] = True
        elif pc == sites.dispatch_return and sp == request and result["handler_errno"] is None:
            result["handler_errno"] = x0 & 0xffffffff
        if result["handler_errno"] is not None and result["ioaes_return_nonnull"] is not None:
            break
    return result


def ignition_status(report):
    """Distinguish a pending service lookup from an observed failure or success."""
    if report["ioaes_wait_svc"] is None:
        return "lookup-not-seen"
    if report["ioaes_return_nonnull"] is None:
        return "waiting-for-service"
    if not report["ioaes_return_nonnull"]:
        return "service-returned-null"
    if report["ignition_svc"] is None:
        return "ignition-not-seen"
    if report["same_gate_wait"] and not report["gate_return"]:
        return "waiting-for-gate"
    if report["handler_errno"] is None:
        return "handler-pending"
    return "handler-error" if report["handler_errno"] else "handler-succeeded"

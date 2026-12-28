"""Observe the XNU init path in the one-CPU guest. Never export pointers or guest strings."""
import re
import struct

PATHS = ("/sbin/launchd", "/usr/appleinternal/sbin/launchd.development",
         "/usr/appleinternal/sbin/launchd.debug")
CALL = "_load_init_program_at_path"
EXTRA = ("_bsd_utaskbootstrap", "_vm_init_before_launchd", "_exec_mach_imgact",
         "_load_machfile", "_load_dylinker", "_thread_setentrypoint")
TRACE = re.compile(r"^Trace \d+: [^\[\n]+\[[\da-fA-F]+/([\da-fA-F]+)/", re.M)
USER = re.compile(r"^Exception return from AArch64 EL1 to AArch64 EL0 PC 0x[0-9a-fA-F]+\s*$", re.M)
TRAP = re.compile(r"^Taking exception \d+ \[[^]]+\] on CPU 0\s*$", re.M)


def sites(image):
    """Find BL returns in the actual DEVELOPMENT build, including fallback paths."""
    names = {s: pc for pc, group in image.symbols().items() for s in group}
    starts = image.function_starts()
    result = {}
    for caller, callee, label in (("_bsd_utaskbootstrap", "_proc_find", "init.lookup_return"),
                                  ("_load_init_program", CALL, "init.path_return"),
                                  ("_bsdinit_task", "_load_init_program", "init.loader_return")):
        start = names[caller]
        end = min(n for n in starts if n > start)
        for pc in range(start, end-4, 4):
            op, = struct.unpack("<I", image.read(pc, 4))
            if op >> 26 != 0x25:
                continue
            target = pc + (((op & 0x3ffffff) ^ 0x2000000) - 0x2000000)*4
            if target != names[callee]:
                continue
            # bsd_utaskbootstrap calls proc_find(1) immediately after mov w0, #1.
            # Successful exec can replace the original proc and update initproc.
            if callee == "_proc_find" and (pc == start or image.read(pc-4, 4) != struct.pack("<I", 0x52800020)):
                continue
            result[pc+4] = label
    return result


def path_name(image, pc):
    section = image.section(pc)
    if section and section["segment"] == "__TEXT" and section["name"] == "__cstring":
        for name in PATHS:
            raw = name.encode("ascii") + b"\0"
            if pc + len(raw) <= section["va"] + section["size"] and image.read(pc, len(raw)) == raw:
                return name
    return None


def user_transition(trace):
    # A return into EL0 may fault before the first instruction. A following
    # AArch64 SVC (ESR.EC 0x15) requires guest execution at the lower EL.
    first = USER.search(trace)
    if not first:
        return False, False
    for trap in TRAP.finditer(trace, first.end()):
        block = trace[trap.end():trap.end()+420].split("\nTaking exception", 1)[0]
        if re.search(r"\.\.\.from EL0 to EL1\b", block) and re.search(r"\.\.\.with ESR 0x15/", block):
            return True, True
    return True, False


def observe(image, trace, watch, initproc):
    """Pair init arguments with the exact return address and the XNU initproc pointer."""
    attempts = []
    active = None
    loader = bootstrap = None
    returned = user = syscall = False
    start = 0
    for event in TRACE.finditer(trace):
        pc = int(event[1], 16)
        name = watch.get(pc)
        if name not in ("init.lookup_return", "_load_init_program", CALL, "init.path_return", "init.loader_return"):
            continue
        block = trace[event.start():event.start()+1500].split("\nTrace ", 1)[0]
        regs = {key: int(value, 16) for key, value in
                re.findall(r"\b(PC|X0?[02]|X30)\s*=\s*([0-9a-fA-F]+)", block)}
        if regs.get("PC") != pc:
            continue
        x0 = regs.get("X00", regs.get("X0"))
        if name == "init.lookup_return":
            bootstrap = x0
        elif name == "_load_init_program":
            loader = x0
        elif name == CALL:
            active = regs.get("X30")
            path = path_name(image, regs.get("X02", regs.get("X2", 0)))
            attempts.append(dict(path=path, errno=None, initproc=bool(bootstrap and x0 == loader == bootstrap)))
        elif name == "init.path_return" and pc == active and x0 is not None:
            active = None
            attempts[-1]["errno"] = x0 & 0xffffffff
        elif name == "init.loader_return" and attempts and attempts[-1]["errno"] == 0:
            returned = True
            start = event.end()
            break
    if returned:
        user, syscall = user_transition(trace[start:])
    executed = bool(returned and attempts[-1]["initproc"] and attempts[-1]["path"] == PATHS[0])
    return dict(initproc_present=bool(initproc), pid1_found=bool(bootstrap), attempts=attempts, loader_returned=returned,
                release_exec=executed, entered_el0=user, el0_svc=syscall)

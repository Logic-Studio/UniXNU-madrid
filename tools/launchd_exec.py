"""Observe the native BSD init path and exec calls without writing guest state."""
import struct

from extract import check
from launchd_trace import USER_LIMIT, user_bytes
from root_handoff import MIN_VA, direct_call, direct_calls

PROGRAM = "load_init_program"
AT_PATH = "load_init_program_at_path"
EXEC = "__mac_execve"
STOPS = ("init_path", "init_exec", "init_exec_return", "init_path_return")
RELEASE = "/sbin/launchd"
CANDIDATES = ("/usr/appleinternal/sbin/launchd.debug",
              "/usr/appleinternal/sbin/launchd.development", RELEASE)
MAX_STOPS = len(STOPS) * len(CANDIDATES)


def candidate(read, address):
    """Keep only recognized D93AP names and never persist arbitrary guest strings."""
    check(address >= MIN_VA, "invalid init path pointer")
    for path in sorted(CANDIDATES, key=len):
        if read(address, len(path) + 1) == path.encode() + b"\0":
            return path
    raise ValueError("unknown init program path")


def confirm(record, authenticated):
    attempts = record["attempts"]
    if not authenticated:
        check(not attempts and "argv0" not in record, "init attempt before authenticated root")
        return False
    check(0 < len(attempts) <= len(CANDIDATES) and record.get("argv0") == RELEASE, "missing init arguments")
    previous = -1
    for row in attempts:
        step = CANDIDATES.index(row["path"])
        check(step > previous and row["site"] in record["path_calls"], "unexpected init path selection")
        previous = step
        error = row["path_errno"]
        check(type(error) is int and 0 <= error <= 0xffffffff and (error == 0) == (row["path"] == RELEASE),
              "init path did not reach release")
        if row["exec_entered"]:
            check(type(row["exec_errno"]) is int and row["exec_errno"] == error
                  and row["arguments_matched"] is True, "unpaired exec return")
        else:
            check(row["exec_errno"] is None and error != 0, "missing exec invocation")
    check(attempts[-1]["path"] == RELEASE, "missing release init program")
    return True


class Observer:
    def __init__(self, image, names, info, request, read, stops):
        self.request, self.read, self.stops = request, read, stops
        self.info, self.names = info, names
        paths = direct_calls(image, names, PROGRAM, AT_PATH)
        self.returns = {pc + 4: pc - names[PROGRAM] for pc in paths}
        self.exec_return = direct_call(image, names, AT_PATH, EXEC) + 4
        self.record = info["init_exec"] = dict(path_calls=sorted(self.returns.values()),
                                               exec_call=self.exec_return - 4 - names[AT_PATH], attempts=[])
        self.proc = self.frame = self.exec_frame = None
        self.complete = False

    def arm(self, pc, reason):
        check(pc >= MIN_VA and pc % 4 == 0 and pc not in self.stops and
              self.request(f"Z1,{pc:x},4") == "OK", "cannot observe " + reason)
        self.stops[pc] = reason

    def begin(self, proc):
        check(self.proc is None and self.info["apple_root_errno"] == 0 and proc and proc >= MIN_VA
              and self.info["init_trace"]["initproc_matched"], "unverified init process")
        self.proc = proc
        self.arm(self.names[AT_PATH], "init_path")

    def check_entrypoint(self):
        rows = self.record["attempts"]
        check(self.exec_frame is not None and rows and rows[-1]["path"] == RELEASE
              and rows[-1]["exec_entered"] and rows[-1]["exec_errno"] is None,
              "entrypoint outside release exec")

    def argv(self, regs):
        # The new thread can enter dyld before the original kernel thread leaves exec.
        rows = self.record["attempts"]
        check(rows and rows[-1]["path"] == RELEASE and rows[-1]["exec_entered"], "dyld without release exec")
        address, = struct.unpack_from("<Q", user_bytes(self.request, regs[31] + 16, 16))
        value = user_bytes(self.request, address, 16)
        check(value.startswith(RELEASE.encode() + b"\0"), "dyld argv[0] is not launchd")
        self.record["argv0"] = RELEASE

    def observe(self, event, regs):
        proc, param, pointer = regs[:3]
        lr, sp, pc = regs[30:33]
        check(self.proc and not self.complete and event in STOPS and sp >= MIN_VA and sp % 16 == 0,
              "unexpected init call frame")
        rows = self.record["attempts"]
        if event == "init_path":
            check(pc == self.names[AT_PATH] and proc == self.proc and lr in self.returns
                  and self.frame is None and 0 < param < USER_LIMIT and param % 16384 == 0, "wrong path caller")
            path = candidate(self.read, pointer)
            check(not rows or CANDIDATES.index(rows[-1]["path"]) < CANDIDATES.index(path),
                  "duplicate or reversed init program")
            rows.append(dict(path=path, site=self.returns[lr], exec_entered=False, exec_errno=None, path_errno=None))
            self.frame = (sp, lr)
            self.scratch = param
            self.arm(lr, "init_path_return")
            self.arm(self.names[EXEC], "init_exec")
            return
        check(rows and self.frame, "unpaired init event")
        row = rows[-1]
        if event == "init_exec":
            check(pc == self.names[EXEC] and proc == self.proc and lr == self.exec_return
                  and not row["exec_entered"] and sp <= param <= self.frame[0] - 32
                  and self.frame[0] - sp <= 16384 and not param % 8, "wrong exec caller")
            fname, argp, envp, mac = struct.unpack("<4Q", self.read(param, 32))
            first_arg = (self.scratch + len(row["path"]) + 8) & ~7
            check(fname == self.scratch and argp in (first_arg, first_arg + 8) and not envp and not mac,
                  "wrong exec argument block")
            row.update(exec_entered=True, arguments_matched=True)
            self.exec_frame = (sp, lr)
            self.arm(lr, "init_exec_return")
            return
        error = proc & 0xffffffff
        if event == "init_exec_return":
            check(self.exec_frame == (sp, pc), "wrong exec return")
            row["exec_errno"] = error
            self.exec_frame = None
            return
        check(self.frame == (sp, pc) and self.exec_frame is None, "wrong init path return")
        if row["exec_entered"]:
            check(row["exec_errno"] == error, "exec and path results differ")
        else:
            # copyout can fail before the call into exec. Retire its unused stop.
            target = self.names[EXEC]
            check(error and self.stops.pop(target, None) == "init_exec"
                  and self.request(f"z1,{target:x},4") == "OK", "missing exec invocation")
        row["path_errno"] = error
        self.frame = None
        if error:
            if row["path"] != RELEASE:
                self.arm(self.names[AT_PATH], "init_path")
        else:
            check(row["path"] == RELEASE, "unexpected alternate init program")
            self.complete = True

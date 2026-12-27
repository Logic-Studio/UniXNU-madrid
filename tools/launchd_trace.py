"""Observe init's real dyld stack and first launchd instruction on the Madrid QEMU chain."""
import hashlib
import json
from pathlib import Path
import struct

import dyld_entry as dyld
from extract import check
from root_media import WINDOWS
from root_handoff import MIN_VA

REFERENCE = Path(__file__).resolve().parents[1] / "evidence/launchd-media.json"
USER_LIMIT = 1 << 48
STOPS = ("load_init_program", "thread_setentrypoint", "dyld_entry", "dyld_next", "launchd_main", "launchd_next")


def identity():
    description = json.loads(REFERENCE.read_bytes())
    check(description["volumes"] == {k: v["sha256"] for k, v in WINDOWS.items()} and
          description["build"] == "24A446" and description["inspection"] == "offline",
          "wrong launchd reference")
    return description["launchd"]


def user_bytes(request, addr, size, *, optional=False):
    check(0 < addr < USER_LIMIT - size and size in (16, 32), "user memory bounds")
    raw = request(f"m{addr:x},{size:x}")
    if optional and len(raw) == 3 and raw[0] == "E" and all(c in "0123456789abcdefABCDEF" for c in raw[1:]):
        return None
    check(len(raw) == 2 * size and all(c in "0123456789abcdefABCDEF" for c in raw),
          "unreadable user memory")
    return bytes.fromhex(raw)


def confirm_loader(record, loader):
    base = record["dyld_pc"] - loader["entry_offset"]
    check(record["entry_caller_matched"] is True and 0 < base < USER_LIMIT
          and base % dyld.PAGE == 0 and record["dyld_next_pc"] == record["dyld_pc"] + 4
          and record["dyld_pc"] + dyld.WINDOW <= USER_LIMIT, "invalid initial dyld mapping")
    digest = record["dyld_entry32_sha256"]
    check(digest is None or digest == loader["entry32_sha256"], "unexpected dyld entry bytes")
    return True if digest is not None else None


def confirm(record, target, loader):
    check(record["initproc_matched"] and record["events"] == list(STOPS), "incomplete init trace")
    check(record["main_header"] > 0 and record["main_header"] % 16384 == 0
          and 0 < record["argc"] < 4096 and record["dyld_pc"] == record["entrypoint"]
          and 0 < record["dyld_pc"] < USER_LIMIT and record["dyld_pc"] % 4 == 0,
          "inconsistent dyld handoff")
    check(0 < record["main_pc"] == record["main_header"] + target["entry_offset"]
          and record["next_pc"] == record["main_pc"] + 4 < USER_LIMIT
          and record["levels"] == [0, 0, 0, 0], "missing EL0 first instruction")
    check(all(record[key] == target[key] for key in ("header_sha256", "entry_sha256")),
          "user image differs from D93AP launchd")
    return confirm_loader(record, loader)


class Observer:
    """Use hardware stops and bounded reads. The guest keeps all its original mappings."""

    def __init__(self, info, request, names, pending, entry_return):
        self.info, self.request, self.names, self.pending = info, request, names, pending
        self.target, self.loader = identity(), dyld.reference()
        self.entry_return = entry_return
        self.record = info["init_trace"] = dict(events=[], levels=[])
        self.expected = names["load_init_program"]

    def arm(self, addr, label):
        check(addr not in self.pending and addr > 0 and not addr % 4, "bad init stop")
        check(self.request(f"Z1,{addr:x},4") == "OK", "cannot observe " + label)
        self.pending[addr] = label
        self.expected = addr

    def observe(self, reason, packet, lookup_proc=None):
        r = self.record
        pc, pstate = struct.unpack_from("<QI", packet, 32 * 8)
        index = len(r["events"])
        check(index < len(STOPS) and reason == STOPS[index] and pc == self.expected, "wrong init stop")
        r["events"].append(reason)
        if index >= 2:
            check((pstate & 15) == 0 and 0 < pc < USER_LIMIT, "expected EL0")
            r["levels"].append(0)
        if reason == "load_init_program":
            proc, = struct.unpack_from("<Q", packet)
            check(self.info["apple_root_errno"] == 0 and MIN_VA <= proc == lookup_proc,
                  "load_init_program had no authenticated initproc")
            r["initproc_matched"] = True
            self.arm(self.names["thread_setentrypoint"], "thread_setentrypoint")
        elif reason == "thread_setentrypoint":
            thread, entry = struct.unpack_from("<QQ", packet)
            lr, = struct.unpack_from("<Q", packet, 30 * 8)
            check(lr == self.entry_return >= MIN_VA, "wrong entrypoint caller")
            base = entry - self.loader["entry_offset"]
            check(thread >= MIN_VA and 0 < base and base % dyld.PAGE == 0
                  and entry + dyld.WINDOW < USER_LIMIT, "unexpected dyld offset")
            r.update(entrypoint=entry, entry_caller_matched=True)
            self.arm(entry, "dyld_entry")
        elif reason == "dyld_entry":
            sp, = struct.unpack_from("<Q", packet, 31 * 8)
            base, argc = struct.unpack("<QQ", user_bytes(self.request, sp, 16))
            target = base + self.target["entry_offset"]
            check(0 < base < target < USER_LIMIT - 16 and not base % 16384 and 0 < argc < 4096,
                  "invalid startup Mach header or argc")
            r.update(dyld_pc=pc, main_header=base, argc=argc)
            self.arm(pc + 4, "dyld_next")
        elif reason == "dyld_next":
            # The initial loader may unmap itself after switching to the shared cache.
            data = user_bytes(self.request, r["dyld_pc"], dyld.WINDOW, optional=True)
            r.update(dyld_next_pc=pc, dyld_entry32_sha256=hashlib.sha256(data).hexdigest() if data else None)
            confirm_loader(r, self.loader)
            self.arm(r["main_header"] + self.target["entry_offset"], "launchd_main")
        elif reason == "launchd_main":
            r["main_pc"] = pc
            self.arm(pc + 4, "launchd_next")
        else:
            # Read after the first instruction faulted in, as in UniXNU gdb-stop.py.
            r["next_pc"] = pc
            r["header_sha256"] = hashlib.sha256(user_bytes(self.request, r["main_header"], 32)).hexdigest()
            r["entry_sha256"] = hashlib.sha256(user_bytes(self.request, r["main_pc"], 16)).hexdigest()
            confirm(r, self.target, self.loader)
            self.info["launchd_observed"] = True

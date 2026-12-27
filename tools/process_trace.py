"""Observe BSD process identity at existing QEMU stops using that build's own field offsets."""
import hashlib
import json
import re

from extract import check
import launchd_trace
import process_layout
from root_handoff import MIN_VA
import stage5

WIDTHS = {"proc": (8, 8, 4, 8, 4, 1, 17), "proc_ro": (8, 8, 4, 4, 4)}
BOOTSTRAP = ("bsd_utaskbootstrap", "bsdinit_task")
BOUND = 256
LOOKUPS = ("proc_find_call", "proc_find_return", "current_proc_call", "current_proc_return")


class Bootstrap:
    """Correlate natural BSD lookup results, never interpret the signed initproc storage as a pointer."""

    def __init__(self, image, names, info):
        from root_handoff import direct_call
        self.report = info["bsd_bootstrap"] = {"sites": {}, "lookups": []}
        self.sites = {}
        self.address = self.frame = None
        for caller, callee in zip(BOOTSTRAP, ("proc_find", "current_proc"), strict=True):
            pc = direct_call(image, names, caller, callee)
            self.report["sites"][callee] = pc - names[caller]
            self.sites[pc] = callee + "_call"
            self.sites[pc + 4] = callee + "_return"
        check(list(self.sites.values()) == list(LOOKUPS), "duplicate BSD call sites")

    def arm(self, request, breaks):
        for pc, label in self.sites.items():
            check(pc not in breaks and request(f"Z1,{pc:x},4") == "OK", "watch " + label)
            breaks[pc] = label

    def observe(self, event, regs):
        events = self.report["lookups"]
        index = len(events)
        sp, pc = regs[31:33]
        check(index < len(LOOKUPS) and event == LOOKUPS[index] and self.sites.get(pc) == event
              and sp >= MIN_VA and sp % 16 == 0, "wrong BSD lookup")
        if index % 2 == 0:
            if event == "proc_find_call":
                check(regs[0] & 0xffffffff == 1, "bootstrap did not request PID 1")
            self.frame = (sp, pc + 4)
        else:
            check((sp, pc) == self.frame and regs[0] >= MIN_VA and not regs[0] % 8, "bad BSD return")
            if event == "proc_find_return":
                self.address = regs[0]
            else:
                check(regs[0] == self.address, "current process differs from proc_find(1)")
                self.report["same_process"] = True
            self.frame = None
        events.append(event)

    def identity(self, present):
        check(self.address and present and self.report["lookups"] == list(LOOKUPS)
              and self.report.get("same_process"), "unconfirmed init process")
        return self.address


MOUNT_WIDTHS = {"mount": (8, 8, 4, 16, 1024, 1024, 8), "vnode": (4, 1, 4)}
VFS_WIDTHS = {**MOUNT_WIDTHS, "vfs_attr": (8, 8, 4, 4)}


def validate(record, native, *, mounts=False):
    schema, widths = (process_layout.MOUNT_FIELDS, MOUNT_WIDTHS) if mounts else (process_layout.FIELDS, WIDTHS)
    check(record["kernel"] == native and record["page_bytes"] == 16384, "layout and native kernel disagree")
    for key in ("record", "source", "kernel"):
        check(re.fullmatch("[0-9a-f]{64}", record[key]), "invalid BSD build hash")
    fields = record["fields"]
    # Earlier native archives contain mount and vnode only. Never infer the
    # offset of a missing volume capability from another build.
    if mounts and "vfs_attr" in fields:
        schema, widths = process_layout.VFS_FIELDS, VFS_WIDTHS
    check(fields.keys() == schema.keys(), "wrong BSD records")
    for name, keys in schema.items():
        group = fields[name]
        check(group.keys() == {*keys, "size"} and type(group["size"]) is int and 0 < group["size"] <= 65536,
              "wrong BSD field set")
        end = 0
        for key, width in zip(keys, widths[name], strict=True):
            off, n = group[key]
            check(type(off) is int and type(n) is int and n == width and end <= off <= group["size"] - n
                  and (n not in (4, 8) or off % n == 0), "bad offset or width: " + key)
            end = off + n
    if mounts and "vfs_attr" in fields:
        attr = fields["vfs_attr"]
        check(attr["size"] <= 16384 and attr["f_supported"][0] == 0 and attr["f_active"][0] == 8 and
              attr["f_capabilities.valid[0]"][0] == attr["f_capabilities.capabilities[0]"][0] + 16,
              "unexpected volume attribute layout")


def layout(kernel, meta, *, mounts=False):
    # Stage 6 has already tied this artifact to the KC, configuration and upstream.
    name = "mount-layout.json" if mounts else "process-layout.json"
    stage5.check_build(kernel, meta["upstream"], [name, "kernel.macho", "kernel.json"])
    raw = (kernel / name).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    check((kernel / "SHA256SUMS").read_text().splitlines().count(digest + "  " + name) == 1,
          "unmatched BSD layout")
    record = json.loads(raw)
    validate(record, meta["inputs"]["native_sha256"], mounts=mounts)
    return dict(record, sha256=digest)


def sample(read, names, fields, event, expected_init=None):
    """Bound both the linked-list walk and every read. Do not export kernel pointers."""
    def fetch(address, size):
        check(MIN_VA <= address <= 2**64 - size and 0 < size <= 64, "invalid process field")
        buf = read(address, size)
        check(len(buf) == size, "truncated process field")
        return buf

    def symbol(key, size=8):
        return int.from_bytes(fetch(names[key], size), "little")

    def field(address, group, key):
        offset, size = fields[group][key]
        return fetch(address + offset, size)

    def value(address, group, key):
        return int.from_bytes(field(address, group, key), "little")

    kernel, init_present, node = symbol("kernproc"), bool(symbol("initproc")), symbol("allproc")
    count = symbol("nprocs", 4)
    rows, seen, unique = {}, set(), set()
    while node:
        check(len(seen) < BOUND and node >= MIN_VA and node % 8 == 0 and node not in seen,
              "invalid allproc link or walk limit")
        seen.add(node)
        ro = value(node, "proc", "p_proc_ro")
        check(ro >= MIN_VA and ro % 8 == 0 and value(ro, "proc_ro", "pr_proc") == node,
              "proc_ro backlink mismatch")
        pid = value(node, "proc", "p_pid")
        uid = value(ro, "proc_ro", "p_uniqueid")
        check(pid < 2**31 and pid not in rows and uid not in unique, "duplicate process identity")
        check((pid == 0) == (kernel == node), "wrong kernproc")
        if pid == 1 and expected_init is not None:
            check(node == expected_init, "PID 1 differs from native lookup")
        unique.add(uid)
        # Keep only PID 0/1 metadata. nprocs can include transitions absent from allproc.
        row = rows[pid] = {}
        if pid in (0, 1):
            raw = field(node, "proc", "p_comm")
            check(b"\0" in raw, "unterminated command name")
            row.update(comm=raw.split(b"\0", 1)[0].decode("ascii"), pid=pid,
                       stat=value(node, "proc", "p_stat"), ppid=value(node, "proc", "p_ppid"),
                       parent_unique=value(node, "proc", "p_puniqueid"), unique=uid,
                       version=value(ro, "proc_ro", "p_idversion"),
                       original_parent=value(ro, "proc_ro", "p_orig_ppid"),
                       original_version=value(ro, "proc_ro", "p_orig_ppidversion"))
        node = value(node, "proc", "p_list.le_next")
    check(kernel in seen and rows[0]["comm"] == "kernel_task" and init_present == (1 in rows)
          and (expected_init is None or 1 in rows),
          "BSD globals missing from allproc")
    return dict(event=event, nprocs=count, listed=len(rows), kernel=rows[0], init=rows.get(1))


def confirm(info):
    """Check process lineage separately from proof of dyld and launchd execution."""
    records = info["process_samples"]
    expected = ["IOFindBSDRoot"] + [item["event"] for item in info["storage_events"]
                                    if item["event"] in ("root_audit", "panic", *BOOTSTRAP, *launchd_trace.STOPS[:2])]
    check([row["event"] for row in records] == expected, "missing BSD samples")
    kernel = records[0]["kernel"]
    check(kernel["pid"] == 0 and kernel["comm"] == "kernel_task" and
          all(r["kernel"]["unique"] == kernel["unique"] for r in records), "wrong kernel identity")
    if info["apple_root_errno"]:
        check(expected == ["IOFindBSDRoot", "root_audit", "panic"] and
              all(row["init"] is None for row in records) and
              info["init_trace"]["initproc_present_at_root_audit"] is False, "unexpected PID 1 on refusal")
        return False
    check(expected == ["IOFindBSDRoot", "root_audit", *BOOTSTRAP, *launchd_trace.STOPS[:2]],
          "missing BSD init transition")
    first = records[3]["init"]
    check(all(r["init"] is None for r in records[:3]) and first and first["unique"] and
          records[4]["init"] and records[4]["init"]["comm"] == "init", "missing original bootstrap process")
    for row in records[3:]:
        proc = row["init"]
        check(proc and proc["pid"] == 1 and proc["unique"] == first["unique"] and
              proc["ppid"] == proc["original_parent"] == 0 and proc["parent_unique"] == kernel["unique"] and
              proc["original_version"] == kernel["version"], "PID reuse or unexpected original parent")
    check(info["bsd_bootstrap"]["lookups"] == list(LOOKUPS) and info["bsd_bootstrap"]["same_process"]
          and info["init_trace"]["initproc_matched"] is True and info["launchd_observed"] is True,
          "PID 1 alone cannot confirm launchd")
    return True

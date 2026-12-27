"""Read-only stops for the storage experiment, separate from root acceptance."""
import re
import struct

from extract import check
import root_handoff
import launchd_trace
import launchd_exec
import compression_status
import process_trace
from root_media import WINDOWS

FIELDS = dict.fromkeys(("madrid_qemu_aes_phase", "madrid_qemu_aes_error", "native_aes_registered",
                        "native_aes_kat_status", "native_aes_interface_status", "native_aes_local_hw_key_uses",
                        "madrid_qemu_storage_phase", "madrid_qemu_storage_error",
                        "native_virtio_verified_devices", "native_virtio_integrity_failures",
                        "native_virtio_ambiguous_policies", "native_virtio_read_requests",
                        "native_virtio_read_failures", "native_virtio_ready",
                        "native_verified_block_root_uuid_match", "native_owner_root_apple_autherr",
                        "native_owner_root_decision", "native_owner_root_readonly",
                        "native_owner_root_mount_device", "native_owner_root_selected_device",
                        "native_owner_root_trust_enabled"), 4)
FIELDS.update(native_virtio_verified_blocks=8, verified_root_policy_count=8)


def ignition(kernel):
    """Find the named sysctl through its registered oid, with no fixed code address."""
    from kc_image import Image
    image = Image(kernel.read_bytes())
    module = Image(image.data, image.entries["com.apple.security.AppleImage4"][1])
    strings, = [sec for sec in module.sections if sec["name"] == "__cstring"]
    buf = b"\0" + image.read(strings["va"], strings["size"])
    target = b"\0ignition_blob\0"
    check(buf.count(target) == 1, "ambiguous sysctl")
    name = strings["va"] + buf.index(target)
    segments = {sec["name"]: range(sec["va"], sec["va"] + sec["filesize"]) for sec in module.segments}
    pointers = image.fixups()
    field, = [a for a, f in pointers.items() if f[0] == name and a in segments["__DATA"]]
    handler = pointers[field + 8][0]
    check(field - 40 in segments["__DATA"] and field + 15 in segments["__DATA"] and
          handler in segments["__TEXT_EXEC"] and handler % 4 == 0, "Image4 sysctl layout")
    return handler


def console(read, names):
    magic, size, pos, _, buffer = struct.unpack("<IIIIQ", read(names["msgbuf"], 24))
    check(magic == 0x63061 and 0 < size <= 1 << 20 and pos < size, "msgbuf")
    raw = b"".join(read(buffer + i, min(2048, size - i)) for i in range(0, size, 2048))
    return raw[pos:].strip(b"\0") + raw[:pos]


def audit(counts, args):
    """Reconcile x0-x2 at the official checkpoint with the globals written by bsd_init."""
    check(counts["native_owner_root_trust_enabled"] == 0, "unexpected root trust override")
    check(args == [counts["native_owner_root_apple_autherr"], counts["native_owner_root_decision"],
                   counts["native_owner_root_mount_device"]], "root audit arguments disagree")
    check(0 <= args[0] < 256 and args[2] != 0xffffffff and
          args[2] == counts["native_owner_root_selected_device"], "wrong root device")
    return args[0]


def audit_counters(info):
    """Retain the root evidence even when more disk reads follow before the final stop."""
    current = info["counts"]
    if "audit_storage" not in info:
        return current  # Historical records only contain the last sample.
    initial = info["audit_storage"]["counts"]
    for field in ("native_virtio_read_requests", "native_virtio_verified_blocks"):
        check(0 < initial[field] <= current[field], "storage counters moved back after root audit")
    check(audit(initial, info["audit"]) == audit(current, info["audit"]), "changed root observation")
    return initial


def assess(info):
    """Only validate the observations. A recorded EAUTH is a boot failure."""
    expected = {"native_aes_registered": 1, "madrid_qemu_aes_phase": 6, "madrid_qemu_aes_error": 0,
                "native_aes_kat_status": 1, "native_aes_interface_status": 1, "native_aes_local_hw_key_uses": 0,
                "madrid_qemu_storage_phase": 6, "madrid_qemu_storage_error": 0, "native_virtio_ready": 1,
                "native_virtio_verified_devices": len(info["order"]), "verified_root_policy_count": 2,
                "native_virtio_integrity_failures": 0, "native_virtio_ambiguous_policies": 0,
                "native_virtio_read_failures": 0, "native_verified_block_root_uuid_match": 1,
                "native_owner_root_readonly": 1, "native_owner_root_decision": 1}
    counts = info["counts"]
    initial = audit_counters(info)
    for key, value in expected.items():
        check(initial[key] == counts[key] == value, "storage checkpoint failed: " + key)
    check(counts["native_virtio_read_requests"] > 0 and counts["native_virtio_verified_blocks"] > 0,
          "no authenticated reads")
    check(info["root_lookup_verified"] and info["os_mounted"] and info["root_hash_import_seen"]
          and info["root_auth_requested"], "incomplete original APFS mount or boot chain")
    events = [row["event"] for row in info["storage_events"]]
    check(events[0] == "root_audit" and info["apple_root_errno"] == audit(counts, info["audit"]),
          "missing original root result")
    loader_confirmed = None
    if info["apple_root_errno"]:
        check(events == ["root_audit", "panic"] and
              info["panic_format"].startswith("rootvp not authenticated after mounting")
              and info["ignition_errno"] is None and info["launchd_observed"] is False, "inconsistent refusal")
    else:
        check("panic" not in events and
              [e for e in events if e.startswith("ignition_")] == ["ignition_blob", "ignition_return"]
              and info["ignition_errno"] is not None, "missing Image4 return")
        check(info["launchd_observed"] is True and
              [e for e in events if e in launchd_trace.STOPS] == list(launchd_trace.STOPS),
              "missing first launchd instruction")
        loader_confirmed = launchd_trace.confirm(info["init_trace"], launchd_trace.identity(),
                                                 launchd_trace.dyld.reference())
    return {"read_only_transport": True, "apple_root_authenticated": info["apple_root_errno"] == 0,
            "dyld_entry_confirmed": loader_confirmed,
            "ignition_success": info["ignition_errno"] == 0,
            "load_init_program_observed": "load_init_program" in events}


def security_log(log):
    """Only classify records that XNU actually printed on this boot."""
    return {
        "model": "AMFI: queried model name from device tree: iPhone17,1" in log,
        "vm": "AMFI: Booted in a VM" in log,
        "pmgr_panic": "AMFI: No PMGR?" in log,
        "trust_cache_modules": re.findall(r"loaded external trust cache module: (\d+)", log),
        "nonce_slot_read_enoent": log.count("failed to read nonce slot data: 2"),
        "magazine_write_erofs": log.count("magazine data cannot be written: 30"),
        "asmb_setup_error": "Image4: unable to setup /chosen/asmb node" in log,
    }


def container_record(read, names):
    def field(key, width, index=0):
        return read(names["madrid_userdata_" + key] + index * width, width)

    def number(key, index=0, width=8):
        return int.from_bytes(field(key, width, index), "little")

    return dict(header_verified=number("header_verified", width=4),
                manifest_sha256=field("header_sha256", 32).hex(), capacity=number("capacity"),
                windows=[dict(name=role, offset=number("offset", i), reads=number("requests", i),
                              bytes=number("bytes", i)) for i, role in enumerate(("OS", "SystemOS"))])


def sample_storage(info, read, names, *, at_audit=False):
    """Read all counters at a stopped PC, including the final successful or panic stop."""
    measured = dict(counts={k: int.from_bytes(read(names[k], n), "little") for k, n in FIELDS.items()})
    if info.get("serial", {}).get("single_device"):
        measured["container"] = container_record(read, names)
    if at_audit:
        check("audit_storage" not in info, "repeated root audit")
        info["audit_storage"] = measured
    info.update(measured)


def inspect_root(out, observe_publication=False, early=None, root_io=None):
    from xnu_chain import memory_reader

    def probe(request, info, image, s):
        import volume_publication
        names = s.symbols(image)
        read = memory_reader(request)
        info["live_inputs"] = root_handoff.installed(read, names, info["handoff"], image)
        call = root_handoff.callsite(image, names)
        vfs = None
        if "mount_layout" in info:
            import root_vfs
            check(observe_publication, "mount observation requires IOKit publication")
            vfs = root_vfs.Observer(image, names, read, info)
        pending = None
        breaks = {names[key]: key for key in ("panic", "unixnu_fileset_unmapped")}
        for address, marker in ((call, "ioctl_call"), (call + 4, "ioctl_return"),
                                (names["native_owner_root_checkpoint"], "root_audit"),
                                (names["load_init_program"], "load_init_program"),
                                (ignition(image), "ignition_blob")):
            check(address not in breaks and request(f"Z1,{address:x},4") == "OK", "watch " + marker)
            breaks[address] = marker
        info["storage_events"] = []
        info.update(apple_root_errno=None, ignition_errno=None, launchd_observed=None)
        entry_return = root_handoff.direct_call(image, names, "activate_exec_state", "thread_setentrypoint") + 4
        init = launchd_trace.Observer(info, request, names, breaks, entry_return)
        bootstrap = process_trace.Bootstrap(image, names, info)
        fields = info.get("process_layout", {}).get("fields")
        program = launchd_exec.Observer(image, names, info, request, read, breaks) if fields else None

        def finished():
            if info["launchd_observed"] and info["ignition_errno"] is not None and (not program or program.complete):
                sample_storage(info, read, names)
                return True
            return False

        if fields:
            info["process_samples"] = [process_trace.sample(read, names, fields, "IOFindBSDRoot")]
            for marker in process_trace.BOOTSTRAP:
                addr = names[marker]
                check(addr not in breaks and request(f"Z1,{addr:x},4") == "OK", "watch " + marker)
                breaks[addr] = marker
        # Two ioctl stops, root audit, bootstrap, PID lookups, ignition, init stops and panic.
        extra = launchd_exec.MAX_STOPS if program else 0
        for index in range(9 + len(launchd_trace.STOPS) + len(process_trace.LOOKUPS) + extra):
            if index == 0 and early is not None:
                info["publication"] = early.finish(breaks, call, vfs)
            elif index == 0 and observe_publication:
                info["publication"] = volume_publication.trace(request, read, image, names, info["order"],
                                                               breaks, call, vfs)
            else:
                status = request("c")
                check(status.startswith("T05"), "unplanned stop " + status[:20])
            packet = bytes.fromhex(request("g"))
            regs = struct.unpack_from("<33Q", packet)
            pc = regs[32]
            check(pc in breaks, "stop outside the expected trace")
            reason = breaks.pop(pc)
            if reason in ("ioctl_call", "ioctl_return"):
                vnode, = struct.unpack("<Q", read(names["rootvnode"], 8))
                if reason == "ioctl_call":
                    pending = root_handoff.entry(regs, vnode, names["vfs_context0"])
                else:
                    info["root_ioctl"] = root_handoff.returned(regs, vnode, pending)
                    pending = None
                if vfs:
                    vfs.snapshot(reason, vnode)
                if root_io is not None:
                    from virtio_queues import IO_COUNTERS
                    check(vfs is not None, "root I/O requires a VFS observation")
                    counts = {key: int.from_bytes(read(names[key], FIELDS[key]), "little") for key in IO_COUNTERS}
                    single = info.get("serial", {}).get("single_device", False)
                    root_io.snapshot(info, reason, counts, container_record(read, names) if single else None)
                check(request(f"z1,{pc:x},4") == "OK", "remove " + reason)
                continue
            if reason in launchd_exec.STOPS:
                check(program and request(f"z1,{pc:x},4") == "OK", "retire " + reason)
                program.observe(reason, regs)
                if finished():
                    return
                continue
            if reason in process_trace.LOOKUPS:
                check(info["apple_root_errno"] == 0, "BSD lookup before root audit")
                bootstrap.observe(reason, regs)
                check(request(f"z1,{pc:x},4") == "OK", "retire " + reason)
                continue
            info["storage_events"].append(dict(pc=hex(pc), event=reason))
            if fields and reason in ("root_audit", "panic", *process_trace.BOOTSTRAP, *launchd_trace.STOPS[:2]):
                expected = bootstrap.address if reason in ("bsdinit_task", "load_init_program") else None
                info["process_samples"].append(process_trace.sample(read, names, fields, reason, expected))
            if reason in process_trace.BOOTSTRAP:
                check(info["apple_root_errno"] == 0, "bootstrap before authenticated root")
                check(request(f"z1,{pc:x},4") == "OK", "retire " + reason)
                continue
            if reason in launchd_trace.STOPS:
                check(request(f"z1,{pc:x},4") == "OK", "retire " + reason)
                proc = bootstrap.identity(any(read(names["initproc"], 8))) if reason == "load_init_program" else None
                if program and reason == "thread_setentrypoint":
                    program.check_entrypoint()
                init.observe(reason, packet, proc)
                if program and reason == "load_init_program":
                    program.begin(proc)
                if program and reason == "dyld_entry":
                    program.argv(regs)
                if finished():
                    return
                continue
            if reason == "root_audit":
                info["compression"] = compression_status.inspect(read, image, names)
                info["init_trace"]["initproc_present_at_root_audit"] = any(read(names["initproc"], 8))
            if reason in ("ignition_blob", "ignition_return"):
                check(info["apple_root_errno"] == 0, "ignition before successful root audit")
                check(request(f"z1,{pc:x},4") == "OK", "retire " + reason)
                if reason == "ignition_blob":
                    ret, stack = regs[30:32]
                    check(0xfffffff000000000 <= ret < 2**64 - 4 and ret % 4 == 0 and ret not in breaks,
                          "invalid return address")
                    check(request(f"Z1,{ret:x},4") == "OK", "watch sysctl return")
                    breaks[ret] = "ignition_return"
                else:
                    check(regs[31] == stack, "unrelated sysctl return")
                    info["ignition_errno"] = regs[0] & 0xffffffff
                    if finished():
                        return
                continue
            sample_storage(info, read, names, at_audit=reason == "root_audit")
            data = console(read, names)
            (out / "storage.log").write_bytes(data)
            log = data.decode("utf8", "replace")
            info["security_log"] = security_log(log)
            roots = re.findall(r"BSD root: (disk[0-9]+s[0-9]+),", log)
            root = roots[0] if len(roots) == 1 else None
            info["bsd_volume"] = root
            info["os_mounted"] = bool(root and f" {root} vol-uuid: {WINDOWS['OS']['uuid']} " in log
                                      and f" {root} mount-complete volume Rave24A446.D93OS," in log)
            info["root_hash_import_seen"] = "import_iboot_forwarded_roothash:" in log
            info["snapshot_lookup_enoent"] = bool(root and
                f" {root} failed to find named root snapshot: No such file or directory (2)" in log)
            info["root_auth_requested"] = bool(root and
                f" {root} Root Volume, root hash authentication is required" in log)
            if reason == "panic":
                if [e["event"] for e in info["storage_events"]] == ["root_audit", "panic"]:
                    info["launchd_observed"] = False
                if 0xfffffff000000000 <= regs[0] < 2**64 - 128:
                    msg = read(regs[0], 128).split(b"\0", 1)[0].decode("ascii", "replace")
                    info["panic_format"] = msg
                print(reason, info.get("panic_format"), info["counts"], flush=True)
                return
            check(reason != "unixnu_fileset_unmapped", "unbound import invoked")
            check(request(f"z1,{pc:x},4") == "OK", "remove " + reason)
            if reason == "root_audit":
                if observe_publication:
                    volume_publication.confirm(info["publication"], info["order"], root, info["counts"])
                info["audit"] = [v & 0xffffffff for v in regs[:3]]
                info["apple_root_errno"] = audit(info["counts"], info["audit"])
                if info["apple_root_errno"] == 0:
                    bootstrap.arm(request, breaks)
                check("root_ioctl" in info and pending is None and
                      info["root_ioctl"]["errno"] == info["apple_root_errno"], "missing or inconsistent return")
        raise ValueError("storage stop limit")

    return probe

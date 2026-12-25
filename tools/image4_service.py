"""Observe the original D93AP AppleImage4 client and the QEMU-only AES provider."""
import json

from image4_registration import LEGACY
from kernel_platform import TRAP
from official_boot import handoff, require, run, sha, verify_mmu
from platform_init import check_return, console, printed_args
from qemu_ignition import MATCH, WAIT
from qemu_storage.software_aes import verify_family
from root_stop import KERNEL, hashes, media_check
from storage_prelink import image4_match

ARG = "madrid-qemu-aes=1"
FIELDS = ("_madrid_qemu_aes_phase", "_madrid_qemu_aes_error", "_native_aes_kat_status",
          "_native_aes_interface_status", "_native_aes_registered", "_native_aes_local_hw_key_uses")


def sites(image, names):
    from kc_image import Image, scan
    module = Image(image.data, image.entries[LEGACY][1])
    segments = {s["name"]: range(s["va"], s["va"] + s["filesize"]) for s in module.segments}
    text = segments["__TEXT_EXEC"]
    section, = [s for s in module.sections if s["name"] == "__cstring"]
    strings = b"\0" + image.read(section["va"], section["size"])

    def string(name):
        needle = b"\0" + name + b"\0"
        require(strings.count(needle) == 1, "expected unique AppleImage4 string")
        return section["va"] + strings.index(needle)

    fix = image.fixups()
    label, service = string(b"ignition_blob"), string(b"IOAESAccelerator")
    field, = [a for a, v in fix.items() if v[0] == label and a in segments["__DATA"]]
    oid, handler = field - 40, fix[field + 8][0]
    require(oid in segments["__DATA"] and handler in text and handler in module.function_starts(),
            "unexpected ignition_blob sysctl handler")
    calls, refs, _ = scan(image.read(text.start, len(text)), text.start)
    targets = {pc: dest for pc, dest, link in calls if link}

    def import_at(pc):
        stub = targets.get(pc)
        if stub not in text:
            return None
        _, references, _ = scan(image.read(stub, 16), stub)
        slots = [a for _, a, kind in references if kind == "add" and a in fix]
        return fix[slots[0]][0] if len(slots) == 1 else None

    pairs = {pc + 12: pc + 24 for pc, ref, kind in refs if ref == service and kind == "add"
             and import_at(pc + 8) == names[MATCH] and import_at(pc + 20) == names[WAIT]}
    require(pairs, "missing original AppleImage4 service call pair")
    # Only follow the original handler's sleep call. A return here is
    # evidence of a later wait, never evidence of an ignition response.
    end = min(pc for pc in module.function_starts() if pc > handler)
    sleep, = [pc for pc in targets if handler <= pc < end and import_at(pc) == names["_IOSleep"]]
    # Match the inherited dispatch metadata through IOService::open, then
    # disambiguate the user client by the call into the observed AES requester.
    base = names["__ZTV9IOService"] + 16
    require(fix[base + 86*8][0] == names["__ZN9IOService5startEPS_"], "wrong IOService start slot")
    attrs = [fix[base + i*8][1:] for i in range(89)]
    starts = sorted(module.function_starts())
    request = {max(a for a in starts if a <= pc): pc for pc in pairs}
    clients = {}
    for slot, (method, *_) in fix.items():
        if slot not in segments["__DATA_CONST"] or fix[slot][1:] != attrs[86] or method not in starts:
            continue
        if not all(fix.get(slot + (i - 86)*8, (0,))[1:] == v for i, v in enumerate(attrs)):
            continue
        end = min(a for a in starts if a > method)
        for site, callee in targets.items():
            if method <= site < end and callee in request:
                clients[request[callee]] = method
    require(len(clients) == 1, "ambiguous AppleImage4 start method")
    kernel = Image(image.data, image.entries["com.apple.kernel"][1])
    candidate = names["__ZN9IOService14startCandidateEPS_"]
    return dict(oid=oid, handler=handler, service=service, pairs=pairs, sleep=sleep,
                clients=clients, candidate=range(candidate, min(a for a in kernel.function_starts() if a > candidate)))


def check_collection(image, names, meta):
    from fileset_emit import prelink_info
    verify_family(image)
    rows = prelink_info(image)[1]["_PrelinkInfoDictionary"]
    require(image4_match(rows) == meta["apple_image4"]
            and set(FIELDS) <= names.keys() and len({names[k] for k in FIELDS}) == len(FIELDS),
            "missing AppleImage4 or QEMU driver")
    if "image4_v2" in meta:
        require(image4_match(rows, v2=True) == meta["image4_v2"], "different Image4 V2 matching rule")
    return sites(image, names)


def driver_state(report, names):
    values = []
    for n in FIELDS:
        raw = bytes.fromhex(report["memory"][f"{names[n]:x}:4"])
        require(len(raw) == 4, "short AES state")
        values.append(int.from_bytes(raw, "little"))
    require(values == [6, 0, 1, 1, 1, 0], f"AES provider not ready {values}")
    return dict(zip(FIELDS, values))


def request_site(report, names, points):
    callers = {int(e["caller"], 16) for e in report["cstring_events"] if e["value"] == "IOAESAccelerator"
               and int(e["handler"], 16) == names[MATCH] and int(e["argument"], 16) == points["service"]
               and int(e["caller"], 16) in points["pairs"]}
    require(not report["cstring_log_exhausted"] and len(callers) == 1, "missing or ambiguous AppleImage4 match site")
    return callers.pop()


def returned(report, names, points, query):
    require(not report["bounded_timeout_interrupted"], "interrupted Image4 observation")
    if query:
        check_return(report, points["handler"])
        require(int(report["function_entry_arguments"][0], 16) == points["oid"],
                "different Image4 sysctl")
        return dict(errno=int(report["x0"], 16) & 0xffffffff)
    check_return(report, names[WAIT])
    caller = request_site(report, names, points)
    require(int(report["primary_start_event"]["pc"], 16) == caller
            and int(report["pc"], 16) == points["pairs"][caller]
            and int(report["function_entry_arguments"][1], 16) == 2**64 - 1
            and 0xfffffff000000000 <= int(report["x0"], 16) < 2**64 and int(report["x0"], 16) % 8 == 0,
            "wrong AppleImage4 caller or missing AES service")
    return dict(caller=hex(caller), returned_service=True)


def client_return(report, points, start):
    method = points["clients"][start]
    check_return(report, method)
    obj, provider = (int(v, 16) for v in report["function_entry_arguments"][:2])
    require(not report["bounded_timeout_interrupted"] and int(report["pc"], 16) in points["candidate"]
            and obj and provider and obj != provider and int(report["x0"], 16) == 1,
            "AppleImage4::start failed or returned to another caller")
    return dict(method=hex(method), start_candidate_return=report["pc"], started=True)


def sleep_return(report, points):
    events = report["trace_events"]
    require(not report["bounded_timeout_interrupted"] and int(report["pc"], 16) == points["sleep"] + 4
            and [int(e["pc"], 16) for e in events] == [points["handler"], points["sleep"]]
            and int(events[0]["x0"], 16) == points["oid"] and int(events[1]["x0"], 16) == 1,
            "wrong ignition_blob sleep checkpoint")
    return dict(handler=hex(points["handler"]), sleep_ms=1)


def observe(observer, out, esp, expected, record, image, targets, names, points, start, command):
    results = {}
    page = record["page"]
    require(start in points["clients"], "unexpected AppleImage4 start path")
    for name in ("aes", "client", "ignition", "pending"):
        query = name in ("ignition", "pending")
        pending = name == "pending"
        folder = out / name
        folder.mkdir()
        target = points["handler"] if query else names[WAIT]
        opts = ["--finish-function"]
        if pending:
            target = points["sleep"] + 4
            opts = ["--trace-address", hex(points["handler"]), "--trace-address", hex(points["sleep"])]
        if name == "client":
            target = points["clients"][start]
        elif not query:
            # No extra trace breakpoints during the return. They would end
            # the upstream observer's single function-return observation.
            require(start in points["pairs"], "unknown AppleImage4 requester")
            opts.extend(["--primary-start-address", hex(start), "--cstring-log-address", hex(names[MATCH])])
        else:
            msg = names["_msgbuf"]
            opts.extend(["--read-memory", f"{msg:x}:18"])
            for offset in range(0, 32768, 4096):
                opts.extend(["--read-indirect", f"{msg+16:x}:{offset:x}:1000"])
        for key in FIELDS:
            opts.extend(["--read-memory", f"{names[key]:x}:4"])
        run(observer, hex(target), "--also-stop", hex(names[TRAP]), "--also-stop", hex(names["_panic"]),
            "--fixture", folder, "--esp", esp, "--kernel", esp / KERNEL, "--system-registers",
            "--timeout", 90, "--qemu-accel", "tcg", "--smp", 2, "--gic-version", 3,
            "--qemu-ramfb", "--qemu-memory-mib", 1024, *opts)
        path, uart = folder / "gdb-stop.json", folder / "gdb-uart.log"
        report = json.loads(path.read_bytes())
        transcript = uart.read_text("utf8", errors="replace")
        _, _, entry = handoff(transcript, image.base, targets["entry"])
        require(hashes(esp) == expected and report["kernel_sha256"] == expected[KERNEL]
                and entry == int(record["physical_entry"], 16)
                and "DARWINBOOT: command line: " + command in transcript, "different Image4 boot inputs")
        if name == "ignition" and report["bounded_timeout_interrupted"]:
            require(int(report["finished_function_entry"], 16) == target
                    and int(report["function_entry_arguments"][0], 16) == points["oid"]
                    and not report["function_return_stack_matched"], "timeout outside ignition_blob")
            timeout = sha(path)
            continue
        media_check(report)
        verify_mmu(report, page)
        if name == "client":
            details = client_return(report, points, start)
        elif pending:
            details = sleep_return(report, points)
        else:
            details = returned(report, names, points, query)
        if query:
            log = console(report, msg)
            require(printed_args(log, command) and "md0s1 mount-complete volume ramdisk," in log
                    and "[1(launchd)] check_np(" in log, "missing PID 1 restore path")
        results[name] = dict(report=sha(path), uart=sha(uart), driver=driver_state(report, names), **details)
        if name == "ignition":
            return results
        if pending:
            results[name].update(interrupted_report=timeout, response_observed=False)
        with (folder / "result.json").open("x", encoding="utf8", newline="\n") as stream:
            json.dump(dict(page=page, kernel=expected[KERNEL], **results[name]), stream, indent=2)
            stream.write("\n")
    raise ValueError("AppleImage4 started, but ignition_blob did not return in 90 s. See pending/result.json")

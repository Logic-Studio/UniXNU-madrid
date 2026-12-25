"""Observe the two independent Image4 registrations on an existing read-only runtime ESP."""
import argparse
import json
from pathlib import Path
import struct
import sys

from kernel_platform import TRAP, diagnostic_policy
from official_boot import handoff, inspect_kernel, require, revision, run, sha, verify_mmu
from platform_init import TRAPS

LEGACY = "com.apple.security.AppleImage4"
V2 = "com.apple.security.Image4"
REGISTER = "_image4_v2_interface_register"
STATE = "__image4_v2_interface"
PAYLOAD = "EFI/UniXNU/Payloads/kernel.macho"


def registration(report, symbols, modules):
    require(report["boot_path"] == "uefi-unixnu-darwinboot" and report["qemu_accelerator"] == "tcg"
            and not report["bounded_timeout_interrupted"] and int(report["pc"], 16) == symbols["_IOFindBSDRoot"],
            "did not reach root lookup on the runtime ESP")
    require(len(report["trace_events"]) == 2, "expected both registration observations")
    return dict(**interfaces(report, symbols, modules), root_lookup=report["pc"])


def interfaces(report, symbols, modules):
    """Validate the original callers and the saved V2 pointer, independent of the stop site."""
    events = report["trace_events"]
    result = {}
    for owner, name in ((LEGACY, "_img4_interface_register"), (V2, REGISTER)):
        matches = [event for event in events if int(event["pc"], 16) == symbols[name]]
        require(len(matches) == 1, "missing or ambiguous registration for " + owner)
        event, = matches
        caller = int(event["lr"], 16) - 4
        argument = int(event["x0"], 16)
        code = modules[owner].section(caller)
        data = modules[owner].section(argument)
        require(code and code["segment"] == "__TEXT_EXEC" and code["name"] == "__text"
                and data and data["segment"] == "__DATA_CONST" and data["name"] == "__const"
                and argument % 8 == 0, "registration not from the expected Image4 module")
        result[owner] = dict(entry=hex(symbols[name]), caller=hex(caller), argument=hex(argument))
    pointer, = struct.unpack("<Q", bytes.fromhex(report["memory"][f"{symbols[STATE]:x}:8"]))
    require(pointer != 0 and hex(pointer) == result[V2]["argument"], "unexpected stored V2 interface pointer")
    return dict(registrations=result, stored_v2=hex(pointer))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("upstream", "kernel", "runtime", "out"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--control", action="store_true", help="Use a v0.5.7 control record")
    args = parser.parse_args()
    upstream = args.upstream.resolve()
    sys.path.insert(0, str(upstream / "kits/XnuPrelink"))
    from kc_image import Image
    record = json.loads((args.runtime / ("control.json" if args.control else "platform.json")).read_bytes())
    plan = json.loads(args.kernel.with_suffix(".json").read_bytes())
    diagnostic_policy(plan, TRAPS if args.control else {V2: TRAPS[V2]})
    page = record["page"]
    require(page in (4096, 16384) and record["runtime"]["model"] == "iPhone17,1"
            and (not args.control or plan["stubbed"] == TRAPS), "wrong page, model or control")
    image, targets = inspect_kernel(args.kernel, page, expected_traps=plan["stubbed"])
    kernel = Image(image.data, image.entries["com.apple.kernel"][1])
    symbols = {name: va for va, group in kernel.symbols().items() for name in group}
    modules = {owner: Image(image.data, image.entries[owner][1]) for owner in (LEGACY, V2)}
    const, = [s for s in modules[V2].segments if s["name"] == "__DATA_CONST"]
    slot = const["va"] + 0x3138
    require(image.fixups().get(slot) == (symbols[REGISTER], 1, 0, 0, 1), "incorrect Image4 V2 registration slot")
    require(kernel.read(symbols[STATE], 8) == bytes(8), "expected initially empty V2 registration")
    esp = (args.runtime / "esp").resolve()

    def verify_esp():
        hashes = {p.relative_to(esp).as_posix(): sha(p) for p in esp.rglob("*") if p.is_file()}
        require(hashes == record["sha256"] and hashes[PAYLOAD] == plan["candidate_sha256"], "ESP input changed")

    verify_esp()
    out = args.out.resolve()
    out.mkdir(parents=True)
    run(upstream / "scripts/qemu-entry/gdb-stop.py", hex(symbols["_IOFindBSDRoot"]),
        "--fixture", out, "--esp", esp, "--kernel", esp / PAYLOAD, "--system-registers",
        "--timeout", 70, "--qemu-accel", "tcg", "--smp", 2, "--gic-version", 3,
        "--qemu-ramfb", "--qemu-memory-mib", 1024, "--also-stop", hex(symbols["_panic"]),
        "--also-stop", hex(symbols[TRAP]), "--trace-address", hex(symbols[REGISTER]),
        "--trace-address", hex(symbols["_img4_interface_register"]), "--read-memory", f"{symbols[STATE]:x}:8")
    verify_esp()
    handoff((out / "gdb-uart.log").read_text("utf8", errors="replace"), image.base, targets["entry"])
    path = out / "gdb-stop.json"
    report = json.loads(path.read_bytes())
    require(report["kernel_sha256"] == plan["candidate_sha256"], "unexpected kernel observation")
    verify_mmu(report, page)
    result = registration(report, symbols, modules)
    result.update(page=page, control=args.control, kernel=report["kernel_sha256"], upstream=revision(upstream),
                  gdb_sha256=sha(path), v2_state=hex(symbols[STATE]), monitor_services_verified=False)
    (out / "registration.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf8")
    print(json.dumps(result))


if __name__ == "__main__":
    main()

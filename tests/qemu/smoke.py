"""Audit the common DEBUG runner separately from Madrid RELEASE observations."""
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from check_board import UPSTREAM
from verify_efi import screenshot
from wiring import require


def smoke_script(package):
    """The pinned firmware has four actions. Its shell harness still expects three."""
    path = package / "Scripts/smoke.sh"
    source = path.read_text(encoding="utf8")
    config = (package / "UniXNUPkg/Library/UniXNULib/Config.c").read_text(encoding="utf8")
    old = "UNIXNU: menu: shown 3 entries, default 0 'exit'"
    require(sha256(source.encode()).hexdigest() == "2ef4c5c5074491947eec68a1be979b0a90ef68b97ed29f49c9b7eaac7f2b66f5"
            and source.count(old) == 1, "review updated upstream smoke suite")
    builtin = config.split("mBuiltinConfig[] =", 1)[1].split(";", 1)[0]
    require(re.findall(r'id = \\"(\w+)\\"', builtin) == ["exit", "reset", "shutdown", "tools"],
            "review updated built-in firmware actions")
    # The degraded app returns to AAVMF, leaving the VM running. Use the
    # runner's observation window after the last exit marker, with the same
    # upper bound, expectations and rejection patterns.
    option = "--no-gop --timeout 40"
    require(source.count(option) == 1, "review degraded console timeout")
    return source.replace(old, old.replace("3 entries", "4 entries")).replace(
        option, option + " --finish-on-expect")


def check_actions(serial):
    labels = ("Return to firmware", "Restart", "Power off", "Tools")
    for index, action in enumerate(labels, 1):
        require(f"{index}. {action}  [action]" in serial, "missing built-in action " + action)
    require("UNIXNU: menu: shown 4 entries, default 0 'exit'" in serial and
            "UNIXNU: boot: entry 'exit' (Return to firmware)" in serial and
            "UNIXNU: action: exit" in serial, "built-in default")


def records(directory, transcript):
    """Keep the runner's full expectations, including negative cases and actual timeouts."""
    cases = {"default", "keys", "degraded", "slice", "portrait", "threshold"}
    cases.update("kext-" + name for name in (
        "v2", "v1", "v1-empty", "missing-loader", "unknown", "nullboot", "missing-file", "bad-image",
        "truncated-command", "empty-plist", "duplicate", "bad-path", "bad-type", "wrong-entry"))
    chunks = re.split(r"^qemu: ", transcript, flags=re.M)[1:]
    require(len(chunks) == len(cases) and "== smoke test passed" in transcript, "incomplete QEMU smoke run")
    results = {}
    for chunk in chunks:
        name, = re.findall(r"^log: (.*\.clean\.log)$", chunk, re.M)
        case = Path(name).name.removesuffix(".clean.log")
        require(case in cases and case not in results and "\nSMOKE PASS\n" in chunk,
                "failed or duplicate common QEMU case")
        raw = (directory / (case + ".clean.log")).read_bytes()
        serial = raw.decode("utf8")
        if case == "degraded":
            check_actions(serial)
        markers = {}
        for action, pattern in re.findall(r"^PASS  (expect|reject)  (.+)$", chunk, re.M):
            match = re.search(pattern, serial)
            require(bool(match) == (action == "expect"), "inconsistent log " + case + " " + pattern)
            markers.setdefault(action, []).append(match[0] if match else pattern)
        require(markers.get("expect") and "ASSERT" in markers.get("reject", ()), "missing markers " + case)
        # A return to the firmware menu can leave the guest running until
        # the timeout. Report that separately from missing expectations.
        end = ("timeout" if "timeout: stopping QEMU" in chunk else
               "expectations" if "expectations complete: stopping QEMU" in chunk else "VM exit")
        require(end != "timeout", "QEMU host deadline reached for " + case)
        results[case] = {"end": end, "serial_sha256": sha256(raw).hexdigest(), **markers}
    require(set(results) == cases, "missing common QEMU case")
    screens = {}
    for name in ("menu.png", "portrait.png"):
        path = directory / name
        width, height = struct.unpack_from(">II", path.read_bytes(), 16)
        require(640 <= width <= 4096 and 480 <= height <= 4096 and
                (name != "portrait.png" or (width, height) == (1080, 2400)), "common screen dimensions")
        screens[name] = {"width": width, "height": height, "sha256": screenshot(path, width, height)}
    return {"cases": results, "screens": screens}


def main():
    package = UPSTREAM / "package"
    adapted = smoke_script(package)
    if sys.argv[1:] == ["--stage"]:
        with (package / "Scripts/madrid-smoke.sh").open("x", encoding="utf8", newline="\n") as script:
            script.write(adapted)
        print("Degraded console uses four built-in entries and stops after the expected exit action.")
        return
    require(len(sys.argv) == 1 and (package / "Scripts/madrid-smoke.sh").read_text(encoding="utf8") == adapted,
            "unexpected test script")
    smoke = package / "Build/Smoke"
    report = records(smoke, (UPSTREAM / "common-qemu.log").read_text(encoding="utf8"))
    code, variables = runpy.run_path(str(package / "Scripts/qemu-run.py"))["find_firmware"](None)
    report.update(
        qemu=subprocess.check_output(["qemu-system-aarch64", "--version"], text=True).splitlines()[0],
        scenarios=6, cpu="cortex-a72", target="DEBUG", hardware_tested=False,
        upstream_smoke_sha256=sha256((package / "Scripts/smoke.sh").read_bytes()).hexdigest(),
        harness_sha256=sha256(adapted.encode()).hexdigest(),
        adjustments=["degraded count 3 to 4 for Tools", "finish after degraded exit markers"],
        firmware_sha256=sha256(code.read_bytes()).hexdigest(),
        variables_sha256=sha256(variables.read_bytes()).hexdigest() if variables else None,
        efi_sha256={p.name: sha256(p.read_bytes()).hexdigest()
                    for p in sorted((package / "Build/Out/AARCH64-DEBUG").glob("*.efi"))})
    require({"UniXNU.efi", "HelloPayload.efi", "SampleDriver.efi", "XnuTest.efi"} <= report["efi_sha256"].keys(),
            "missing common DEBUG applications")
    (smoke / "common.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf8")
    print("Validated 20 QEMU runs from the six common scenarios, including block slicing and two screens.")


if __name__ == "__main__":
    main()

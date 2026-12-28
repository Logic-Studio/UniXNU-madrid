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
    smoke = package / "Build/Smoke"
    report = records(smoke, (UPSTREAM / "common-qemu.log").read_text(encoding="utf8"))
    code, variables = runpy.run_path(str(package / "Scripts/qemu-run.py"))["find_firmware"](None)
    report.update(
        qemu=subprocess.check_output(["qemu-system-aarch64", "--version"], text=True).splitlines()[0],
        scenarios=6, cpu="cortex-a72", target="DEBUG", hardware_tested=False,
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

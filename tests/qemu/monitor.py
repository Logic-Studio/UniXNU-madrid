"""Probe the exact XNU observer using an 8-byte guest with a known wait PC."""
from pathlib import Path
import re
import struct
import tempfile

from native import ICOUNT, MACHINE, observe
from wiring import require


def main():
    with tempfile.TemporaryDirectory(prefix="madrid-qmp-") as folder:
        temp = Path(folder)
        start = 0x40200000
        # WFI, then B back to the WFI in case a virtual interrupt wakes CPU0.
        (temp / "idle.bin").write_bytes(struct.pack("<II", 0xd503207f, 0x17ffffff))
        boot = ["-device", f"loader,file=idle.bin,addr={start:#x},cpu-num=0,force-raw=on"]
        serial, trace, pc, reason = observe(temp, "qemu-system-aarch64", boot, [start], 1)
        require(not serial and reason == "deadline" and pc == start+4, f"unexpected wait PC {pc:#x}")
        require(re.search(r"^Trace 0: [^\[]+\[[\da-fA-F]+/0*40200000/", trace, re.M),
                "missing execution trace for WFI")
        print(f"QMP, {MACHINE}, {ICOUNT}, PC={pc:#x}, WFI execution confirmed")


if __name__ == "__main__":
    main()

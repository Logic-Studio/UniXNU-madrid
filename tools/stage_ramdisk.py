"""Stage the pinned RAM disk DXE with Madrid's FDT-only handoff in a new directory."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import tempfile

from check_board import DEVICE, SOC, UPSTREAM
from memory import mailbox_conflict, reserved
from wiring import compile_tree, read_tree, require

MODULE = "UniXNUPkg/Driver/UniXNURamDiskDxe"
PIN = {
    "UniXNURamDiskDxe.c": "22398430f7fc3509dc04f2c30b86249de54868158498980590428f5965fbb919",
    "UniXNURamDiskDxe.inf": "844b6538f609a43a4f3ec5c8f927feb13f588854054eb6a4f13a855653dbb76f",
    "LICENSE": "2b031880c646006165194888f9814806719ab4c91c26d330c4eb71e1983f0187",
}
HEADERS = ("MadridHandoff.h", "MadridReserved.h", "MadridPayload.h")

PUBLISH = """  Chosen = FdtPathOffset (Fdt, "/chosen");
  if (Chosen < 0) {
    return;
  }
  StartProp = FdtGetProp (Fdt, Chosen, "linux,initrd-start", &StartLength);
  EndProp   = FdtGetProp (Fdt, Chosen, "linux,initrd-end", &EndLength);
  if ((StartProp == NULL) || (EndProp == NULL) || (StartLength != EndLength) ||
      ((StartLength != 4) && (StartLength != 8))) {
    return;
  }
  Start = ReadCells (StartProp, StartLength / 4);
  End   = ReadCells (EndProp, EndLength / 4);
  if (!MadridPayload (Start, End, (UINTN)Fdt, FdtTotalSize (Fdt))) {
    return;
  }

"""


def normalized(path):
    return path.read_bytes().replace(b"\r\n", b"\n")


def adapt(source):
    first = source.index("  CONST UINT64 *Mailbox =")
    last = source.index("  mRamBase = (UINT8 *)(UINTN)Start;", first)
    source = source[:first] + PUBLISH + source[last:]
    includes = "#include <Protocol/Decompress.h>"
    source = source.replace(includes, includes + '\n#include "MadridPayload.h"')
    # Check the entry argument before even consulting the platform FDT header.
    source = source.replace("(Dtb == 0)", "(!MadridOutsideReserved (Dtb, 40))")
    call = "  PublishInitrd ((VOID *)(UINTN)Dtb);"
    source = source.replace(call, """  if (MadridOutsideReserved (Dtb, FdtTotalSize ((VOID *)(UINTN)Dtb))) {
  """ + call + "\n  }")
    require(source.count("MadridOutsideReserved") == 2 and source.count("MadridPayload (") == 1
            and source.count('#include "MadridPayload.h"') == 1 and source.count(PUBLISH) == 1
            and not any(x in source.lower() for x in ("mailbox", "a70ff000", "314b44524e584e55", "unxnrdk1")),
            "RAM disk handoff conversion")
    return source


def stage(dest, board=None, source=UPSTREAM / "package" / MODULE):
    if board is None:
        with tempfile.TemporaryDirectory() as tmp:
            data = compile_tree(DEVICE / "dts/madrid.dts", SOC, Path(tmp)/"board.dtb")
            board = read_tree(data, UPSTREAM)
    conflict = mailbox_conflict(board)
    fixed, dynamic = reserved(board)
    fixed.sort()
    require(len(fixed) == 64 and len(dynamic) == 12
            and all(x[1] <= y[0] for x, y in zip(fixed, fixed[1:])), "recheck Madrid memory reservations")
    entries = "".join(f"  {{ 0x{lo:x}ULL, 0x{hi:x}ULL }},\n" for lo, hi in fixed)
    generated = ("// Generated from the Madrid DTB. End addresses are exclusive.\n"
                 "STATIC CONST UINT64 mMadridReserved[][2] = {\n" + entries + "};\n")
    files = {name: normalized(source / name) for name in PIN}
    require({k: sha256(v).hexdigest() for k, v in files.items()} == PIN, "unreviewed upstream RAM disk")
    c, inf = "UniXNURamDiskDxe.c", "UniXNURamDiskDxe.inf"
    files[c] = adapt(files[c].decode("ascii")).encode("ascii")
    files[inf] = files[inf].replace(c.encode(), "\n  ".join((c, *HEADERS)).encode())
    for name in HEADERS:
        files[name] = generated.encode() if name == "MadridReserved.h" else normalized(DEVICE / "package" / name)
    dest.mkdir(parents=True, exist_ok=False)
    for name, data in files.items():
        (dest / name).write_bytes(data)
    return {"source": MODULE, "upstream_sha256": PIN, "fixed_mailbox_conflict": conflict,
            "fixed_reservations": len(fixed), "unresolved_dynamic_requests": len(dynamic),
            "handoff": "chosen+dedicated-hob+reserved-pages", "hardware_tested": False,
            "staged_sha256": {k: sha256(v).hexdigest() for k, v in files.items()}}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    opt = cli.add_mutually_exclusive_group(required=True)
    opt.add_argument("--check", action="store_true")
    opt.add_argument("--output", type=Path, help="new module directory under the firmware workspace")
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(stage(args.output or Path(tmp) / MODULE), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()

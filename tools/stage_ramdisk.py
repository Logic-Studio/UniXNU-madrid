"""Stage the pinned RAM disk DXE with Madrid's FDT-only handoff in a new directory."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile

from check_board import DEVICE, SOC, UPSTREAM
from memory import mailbox_conflict, requests, reserved
from wiring import compile_tree, read_tree, require

MODULE = "UniXNUPkg/Driver/UniXNURamDiskDxe"
PIN = {
    "UniXNURamDiskDxe.c": "22398430f7fc3509dc04f2c30b86249de54868158498980590428f5965fbb919",
    "UniXNURamDiskDxe.inf": "844b6538f609a43a4f3ec5c8f927feb13f588854054eb6a4f13a855653dbb76f",
    "LICENSE": "2b031880c646006165194888f9814806719ab4c91c26d330c4eb71e1983f0187",
}
HEADERS = ("MadridHandoff.h", "MadridReserved.h", "MadridAllocation.h", "MadridLiveMemory.h",
           "MadridPayload.h", "MadridPei.h")
DRIVER = "MadridRamDiskDxe.efi"
DRIVER_GUID = "75ca63ad-fbae-4a06-92a0-f937c671251d"
MU = "cfb93724a06ff86ff5ba971413368a7809ee42a5"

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
    # Only one UINT64 from one SEC entry HOB may identify the tree.
    source = source.replace("GET_GUID_HOB_DATA_SIZE (Hob) < sizeof (UINT64)",
                            "(GET_GUID_HOB_DATA_SIZE (Hob) != sizeof (UINT64)) ||\n"
                            "      (GetNextGuidHob (&mEntryArgHobGuid, GET_NEXT_HOB (Hob)) != NULL)")
    source = source.replace("((Dtb & 3) != 0)", "((Dtb & 7) != 0)")
    # Check the entry argument before even consulting the platform FDT header.
    source = source.replace("(Dtb == 0)",
                            "(!MadridOutsideReserved (Dtb, 40)) || !MadridLiveRange (Dtb, 40, FALSE)")
    call = "  PublishInitrd ((VOID *)(UINTN)Dtb);"
    source = source.replace(call, """  if ((FdtTotalSize ((VOID *)(UINTN)Dtb) <= SIZE_16MB) &&
      MadridOutsideReserved (Dtb, FdtTotalSize ((VOID *)(UINTN)Dtb)) &&
      MadridLiveRange (Dtb, FdtTotalSize ((VOID *)(UINTN)Dtb), FALSE)) {
  """ + call + "\n  }")
    require(source.count("MadridOutsideReserved") == source.count("MadridLiveRange") == 2
            and source.count("GetNextGuidHob (&mEntryArgHobGuid") == source.count("Dtb & 7") == 1
            and source.count("MadridPayload (") == 1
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
    specs = requests(board)
    require(set(specs) == dynamic, "reservation constraints")
    rows = "".join(f'  {{ "{name}", 0x{size:x}ULL, 0x{align:x}ULL, 0x{lo:x}ULL, 0x{hi:x}ULL }},\n'
                   for name, (size, align, lo, hi) in sorted(specs.items()))
    generated = ("// Generated from the Madrid DTB. End addresses are exclusive.\n"
                 "STATIC CONST UINT64 mMadridReserved[][2] = {\n" + entries + "};\n"
                 "STATIC CONST struct { CONST CHAR8 *Name; UINT64 Size, Alignment, Low, End; }\n"
                 "  mMadridRequests[] = {\n" + rows + "};\n")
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
            "live_map_required": True, "resolved_fdt_required": True,
            "staged_sha256": {k: sha256(v).hexdigest() for k, v in files.items()}}


def stage_package(parent, board=None):
    """Provide just the pinned package sources through UniXNU --local-package."""
    def git(*args):
        return subprocess.check_output(["git", "-C", UPSTREAM, *args], text=True).strip()

    files = ("package/UniXNUPkg", "package/build.sh")
    require(git("rev-parse", "HEAD") == "1fdfbc52d9d3aa72e29ac7ff686a02887d22c1eb"
            and not git("status", "--porcelain", "--untracked-files=no", "--", *files),
            "unexpected UniXNU package checkout")
    paths = git("ls-files", "--", *files).splitlines()
    require(len(paths) == 50 and "package/UniXNUPkg/UniXNUPkg.dsc" in paths, "package sources")
    parent.mkdir(parents=True, exist_ok=True)
    dest = Path(tempfile.mkdtemp(prefix="madrid-pkg-", dir=parent)).resolve()
    for name in paths:
        path = Path(name).relative_to("package")
        if path.is_relative_to(MODULE):
            continue
        target = dest / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((UPSTREAM / name).read_bytes())
    stage(dest / MODULE, board)
    return dest


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    opt = cli.add_mutually_exclusive_group(required=True)
    opt.add_argument("--check", action="store_true")
    opt.add_argument("--output", type=Path, help="new module directory under the firmware workspace")
    opt.add_argument("--package-parent", type=Path, help="create a separate full UniXNU package here")
    args = cli.parse_args()
    if args.package_parent:
        print(stage_package(args.package_parent))
        return
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(stage(args.output or Path(tmp) / MODULE), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()

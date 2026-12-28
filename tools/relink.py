"""Re-run strict V57AP prelink from local Madrid build products, including on a non-macOS host."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tomllib

import board_abi
import boot_extensions
from check_board import DEVICE, PROFILE, UPSTREAM
from verify_kernel import audit
from wiring import require


def products_at(products):
    native, release = products / "madrid.development.macho", products / "madrid.release.noctf"
    recorded = json.loads((products / "kernels.json").read_bytes())
    require(recorded == {"development": audit(native), "release": audit(release, True)},
            "native kernel report does not match the two binaries")
    objects = json.loads((products / "objects.json").read_bytes())
    require(not objects["standalone"] and objects["triple"] == "arm64e-apple-ios27.0"
            and objects["sha256"] == sha256((products / "libMadrid.a").read_bytes()).hexdigest(),
            "kernel archive digest")
    return native, release


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("kernelcache", type=Path, help="decompressed, original V57AP release kernelcache")
    cli.add_argument("products", type=Path, help="expanded madrid-xnu artifact")
    cli.add_argument("output", type=Path, help="new directory outside the source and inputs")
    cli.add_argument("--upstream", type=Path, default=UPSTREAM)
    cli.add_argument("--qemu-lun-parent", type=Path, help="original Madrid build for the separate QEMU LUN test")
    args = cli.parse_args()
    products, out = args.products.resolve(strict=True), args.output.resolve()
    upstream, cache = args.upstream.resolve(strict=True), args.kernelcache.resolve(strict=True)
    require(not any(out.is_relative_to(location) for location in (products, DEVICE, upstream)), "private output")
    profile = tomllib.loads((DEVICE / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))
    spec = profile["kernel"]["prelink"]
    board = tomllib.loads((DEVICE / "board.toml").read_text("utf8"))
    boot_extensions.check_roots(spec["roots"])
    require(board["arch"]["page_size"] == 16384 and
            spec["extra_args"] == ["--fileset-reference",
                                   "build/xnu/fileset-reference/mach.release.bcm2837.unstripped.noctf"],
            "unexpected prelink configuration")
    board_abi.sources(upstream)
    sys.path.insert(0, str(upstream / "kits/XnuPrelink"))
    native, release = products_at(products)
    out.mkdir(parents=True, exist_ok=False)
    stage = out / "build/madrid/abi"
    board_abi.stage(upstream, cache, products, stage)
    emitter = stage / "kits/XnuPrelink/emit_prelink.py"
    require(emitter == out / spec["tool"], "unexpected prelink tool")
    cmd = [sys.executable, emitter, "--kernel", native, "--prelinked", cache, "--slide=0",
           "--page-size", "16384", "--fileset-reference", release, "--output", out / "kernel.macho"]
    for root in spec["roots"]:
        cmd += ["--root", root]
    with (out / "build.log").open("w", encoding="utf8") as log:
        result = subprocess.run(cmd, cwd=out, stdout=log, stderr=subprocess.STDOUT)
    print((out / "build.log").read_text("utf8", errors="replace")[-1400:])
    if not (out / "kernel.json").is_file():
        raise SystemExit("No upstream fileset record. See build.log")
    verifier = [sys.executable, DEVICE / "tools/verify_prelink.py", cache, products]
    failed = bool(result.returncode)
    for test in (False, True):
        report, name = ("kernel.map.json", "frameworks") if test else ("kernel.json", "prelink")
        call = [*verifier, out / report, "--upstream", stage]
        if not test and args.qemu_lun_parent:
            call.extend(["--qemu-lun-parent", args.qemu_lun_parent.resolve(strict=True)])
        run = subprocess.run(call + (["--libraries"] if test else []), capture_output=True, text=True)
        if run.stderr:
            print(run.stderr, file=sys.stderr)
        require(run.stdout.strip(), f"{name} verifier produced no report (exit {run.returncode})")
        parsed = json.loads(run.stdout)
        (out / (name + ".json")).write_text(json.dumps(parsed, indent=2) + "\n", encoding="utf8")
        print(f"{parsed['scope']}: {parsed['closure_count']} components, {parsed['unresolved']} unresolved")
        failed |= bool(run.returncode)
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()

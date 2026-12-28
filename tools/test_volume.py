"""Temporary native or strict fileset round-trip with the unmodified trust bundle and an isolated ADT."""
import argparse
import gzip
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import tomllib
from types import SimpleNamespace

from adt import adt_nodes, check_platform, check_root, check_security_inputs
import darwin_loader
from check_board import DEVICE, PROFILE, UPSTREAM
from wiring import require

sys.path.insert(0, str(DEVICE))
sys.path.insert(0, str(UPSTREAM / "scripts"))
sys.path.insert(0, str(UPSTREAM / "kits/XnuPrelink"))
from package import check
from unixnu import bootimg, payload, ramdisk
from unixnu.config import parse_config
from unixnu.devicetree import compile_hardware, generate
from unixnu.util import Error, sha256_file
from verify_kernel import audit


def prepare(status, work, trust):
    board = status["board"]
    roots = {key: Path(val) for key, val in status["profiles"].items()}
    config = Path(status["config_path"])
    require(status["configured"] and status["schema_version"] == 2 and config.is_file()
            and roots["device"].resolve() == DEVICE and board["os"]["name"] == PROFILE, "resolved Madrid profile")
    require(board["payload"]["trust_cache_sha256"] == [sha256_file(trust)]
            and board["payload"]["adt"]["unique_chip_id"] == "required", "payload inputs")
    require(not {"first_lba", "last_lba", "data_gib", "skip_setup"} & board["userdata"].keys(),
            "non-deployable test requires no userdata geometry")
    args = SimpleNamespace(trust_cache=str(trust), unique_chip_id="1")
    ctx = SimpleNamespace(work=work, device=DEVICE, tree=UPSTREAM, logs=work / "logs", args=args,
                          config_path=config, config=parse_config(config.read_text("utf8")), board=board,
                          profile_roots=roots, schema_version=2)
    # Require the actual tree to fail closed before adding the impossible test-only DRAM bank.
    board_dtb = compile_hardware(ctx)
    ctx.transport_dtb = board_dtb.read_bytes()
    try:
        generate(board_dtb, board, unique_chip_id="1", trust=True)
    except Error as exc:
        if "contiguous DRAM" not in str(exc):
            raise
    else:
        raise ValueError("Review this test when a real memory handoff has been added")
    overlay = work / "fixture.dts"
    overlay.write_text('/include/ "madrid.dts"\n/ { memory@1000000000 { device_type = "memory"; '
                       'reg = <0x10 0 0 0x12000000>; }; };\n', encoding="ascii")
    board["device_tree"] = dict(source=str(overlay), include_dirs=["device:dts", "soc:dts"])
    return ctx


def contents(folder, report, kernel, trust):
    files = {p.relative_to(folder).as_posix().lower(): p for p in folder.rglob("*") if p.is_file()}
    base = "efi/unixnu/"
    core = base + "payloads/kernel.macho"
    require(set(files) == {base + "unixnu.toml", core, core + ".adt", core + ".trustcache"}, "FAT file inventory")
    require(sha256_file(files[core]) == report["kernel_sha256"] == report["payload_kernel_sha256"]
            == sha256_file(kernel), "kernel changed during transport")
    require(sha256_file(files[core + ".trustcache"]) == report["trust_cache_sha256"] == sha256_file(trust),
            "unchanged original V57AP modules")
    menu = tomllib.loads(files[base + "unixnu.toml"].read_text("utf8"))
    require(menu["boot"]["default"] == "xnu" and [e["id"] for e in menu["entry"]] == ["xnu", "reset", "shutdown"]
            and not menu["kits"]["autoload"], "boot menu")
    item = menu["entry"][0]
    require(item["type"] == "xnu" and item["path"] == "Payloads/kernel.macho" and "initrd" not in item
            and item["args"] == report["kernel_args"] == "-v", "boot entry")
    dt = files[core + ".adt"].read_bytes()
    require(sha256(dt).hexdigest() == report["adt_sha256"], "ADT digest")
    nodes = adt_nodes(dt)
    check_platform(nodes)
    profile = tomllib.loads((DEVICE / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))
    root_match = check_root(nodes, profile)
    chosen = nodes["/device-tree/chosen"]
    require(chosen["dram-base"] == struct.pack("<Q", 1 << 36) and chosen["dram-size"] == struct.pack("<Q", 288 << 20)
            and nodes["/device-tree/chosen/memory-map"]["TrustCache"] == bytes(16)
            and nodes["/device-tree"]["compatible"].split(b"\0") ==
            [b"V57AP", b"iPhone18,3", b"AppleARM", b"xiaomi,madrid", b"qcom,art", b"qcom,sm8975", b""],
            "test ADT handoff")
    with darwin_loader.parser() as loader:
        placement = darwin_loader.volume(loader, files[core].read_bytes(), dt, files[core+".trustcache"].read_bytes())
    return {"file_count": len(files), "kernel_bytes": kernel.stat().st_size, "adt_bytes": len(dt),
            "loader": placement, "root_volume_uuid": root_match, "security_inputs": check_security_inputs(nodes),
            "trust_bytes": trust.stat().st_size, "command_bytes": check.command_size(item["args"]),
            "command_limit": check.COMMAND_LIMIT}


def transport(scratch, encoded, tree, fat_size):
    """Exercise a v4 data envelope. No ARM entry, BootShim, FD or boot target."""
    span = encoded + bytes(-len(encoded) % 4096)
    kernel = gzip.compress(span, mtime=0) + tree
    header = bytearray(4096)
    struct.pack_into("<8s4I", header, 0, b"ANDROID!", len(kernel), 0, 0, 1584)
    struct.pack_into("<I", header, 40, 4)
    blob = bytes(header) + kernel + bytes(-len(kernel) % 4096)
    check.budget(len(blob))
    body, layout = check.sections(blob)
    actual, appended = check.unpack(body)
    offset, recovered = check.embedded(actual, fat_size)
    require(actual == span and tree == appended and not offset and recovered == encoded
            and layout["padded_sections"] == len(blob), "embedded v4 round trip")
    try:
        check.inspect_boot(blob, {"payload_bytes": fat_size})
    except ValueError as exc:
        if "ARM64 image span" not in str(exc):
            raise
    else:
        raise ValueError("non-executable envelope accepted as a boot image")
    empty, path = scratch / "empty", scratch / "transport.bin"
    empty.write_bytes(b"")
    path.write_bytes(blob)
    upstream = bootimg.verify(path, span, tree, empty, {"header_version": 4, "pagesize": 4096})
    require(upstream["kernel_sha256"] == sha256(kernel).hexdigest() and upstream["ramdisk_bytes"] == 0,
            "upstream v4 verification")
    return {"dtb_sha256": sha256(tree).hexdigest(), "dtb_bytes": len(tree), "gzip_bytes": len(body)-len(tree),
            "padded_bytes": len(blob), "executable": False, "firmware_included": False}


def run(ctx, kernel, trust, edk, scope):
    scratch = ctx.work
    image = payload.build(ctx, kernel=kernel)
    report = json.loads(payload.paths(ctx)[2].read_bytes())
    require(not (report["skip_setup"] or report["data_ramdisk_sha256"] or report["gpu_addon_sha256"]
                 or report["panic_screen"] or report["hardware_tested"]), "unexpected payload option")
    packed, restored = scratch / "packed", scratch / "decoded.fat"
    ramdisk.encode(image, packed, edk)
    encoded = packed.read_bytes()
    chunks = check.chunk_table(encoded, report["payload_bytes"])
    wrapper = transport(scratch, encoded, ctx.transport_dtb, report["payload_bytes"])
    ramdisk.decode(packed, restored, edk)
    require(sha256_file(restored) == sha256_file(image) == report["payload_sha256"], "UEFI FAT round trip")
    output = scratch / "files"
    output.mkdir()
    subprocess.run(["mcopy", "-s", "-i", restored, "::/EFI", output], check=True)
    result = contents(output, report, kernel, trust)
    payload_cost = (packed.stat().st_size + 4095) & ~4095
    # Only this component is measured. The final gzip stream includes real firmware and a DTB.
    require(payload_cost + 4096 < ctx.board["bootimg"]["max_image_bytes"], "component size")
    return dict(result, scope=scope, test_geometry=True, runtime_qualified=False, v4_transport=wrapper,
                kernel_sha256=report["kernel_sha256"], trust_cache_sha256=report["trust_cache_sha256"],
                payload_bytes=report["payload_bytes"], uefi_chunks=chunks, adt_sha256=report["adt_sha256"],
                fat_sha256=report["payload_sha256"], encoded_sha256=sha256_file(packed),
                encoded_bytes=packed.stat().st_size, encoded_padded_bytes=payload_cost,
                boot_image_created=False, hardware_tested=False)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("status", type=Path, help="unixnu status --json for a configured tree")
    cli.add_argument("products", type=Path, help="source-built madrid-xnu directory")
    cli.add_argument("trust", type=Path)
    cli.add_argument("edk", type=Path, help="pinned mu_basecore tree with a built TianoCompress")
    cli.add_argument("--fileset", type=Path, help="strict private kernel.json report for the second test")
    cli.add_argument("--donor", type=Path, help="original V57AP kernelcache, only for the fileset test")
    cli.add_argument("--report", type=Path, required=True)
    args = cli.parse_args()
    kernel = (args.products / "madrid.development.macho").resolve(strict=True)
    recorded = json.loads((args.products / "kernels.json").read_bytes())["development"]
    require(audit(kernel) == recorded, "source-built kernel report")
    require(bool(args.fileset) == bool(args.donor), "provide both private inputs for the fileset test")
    scope = "temporary native kernel transport test"
    if args.fileset:
        from verify_prelink import check as verify_link
        linked = verify_link(args.donor, args.products, args.fileset, False)
        require(linked == json.loads((args.products / "prelink.json").read_bytes()) and
                linked["candidate_written"] and linked["mapping_complete"] and linked["unresolved"] == 0
                and not linked["loadable"] and not linked["runtime_qualified"], "strict fileset required")
        kernel = args.fileset.with_suffix(".macho").resolve(strict=True)
        scope = "temporary strict V57AP fileset transport test"
    trust = args.trust.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="madrid-volume-") as scratch:
        ctx = prepare(json.loads(args.status.read_bytes()), Path(scratch), trust)
        result = run(ctx, kernel, trust, args.edk, scope)
    require(not Path(scratch).exists(), "test output retention")
    args.report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf8")
    print(args.report.read_text("utf8"))


if __name__ == "__main__":
    main()

"""Observe a read-only Madrid QEMU mount through Mu, UniXNU, DarwinBoot and native XNU."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib
from types import SimpleNamespace

from collection import IMAGE4_IMPORTS, check_storage, storage_build
from extract import check
from qemu_storage import policy
import root_handoff
import root_media
import root_trace
import stage5
from stage5 import sha
import transport
from volume_publication import EarlyTrace, READY, check_sectors, systemos_slot

BOOT_ARGS = stage5.BOOT_ARGS + " madrid-qemu-block=1 madrid-qemu-aes=1"
ORDERS = {"both": ("OS", "SystemOS"), "reverse": ("SystemOS", "OS"), "os": ("OS",)}


def boot_args(order, systemos_first, guest=False):
    if guest:
        check(tuple(order) == ORDERS["both"] and systemos_first, "one ordered userdata image required")
        return BOOT_ARGS + " madrid-qemu-sys=31 madrid-qemu-img=1"
    return BOOT_ARGS + (f" madrid-qemu-sys={systemos_slot(order)}" if systemos_first else "")


def menu(path, order=None, systemos_first=False, guest=False):
    """Restrict the firmware-volume menu to one existing entry and the requested QEMU flags."""
    data = path.read_text("ascii")
    cfg = tomllib.loads(data)
    check("driver" not in cfg and len(cfg["entry"]) == 1 and cfg["boot"]["default"] == "madrid"
          and cfg["entry"][0]["id"] == "madrid" and cfg["entry"][0]["path"] == "Payloads/kernel.macho"
          and cfg["entry"][0]["args"] == stage5.BOOT_ARGS and data.count(stage5.BOOT_ARGS) == 1,
          "unexpected firmware menu")
    args = boot_args(order, systemos_first, guest)
    cfg["entry"][0]["args"] = args
    data = data.replace(stage5.BOOT_ARGS, args)
    check(tomllib.loads(data) == cfg, "menu changed beyond the transport arguments")
    path.write_text(data, encoding="ascii", newline="\n")


def validate(a):
    """Tie the native kernel, strict report, linked device build and prior ESP to one KC."""
    from kc_image import Image
    rev = stage5.inputs(a)
    meta = stage5.collection_metadata(a, rev)
    source = json.loads((a.run / "report.json").read_bytes())
    check(meta["qemu_storage"] == storage_build(a, rev)
          and meta["stubbed"] in ({}, IMAGE4_IMPORTS)
          and meta["device"] == source["build"] and source["upstream"] == rev
          and all(meta[k] == v for k, v in source["prelink"].items()), "different storage build")
    check_storage(Image((a.collection / "kernel.macho").read_bytes()), meta, meta["stubbed"])
    check(policy.validate(a.policy)["bundle"] == meta["qemu_storage"]["policy_sha256"],
          "policy and linked anchor do not match")
    return meta


def prepare(a, resources):
    import xnu_chain
    import xnu_volume
    meta = validate(a)
    # validate() already tied archive.json to this kernel, package and KC.
    archive = json.loads((a.kernel / "archive.json").read_bytes())
    rtc = "MadridQemuClock.o" in archive["inputs"]
    if a.systemos_first:
        symbols = stage5.symbols(a.collection / "kernel.macho")
        check(READY in symbols, "ordered publication kernel required")
        if a.guest_userdata:
            check("madrid_userdata_begin" in symbols, "guest userdata kernel required")
    disks = {"OS": a.os, "SystemOS": a.systemos}
    root, media = root_media.originals(a.ipsw, disks, a.out)
    packed = None
    if a.packed_userdata:
        import packed_userdata
        work = Path(resources.enter_context(tempfile.TemporaryDirectory(prefix="madrid-qemu-")))
        packed = packed_userdata.build(a, disks, work)
        media["packed"] = packed[1]
    (a.out / "inputs.json").write_text(json.dumps(media, indent=2) + "\n")
    order = ORDERS[a.order]
    drives = transport.guest_block(packed) if a.guest_userdata else transport.blockdev(disks, order, packed)
    # Reuse the firmware project's Stage 5 replay checks and machine. The
    # intermediate ESP never boots. Only the read-only final payload is run.
    with tempfile.TemporaryDirectory(dir=a.out) as tmp:
        pre = SimpleNamespace(**vars(a))
        pre.out = Path(tmp)
        info, command, kernel = xnu_chain.stage(pre, stage5)
        check(sha(kernel) == meta["candidate_sha256"], "different Stage 5 kernel")
        machine = command[:command.index("-device")]
        dest = a.out / "stage"
        shutil.copytree(pre.out / "stage", dest)
    if a.guest_userdata:
        info["serial"] = dict(slot=31, events=[], single_device=True)
    elif a.systemos_first:
        info["serial"] = dict(slot=systemos_slot(order), events=[])
    menu(dest / "EFI/UniXNU/unixnu.toml", order, a.systemos_first, a.guest_userdata)
    payloads = dest / "EFI/UniXNU/Payloads"
    policy_file = payloads / "kernel.macho.vroot"
    shutil.copyfile(a.policy / policy_file.name, policy_file)
    check(sha(policy_file) == meta["qemu_storage"]["policy_sha256"], "policy changed in transit")
    tree = transport.describe(machine, drives, a.upstream, a.out, payloads / "kernel.macho.adt",
                              root, media["root_match_volume_uuid"], rtc=rtc)
    if rtc:
        tree["pl031"] = True
    volume, record = xnu_volume.prepare(a.upstream, dest, a.out)
    cmd = xnu_volume.command(a.bundle, volume, record, a.out) + drives
    check(cmd[:len(machine)] == machine, "FDT is for a different machine")
    stage = {p.relative_to(dest).as_posix(): sha(p) for p in dest.rglob("*") if p.is_file()}
    for suffix in ("kernel.macho", "kernel.macho.trustcache"):
        name = "EFI/UniXNU/Payloads/" + suffix
        check(stage[name] == info["stage"][name], "kernel or trust cache changed since Stage 5")
    info.update(volume=sha(volume), stage=stage, order=order, tree=tree, storage=meta["qemu_storage"],
                inputs=sha(a.out / "inputs.json"), strict=sha(a.collection / "strict.json"))
    if a.observe_processes:
        import process_trace
        info["process_layout"] = process_trace.layout(a.kernel, meta)
    if a.observe_mounts:
        import process_trace
        info["mount_layout"] = process_trace.layout(a.kernel, meta, mounts=True)
    return info, cmd, payloads / "kernel.macho", packed


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("uefi", "bundle", "upstream", "run", "collection", "kernel", "package", "ipsw",
                "os", "systemos", "policy", "out"):
        cli.add_argument("--" + key, type=Path, required=True)
    cli.add_argument("--order", choices=ORDERS, default="both")
    cli.add_argument("--observe-processes", action="store_true",
                     help="inspect BSD bootstrap using the matching native kernel's process-layout.json")
    cli.add_argument("--observe-mounts", action="store_true",
                     help="observe VFS_ROOT, mount lists and available volume attributes using mount-layout.json")
    cli.add_argument("--observe-publication", action="store_true",
                     help="trace IOKit volume registration and selection before mounting root")
    cli.add_argument("--observe-queues", action="store_true",
                     help="correlate QEMU's VirtIO queues with XNU read-only block counters")
    cli.add_argument("--observe-root-io", action="store_true",
                     help="sample QMP queues and XNU counters at root ioctl call and return")
    cli.add_argument("--packed-userdata", action="store_true",
                     help="build a temporary SHNGROOT image, boot read-only slices and confirm them via QMP")
    cli.add_argument("--userdata-cache-parent", type=Path,
                     help="parent for a new temporary input cache, preferably on the raw input volume")
    cli.add_argument("--systemos-first", action="store_true",
                     help="require SystemOS media matching before starting OS (OS-only tests refusal)")
    cli.add_argument("--observe-ranges", action="store_true",
                     help="hash read ranges per volume on a SystemOS-first two-volume boot")
    cli.add_argument("--observe-buffers", action="store_true",
                     help="compare completed IOKit and BSD reads with both raw disks (implies ordered ranges)")
    cli.add_argument("--observe-calendar", action="store_true",
                     help="compare XNU boot calendar and platform source, including pre-RTC builds")
    cli.add_argument("--guest-userdata", action="store_true",
                     help="attach one complete SHNGROOT file and require guest window publication")
    a = cli.parse_args()
    if a.observe_root_io:
        if a.order == "os":
            cli.error("--observe-root-io requires both OS and SystemOS")
        a.observe_mounts = a.observe_queues = True
    if a.observe_mounts:
        a.observe_publication = True
    if a.observe_buffers:
        a.observe_ranges = a.systemos_first = True
    if a.guest_userdata:
        if a.order != "both" or a.packed_userdata:
            cli.error("--guest-userdata requires two windows without host slicing or reordering")
        a.packed_userdata = a.systemos_first = True
    if a.userdata_cache_parent and (not a.packed_userdata or not a.userdata_cache_parent.is_dir()):
        cli.error("--userdata-cache-parent requires a packed disk mode and an existing directory")
    if a.observe_ranges and (not a.systemos_first or a.order == "os"):
        cli.error("--observe-ranges requires SystemOS-first publication of both windows")
    a.out.mkdir(parents=True, exist_ok=False)
    check(not subprocess.check_output(["git", "-C", a.uefi, "status", "--porcelain", "--", "tools"]),
          "uncommitted firmware tools")
    sys.path.extend(str(p.resolve()) for p in (a.uefi / "tools", a.upstream / "scripts",
                    a.upstream / "scripts/qemu-entry", a.upstream / "kits/XnuPrelink"))
    import xnu_chain
    with ExitStack() as resources:
        info, cmd, kernel, packed = prepare(a, resources)
        adapter = SimpleNamespace(**vars(stage5))
        adapter.BOOT_ARGS = boot_args(info["order"], a.systemos_first, a.guest_userdata)
        adapter.kernel_log = lambda text: stage5.kernel_log(text, adapter.BOOT_ARGS)
        buffers = None
        if a.observe_buffers:
            import read_buffers
            check(cmd[cmd.index("-machine") + 1].split(",")[0] == "virt" and
                  cmd[cmd.index("-m") + 1] == "2048M", "expected the 2 GiB QEMU virt guest")
            buffers = read_buffers.Observer()
        early = EarlyTrace(buffers) if a.systemos_first else None
        root_io = None
        if a.observe_root_io:
            import virtio_queues
            root_io = virtio_queues.RootIO(packed)
        observer = root_trace.inspect_root(a.out, observe_publication=a.observe_publication or a.systemos_first,
                                           early=early, root_io=root_io)
        if a.observe_calendar or info["tree"].get("pl031"):
            from qemu_storage import clock
            check(cmd[cmd.index("-machine") + 1].split(",")[0] == "virt" and "-rtc" not in cmd,
                  "expected default QEMU virt clock")
            observer = clock.observe(observer, info["tree"].get("pl031", False))
        if a.observe_queues or packed or a.systemos_first:
            import virtio_queues
            if a.observe_ranges:
                trace = Path(resources.enter_context(tempfile.TemporaryDirectory())) / "reads.log"
                cmd = [*cmd, "-d", "trace:virtio_blk_handle_read", "-D", str(trace)]
            with virtio_queues.observe(cmd, observer, packed, root_io=root_io) as (command, probe):
                options = {"before_root": early.begin} if early else {}
                xnu_chain.run(a, adapter, info, command, kernel, probe, **options)
            if a.observe_ranges:
                observed = {}
                ranges = virtio_queues.read_ranges(trace, info, observed=observed,
                                                   transfers=buffers.trace if buffers else None)
        else:
            xnu_chain.run(a, adapter, info, cmd, kernel, observer)
        if packed:
            check(sha(packed[0]) == packed[1]["image_sha256"], "packed disk changed while booting")
    check(all(sha(a.out / "stage" / key) == val for key, val in info["stage"].items()),
          "payload changed during boot")
    check(sha(a.out / "inputs.json") == info["inputs"], "verified media report changed")
    media = json.loads((a.out / "inputs.json").read_bytes())
    root_handoff.confirm(info, media)
    if a.systemos_first:
        check_sectors(info["serial"], media)
    result = root_trace.assess(info)
    if a.observe_root_io:
        result["root_io"] = virtio_queues.root_activity(info)
    if "calendar" in info:
        result["calendar"] = info["calendar"]
    if a.observe_mounts:
        import root_vfs
        result["vfs_mount_counts"] = root_vfs.confirm(info)
        result["root_snapshots"] = [sample["entries"][0]["snapshot"] for sample in info["vfs_root"]["samples"]]
        if "format" in info["vfs_root"]:
            result["root_format"] = info["vfs_root"]["format"]
    if a.observe_ranges:
        import apfs_checkpoint
        result["read_ranges"] = ranges
        console = (a.out / "storage.log").read_text("utf8", errors="replace")
        result["checkpoint_reads"] = apfs_checkpoint.observed(console, media["volumes"], info["bsd_volume"], observed)
    if buffers:
        result["read_buffers"] = buffers.confirm(info, {"OS": a.os, "SystemOS": a.systemos}, media)
        if a.observe_root_io:
            initial = info["root_io"][0]["counts"]["native_virtio_verified_blocks"]
            result["buffer_scope"] = dict(through="ioctl_call", verified_blocks=initial,
                                          later_blocks=info["counts"]["native_virtio_verified_blocks"] - initial)
    if packed:
        result["packed_unchanged"] = True
        result["packed_sha256"] = packed[1]["image_sha256"]
    if a.observe_processes:
        import process_trace
        import launchd_exec
        result["pid1_observed"] = process_trace.confirm(info)
        result["launchd_exec_confirmed"] = launchd_exec.confirm(info["init_exec"], result["apple_root_authenticated"])
        result["init_path_attempts"] = len(info["init_exec"]["attempts"])
    status = info["security_log"]
    check(status["model"] and status["vm"] and not status["pmgr_panic"]
          and status["trust_cache_modules"] == ["0", "1"], "incomplete platform security log")
    result.update(chain=sha(a.out / "chain.json"), console=sha(a.out / "storage.log"),
                  apple_root_errno=info["apple_root_errno"], ignition_errno=info["ignition_errno"],
                  launchd_observed=info["launchd_observed"])
    (a.out / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    if not result["apple_root_authenticated"]:
        sys.exit("Root authentication failed. Stage 6 has not passed.")
    if not result["ignition_success"]:
        sys.exit("Image4 has not returned success.")
    check(info["launchd_observed"] is True, "missing launchd EL0 proof")
    print("Observed root authentication, ignition return and launchd at EL0.")


if __name__ == "__main__":
    main()

"""Build a disposable UniXNU userdata image for QEMU, with no phone geometry."""
from contextlib import redirect_stdout, redirect_stderr
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import tempfile
import tomllib
from types import SimpleNamespace

from check_board import PROFILE, ROOT
from extract import check
from root_media import WINDOWS, root_uuid
from stage5 import sha

ALIGN = 1 << 20
ORDER = ("OS", "SystemOS")


def layout(windows):
    cursor, entries = ALIGN, []
    for role in ORDER:
        disk = windows[role]
        size = disk["size"]
        check(size > 0 and size % 512 == 0, "invalid disk length")
        entries.append(dict(name=role, offset=cursor, size=size, sha256=disk["sha256"]))
        cursor += (size + ALIGN - 1) // ALIGN * ALIGN
    return cursor, entries


def manifest(header, windows):
    """Validate the complete SHNGROOT v1 block, including padding and offsets."""
    total, expected = layout(windows)
    check(len(header) == 4096 and struct.unpack_from("<8sIIQ", header) == (b"SHNGROOT", 1, 2, total),
          "wrong SHNGROOT header")
    check(hashlib.sha256(header[:4064]).digest() == header[4064:] and not any(header[280:4064]),
          "invalid SHNGROOT digest or reserved bytes")
    for number, item in enumerate(expected):
        fields = struct.unpack_from("<32sQQII32s40s", header, 24 + 128 * number)
        check(fields == (item["name"].encode().ljust(32, b"\0"), item["offset"], item["size"], 512, 1,
                         bytes.fromhex(item["sha256"]), bytes(40)), "wrong read-only window: " + item["name"])
    return expected


def inspect(image, report, windows):
    """Read the actual stored windows and all alignment gaps before starting QEMU."""
    total, expected = layout(windows)
    check(image.is_file() and image.stat().st_size == total == report["image_bytes"] == report["userdata_bytes"]
          and report["windows"] == expected and report["objects"] == []
          and report["source"] == "local" and report["hardware_tested"] is False, "wrong packed image report")
    digest = hashlib.sha256()
    with image.open("rb") as stream:
        header = stream.read(4096)
        entries = manifest(header, windows)
        check(hashlib.sha256(header).hexdigest() == report["manifest_sha256"], "manifest report disagrees")
        digest.update(header)
        for entry in entries:
            gap = entry["offset"] - stream.tell()
            data = stream.read(gap)
            check(len(data) == gap and not any(data), "invalid window padding")
            digest.update(data)
            window = hashlib.sha256()
            left = entry["size"]
            while left:
                data = stream.read(min(left, 8 << 20))
                check(data, "short virtual userdata window")
                digest.update(data)
                window.update(data)
                left -= len(data)
            check(window.hexdigest() == entry["sha256"], "stored disk digest mismatch")
        padding = stream.read(ALIGN)
        check(not any(padding) and stream.tell() == total, "invalid trailing padding")
        digest.update(padding)
    check(digest.hexdigest() == report["image_sha256"], "userdata image digest mismatch")
    return {key: report[key] for key in ("image_bytes", "image_sha256", "manifest_sha256", "windows")}


def stage_sources(disks, raw, work, total, windows):
    """Try hard links first, then budget only the copies needed before building userdata."""
    pending, modes = [], {}
    for role in ORDER:
        source = disks[role].resolve(strict=True)
        size = windows[role]["size"]
        check(source.is_file() and source.stat().st_size == size, "local raw image required")
        target = raw / (role + ".raw.dmg")
        try:
            os.link(source, target)
        except OSError:
            check(not os.path.lexists(target), "input cache target already exists")
            pending.append((source, target, size))
            modes[role] = "copy"
        else:
            check(source.samefile(target), "unexpected input hard link")
            modes[role] = "hardlink"
    copies = sum(size for _, _, size in pending)
    shared = raw.stat().st_dev == work.stat().st_dev
    needed = total + (copies if shared else 0)
    check(shutil.disk_usage(work).free > needed,
          f"need {needed} bytes for userdata and any copies on the temporary volume, "
          "use --userdata-cache-parent on the raw input volume or choose a larger temporary volume")
    if copies and not shared:
        check(shutil.disk_usage(raw).free > copies, f"need {copies} bytes on the input cache volume")
    for source, target, _ in pending:
        shutil.copyfile(source, target)
    return dict(methods=modes, copied_bytes=copies, shared_volume=shared, temporary_bytes=needed)


def build(a, disks, work):
    """Use the upstream builder on two existing raw inputs in a fresh cache."""
    from unixnu import profiles, userdata

    profile = tomllib.loads((ROOT / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))
    board = profiles.merge(profile, tomllib.loads((ROOT / "board.toml").read_text("utf8")))
    root_uuid(board)
    total, _ = layout(WINDOWS)
    # This in-memory extent describes only a file, starting at byte zero.
    board["userdata"] = dict(windows=board["userdata"]["windows"], first_lba=0,
                             last_lba=total // 4096 - 1, lba_bytes=4096)
    archive = a.ipsw.resolve(strict=True)
    check(archive.is_file(), "local IPSW required")
    parent = getattr(a, "userdata_cache_parent", None) or a.out
    check(parent.is_dir(), "input cache parent must be an existing directory")
    with tempfile.TemporaryDirectory(prefix="madrid-inputs-", dir=parent) as cache:
        ctx = SimpleNamespace(board=board, args=SimpleNamespace(object=[]), work=work,
                              out_root=Path(cache), option_text=lambda *_: str(archive))
        raw = ctx.out_root / "ipsw" / board["ipsw"]["build"]
        raw.mkdir(parents=True)
        staging = stage_sources(disks, raw, work, total, WINDOWS)
        # The standard report includes a physical flash suggestion. Keep it
        # and the transient build output inside this disposable host experiment.
        with open(os.devnull, "w") as quiet, redirect_stdout(quiet), redirect_stderr(quiet):
            userdata.build(ctx, dry_run=True)
            image = userdata.build(ctx)
        _, expected, report = userdata.paths(ctx)
        check(image == expected and image.resolve().is_relative_to(work.resolve()), "unexpected image path")
        summary = inspect(image, json.loads(report.read_bytes()), WINDOWS)
    return image, dict(summary, input_cache=staging)

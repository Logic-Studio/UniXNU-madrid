"""Prepare original 24A446 read-only OS and SystemOS media for the QEMU ESP."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import plistlib
import re
import struct
import subprocess
import sys
import tempfile
import tomllib
from types import SimpleNamespace
import uuid

DEVICE = Path(__file__).resolve().parents[2]
PROFILE = DEVICE / "os-profiles/ios-27.0.1-24A446/profile.toml"
WINDOWS = (("OS", "OS"), ("SystemOS", "Cryptex1,SystemOS"))
LIMIT = 128 << 20


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def source(ctx, ipsw):
    from unixnu.ipsw import Ipsw
    board = tomllib.loads(PROFILE.read_text("utf8"))
    config = board["ipsw"]
    require((config["product"], config["device_class"], config["build"]) ==
            ("iPhone17,1", "d93ap", "24A446"), "wrong phone profile")
    # This device pin covers the whole ZIP. The upstream member cache takes a
    # filename-to-digest map under the same key. Never treat one as the other.
    digest = config.pop("sha256")
    require(ipsw.is_file() and sha(ipsw) == digest, "wrong full IPSW SHA-256")
    ctx.board = board
    return Ipsw(ctx, str(ipsw.resolve())), digest


def check_profile(info):
    board = tomllib.loads(PROFILE.read_text("utf8"))
    require(info["ipsw"] == board["ipsw"]["sha256"] and
            board["userdata"]["windows"] == [dict(name=n, component=c) for n, c in WINDOWS] and
            list(info["windows"]) == [n for n, _ in WINDOWS], "wrong source or window order")
    for name, component in WINDOWS:
        window = info["windows"][name]
        require(window["component"] == component and window["size"] == 4096 * window["blocks"] > 0 and
                window["sha256"] == board["root"][name.lower() + "_image_sha256"] and
                window["uuid"] == board["root"][name.lower() + "_volume_uuid"], "unexpected " + name)


def volume_uuid(devices, containers):
    # Only consider containers backed by the read-only attachment we created.
    matches = []
    for container in containers:
        stores = {s["DeviceIdentifier"] for s in container.get("PhysicalStores", [])}
        if stores and stores <= devices:
            matches.extend(container["Volumes"])
    if len(matches) != 1:
        matches = [v for v in matches if "System" in v.get("Roles", [])]
    require(len(matches) == 1, "ambiguous attached APFS system volume")
    identity = matches[0].get("APFSVolumeUUID") or matches[0]["VolumeUUID"]
    return str(uuid.UUID(identity)).upper()


def identify(dmg):
    response = subprocess.check_output(["hdiutil", "attach", "-nomount", "-readonly", "-noautofsck",
                                        "-plist", str(dmg)])
    handles = [e["dev-entry"] for e in plistlib.loads(response)["system-entities"] if e.get("dev-entry")]
    require(handles and re.fullmatch(r"/dev/disk[0-9]+", handles[0]), "missing attachment")
    try:
        listing = plistlib.loads(subprocess.check_output(["diskutil", "apfs", "list", "-plist"]))
        return volume_uuid({Path(d).name for d in handles}, listing["Containers"])
    finally:
        subprocess.run(["hdiutil", "detach", handles[0]], check=True)


def pack(policies):
    require(len(policies) == 2 and all(len(p) > 544 and p[:8] == b"VROOT01\0" for p in policies),
            "need two full VerifiedRoot envelopes")
    cursor = 32 + 16 * len(policies)
    table = bytearray()
    for p in policies:
        table += struct.pack("<QQ", cursor, len(p))
        cursor += len(p)
    require(cursor <= LIMIT, "root policy bundle exceeds DarwinBoot limit")
    return struct.pack("<8sQQQ", b"VROOTB01", 1, 2, cursor) + table + b"".join(policies)


def prepare(upstream, ipsw, out):
    from unixnu import root_policies, userdata
    require(platform.system() == "Darwin", "upstream AEA and policy generation require a macOS build host")
    out.mkdir(parents=True)
    with tempfile.TemporaryDirectory(dir=out) as directory:
        tree = Path(directory).resolve()
        archive, digest = source(SimpleNamespace(out_root=tree), ipsw)
        info = dict(ipsw=digest, upstream=subprocess.check_output(
            ["git", "-C", upstream, "rev-parse", "HEAD"], text=True).strip(), windows={})
        policies, anchors = [], set()
        for name, component in WINDOWS:
            print("Preparing", name, archive.info(component), flush=True)
            dmg = archive.disk_image(component)
            identity = identify(dmg)
            image = tree / (name + ".raw")
            size = userdata.image_size(dmg)
            with image.open("xb") as target:
                for chunk in userdata.disk_blocks(dmg, size):
                    target.write(chunk)
            require(image.stat().st_size == size and size % 512 == 0, "unusable raw disk size")
            subprocess.run([sys.executable, upstream / "scripts/make-root-policies.py",
                            "--tree", tree, "--output", tree / "headers",
                            "--window", f"{name}={image}:{identity}"], check=True)
            folder = tree / "build" / ("verified-root-" + name)
            record = json.loads((folder / "verification.json").read_bytes())
            raw_hash = sha(image)
            header = root_policies.validate(tree / "headers" / name, raw_hash, identity)
            anchor = header["trusted-key.bin"]
            anchors.add(anchor)
            envelope = (folder / "manifest.bin").read_bytes()
            require(envelope[:544] == header["manifest.header.bin"] and
                    len(envelope) == 544 + 32 * record["blocks_verified"] and record["image_bytes"] == size,
                    "inconsistent full policy")
            policies.append(envelope)
            info["windows"][name] = dict(component=component, member=archive.member(component),
                                         size=size, sha256=raw_hash, uuid=identity, blocks=record["blocks_verified"])
            # These are files created inside this invocation's private scratch tree.
            for path in {image, dmg, archive.cache / Path(archive.member(component)).name}:
                require(path.resolve().is_relative_to(tree), "unexpected extraction destination")
                path.unlink()
        require(len(anchors) == 1 and len({w["size"] for w in info["windows"].values()}) == 2 and
                len({w["uuid"] for w in info["windows"].values()}) == 2, "ambiguous root binding")
        check_profile(info)
        anchor, = anchors
        # Like build-sheng-source-storage.py, the verification anchor is linked
        # independently of the ESP. The private signing key stays in scratch.
        unit = tree / "RootAnchor.c"
        unit.write_text("#include <stdint.h>\nconst uint8_t verified_root_key[395] = {" +
                        ",".join(map(str, anchor)) + "};\n", encoding="ascii")
        subprocess.run(["xcrun", "--sdk", "iphoneos", "clang", "-target", "arm64e-apple-ios27.0",
                        "-c", unit, "-o", out / "RootAnchor.o"], check=True)
        (out / "kernel.macho.vroot").write_bytes(pack(policies))
        info.update(bundle=sha(out / "kernel.macho.vroot"), anchor_object=sha(out / "RootAnchor.o"),
                    anchor=hashlib.sha256(anchor).hexdigest(), qemu_booted=False)
    (out / "media.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("upstream", "ipsw", "out"):
        parser.add_argument("--" + option, type=Path, required=True)
    a = parser.parse_args()
    sys.path.insert(0, str(a.upstream.resolve() / "scripts"))
    prepare(a.upstream.resolve(), a.ipsw, a.out.resolve())

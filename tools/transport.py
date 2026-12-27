"""D93AP read-only raw disks attached as two modern QEMU VirtIO MMIO endpoints."""
import json
import plistlib
import struct
import subprocess
import sys

from extract import check
from root_media import WINDOWS
import stage5


def guest_block(packed):
    """One unsliced raw node. The guest must discover both windows."""
    image, report = packed
    path = image.resolve(strict=True)
    check(path.is_file() and path.stat().st_size == report["image_bytes"], "wrong userdata image")
    options = {"driver": "raw", "node-name": "d93-userdata", "read-only": True,
               "file": {"driver": "file", "filename": str(path), "read-only": True, "locking": "off"}}
    return ["-global", "virtio-mmio.force-legacy=false", "-blockdev", json.dumps(options),
            "-device", "virtio-blk-device,drive=d93-userdata"]


def blockdev(disks, order, packed=None):
    """No QEMU protocols or device options come from the file name."""
    check(order in [("OS",), ("OS", "SystemOS"), ("SystemOS", "OS")], "invalid disk order")
    options = ["-global", "virtio-mmio.force-legacy=false"]
    for key in order:
        path = disks[key].resolve(strict=True)
        check(path.is_file() and path.stat().st_size == WINDOWS[key]["size"], "regular raw disk required")
        if packed:
            path = packed[0].resolve(strict=True)
            check(path.is_file() and path.stat().st_size == packed[1]["image_bytes"], "wrong packed disk")
        name = "d93-" + key.lower()
        desc = {"driver": "raw", "node-name": name, "read-only": True,
                "file": {"driver": "file", "filename": str(path), "read-only": True, "locking": "off"}}
        if packed:
            window, = [row for row in packed[1]["windows"] if row["name"] == key]
            check(window["size"] == WINDOWS[key]["size"] and window["sha256"] == WINDOWS[key]["sha256"],
                  "wrong packed window")
            desc.update(offset=window["offset"], size=window["size"])
        options += ["-blockdev", json.dumps(desc), "-device", "virtio-blk-device,drive=" + name]
    return options


def describe(machine, drives, upstream, out, adt, root, root_uuid, *, rtc=False):
    """Use the same machine and disk arguments when dumping the QEMU FDT."""
    from unixnu.devicetree import node
    check(root_uuid == WINDOWS["OS"]["uuid"], "OS profile and read policy disagree")
    fdt = out / "virt.dtb"
    args = machine.copy()
    args[args.index("-machine") + 1] += ",dumpdtb=" + str(fdt.resolve())
    subprocess.run([*args, *drives], check=True, timeout=30, stdin=subprocess.DEVNULL)
    subprocess.run([sys.executable, "-B", upstream / "scripts/qemu-entry/make-dt.py",
                    "--armvirt", "--armcpu", "--qemu-vmm-present", "--nvram-proxy",
                    "--amfi-platform-only", "--trust-cache", "--crypto-hash-method", "sha2-384",
                    "--osenvironment", "main", "--smp", "8", "--qemu-accel", "tcg",
                    "--dram-size", str(2 << 30), "--owned-memory-size", str(512 << 20),
                    "--virtio-mmio-fdt", fdt, "--root-match-volume-uuid", root_uuid,
                    "--output", adt], check=True)
    tree = stage5.describe_virt(adt)
    stage5.check_qemu_vmm(tree)
    chosen = tree["/device-tree/chosen"]
    mmap = tree["/device-tree/chosen/memory-map"]
    rule = chosen["root-matching"]
    check(rule.endswith(b"\0") and plistlib.loads(b'<?xml version="1.0"?>' + rule[:-1]) ==
          {"IOProviderClass": "IOMedia", "IOPropertyMatch": {"UUID": WINDOWS["OS"]["uuid"]}}
          and chosen["osenvironment"] == b"main\0" and mmap["TrustCache"] == bytes(16)
          and "RAMDisk" not in mmap and "RootPolicies" not in mmap, "unexpected root selection")
    ranges = [struct.unpack("<QQ", val["reg"]) for key, val in tree.items()
              if key.startswith("/device-tree/arm-io/virtio-mmio-")]
    check(len(ranges) == 32 and ranges[-2:] == [(0x2003c00, 512), (0x2003e00, 512)],
          "review transport match against changed QEMU FDT")
    mmap["RootPolicies"] = bytes(16)
    tree["/device-tree"].update({"model": b"iPhone17,1\0", "target-type": b"D93\0"})
    if rtc:
        from qemu_storage import clock
        platform = tree["/device-tree"]
        check(platform["compatible"] == clock.VIRT and clock.PROPERTY not in platform
              and "/device-tree/arm-io/rtc" not in tree, "unexpected clock platform")
        platform[clock.PROPERTY] = clock.resource(fdt.read_bytes())
    chosen["board-id"] = struct.pack("<I", 12)
    check(len(root) == 208 and "system-volume-auth-blob" not in chosen, "expected raw D93AP isys payload")
    chosen["system-volume-auth-blob"] = root

    def encode(path):
        children = [encode(n) for n in tree if n.rsplit("/", 1)[0] == path]
        props = [(k, v) for k, v in tree[path].items() if k != "name"]
        return node(path.rsplit("/", 1)[1], props, children)
    raw = encode("/device-tree")
    check(stage5.unpack_adt(raw) == tree, "inconsistent final ADT")
    adt.write_bytes(raw)
    return dict(fdt=stage5.sha(fdt), adt=stage5.sha(adt), virtio_count=len(ranges),
                windows=ranges[-2:], root_uuid=root_uuid, root_input_size=len(root))

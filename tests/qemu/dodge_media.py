"""Build a private Data disk from the Madrid DBRDISK1 seed and SHNGDATA v1 store."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
from uuid import UUID

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import dodge_store
import volumes
from qmp import require

SIZE, BLOCK = dodge_store.IMAGE_BYTES, dodge_store.PAGE
CONTAINER = UUID("e641ff0a-ca00-5384-ae38-c513d7446fcb")
VOLUME = UUID("10288899-7ae3-5afb-9fca-e3935e0d413c")


def check_container(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size == SIZE,
            "Expected a local Madrid Data file")
    with path.open("rb") as stream:
        nx = stream.read(BLOCK)
    require(nx[32:36] == b"NXSB" and volumes.checksum(nx) and nx[72:88] == CONTAINER.bytes and
            struct.unpack_from("<IQ", nx, 36) == (BLOCK, SIZE // BLOCK), "Unexpected Madrid Data container")


def check_data(path, digest):
    check_container(path)
    record = volumes.verify(path, SIZE, digest, str(VOLUME).upper())
    with path.open("rb") as stream:
        for offset in record["superblocks"]:
            stream.seek(offset)
            block = stream.read(BLOCK)
            require(block[704:709] == b"Data\0" and struct.unpack_from("<H", block, 0x3c4)[0] == 0,
                    "Unexpected development Data name or role")
    return record


def unpack(packed, output, packer):
    """Expand the checked CI artifact to a new raw file. Never open an existing output for writing."""
    sys.path.insert(0, str(packer.resolve(strict=True)))
    import packed_ramdisk
    manifest = json.loads(packed.with_name("data-seed.json").read_bytes())
    require(packed.is_file() and not packed.is_symlink() and
            32 <= packed.stat().st_size == manifest["encoded_bytes"] <= packed_ramdisk.MAX_INPUT,
            "Unexpected encoded seed length")
    data = packed.read_bytes()
    require(manifest["packed"] is True and sha256(data).hexdigest() == manifest["encoded_sha256"],
            "Unexpected packed seed digest")
    size, extents = packed_ramdisk.regions(data)
    require(size == manifest["bytes"] == SIZE, "Unexpected packed seed capacity")
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("xb") as stream:
        stream.truncate(size)
        for offset, chunk in extents:
            stream.seek(offset)
            stream.write(chunk)
    try:
        return check_data(output, manifest["sha256"])
    except BaseException:
        output.unlink()
        raise


def selected(args):
    seed, store = getattr(args, "dodge_seed", None), getattr(args, "dodge_store", None)
    require(bool(seed) == bool(store), "Pass both --dodge-seed and --dodge-store")
    require(seed or not getattr(args, "dodge_system_overlays", False),
            "--dodge-system-overlays requires a Dodge Data pair")
    if seed:
        require(args.armvirt and args.virtio_kernel and args.os_image and args.systemos_image and
                not args.virtual_luns and not args.read_only,
                "Dodge requires ArmVirt, direct VirtIO storage, both originals and writable Data")
    return bool(seed)


class Disks:
    """Two original system disks or fresh qcow2 views, plus a private raw Data copy."""

    def __init__(self, folder, files, records, seed, store, *, overlay_qemu=None):
        self.files = files
        self.originals = records
        self.seed, self.store = seed, store
        self.work = (folder/"data.apfs").absolute()
        require(not set(",\r\n") & set(str(self.work.resolve())), "Unsafe QEMU Data path")
        check_container(seed)
        self.before = dodge_store.prepare(seed, store, self.work)
        # Trace APFS objects at their actual offsets in the pre-boot snapshot.
        data = check_data(self.work, self.before["snapshot_sha256"])
        self.records = dict(records, v57data=data)
        self.system = None
        if overlay_qemu is not None:
            import cow_media
            self.system = cow_media.Disks(folder/"system", overlay_qemu, files, records)

    def drives(self):
        pair = self.system.drives() if self.system else volumes.drives(*self.files)
        return pair + [
            "-drive", "if=none,id=v57data,format=raw,readonly=off,cache=writethrough,file=" + str(self.work),
            "-device", "virtio-blk-device,drive=v57data,logical_block_size=512,serial=MADRID-DODGE-DATA-1"]

    def statistics(self, monitor):
        # These are top-level device statistics. Validate the backing nodes separately.
        rows = volumes.statistics(monitor, self.records, writable=True)
        if not self.system:
            for name in self.originals:
                require(rows[name]["wr_operations"] == rows[name]["wr_bytes"] == 0, "Write to an original")
        return rows

    def inspect(self, monitor, *, firmware, variables):
        require(firmware and variables is None, "Dodge requires embedded ArmVirt")
        sources = dict(pflash0=firmware, v57os=self.files[0], v57systemos=self.files[1], v57data=self.work)
        rows = [r for r in monitor.command("query-block") if r.get("inserted") is not None]
        devices = {r["device"]: r["inserted"] for r in rows}
        require(len(rows) == len(sources) and devices.keys() == sources.keys(), "Unexpected Dodge drives")
        nodes = monitor.command("query-named-block-nodes")
        permitted = [self.work]
        if self.system:
            self.system.validate_views(devices, nodes)
            permitted.extend(self.system.top.values())
        for name, path in sources.items():
            if self.system and name in self.originals:
                continue
            disk = devices[name]
            require(disk["ro"] is (name != "v57data") and disk["drv"] == "raw" and
                    Path(disk["file"]).samefile(path) and not disk.get("backing_file") and
                    disk["image"]["virtual-size"] == path.stat().st_size, "Unexpected Dodge disk " + name)
        cache = devices["v57data"]["cache"]
        require(cache["writeback"] is False and cache["no-flush"] is False, "Data flush disabled")
        for node in nodes:
            if not node["ro"]:
                path = Path(node["file"])
                require(path.is_absolute() and any(path.samefile(item) for item in permitted),
                        "Writable backend outside the private disk set")
        return self.statistics(monitor)

    def finish(self):
        """Publish a complete session only after QEMU closes its raw file."""
        check_container(self.work)
        after = dodge_store.commit(self.seed, self.store, self.work, self.before)
        self.work.unlink()

        def public(state):
            return {key: value for key, value in state.items() if key != "working_id"}

        return dict(format="SHNGDATA v1", page_bytes=BLOCK, originals_read_only=True,
                    system_views_writable=self.system is not None, data_writable=True,
                    data_volume_uuid=str(VOLUME), before=public(self.before),
                    after=public(after), data_mount_confirmed=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packed", type=Path, required=True, help="scratch-data.img next to data-seed.json")
    parser.add_argument("--output", type=Path, required=True, help="New data-seed.apfs")
    parser.add_argument("--packer", type=Path, default=Path(__file__).resolve().parents[3]/"UniXNU/drivers/DarwinBoot/Test")
    args = parser.parse_args()
    print(json.dumps(unpack(args.packed, args.output, args.packer), indent=2))

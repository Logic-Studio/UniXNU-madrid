"""Persistent writable disk views for a single local QEMU test, with measured original backings."""
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess

import ufs_media
import volumes
from wiring import require


def local(path):
    name = path.resolve(strict=True).as_posix()
    require(not name.startswith("//") and not set(',"\n\r') & set(name), "unsupported QEMU disk path")
    return name


def image_tool(qemu):
    directory = Path(shutil.which(qemu) or qemu).resolve(strict=True).parent
    path = shutil.which("qemu-img", path=str(directory))
    require(path, "qemu-img next to qemu-system-aarch64 required")
    return Path(path)


class Disks:
    """Create a fresh pair, never update a pre-existing overlay or commit it to the original."""
    def __init__(self, directory, exe, files, records, *, luns=False):
        self.tool = image_tool(exe)
        self.files = tuple(f.resolve(strict=True) for f in files)
        self.directory = directory.resolve()
        self.directory.mkdir(exist_ok=False)
        local(self.directory)
        self.luns = luns
        if luns:
            header, total = ufs_media.root_header(records)
            self.header = sha256(header).hexdigest()
            self.sizes = ufs_media.compose(self.directory, self.files, header, total)
            self.sources = {"d0": ("vmdk", self.directory/"lun0.vmdk"),
                            "d4": ("qcow2", self.directory/"lun4.qcow2")}
        else:
            self.sizes = {k: records[k]["bytes"] for k in ("v57os", "v57systemos")}
            self.sources = {key: ("raw", path) for key, path in zip(self.sizes, self.files, strict=True)}
        self.top = {key: self.directory/(key+".qcow2") for key in self.sources}
        for key, (fmt, source) in self.sources.items():
            subprocess.run([self.tool, "create", "-q", "-f", "qcow2", "-F", fmt, "-b",
                            local(source), self.top[key]], check=True, timeout=45)
        self.check()

    def check(self):
        """Only run qemu-img when QEMU is closed."""
        report = {}
        for key, (fmt, source) in self.sources.items():
            path = self.top[key]
            require(path.is_file() and not path.is_symlink() and path.resolve().parent == self.directory,
                    "unexpected overlay path")
            info = json.loads(subprocess.check_output([self.tool, "info", "-f", "qcow2", "--output=json", path],
                                                      timeout=30))
            require(info["format"] == "qcow2" and info["virtual-size"] == self.sizes[key] and
                    info["backing-filename-format"] == fmt and Path(info["backing-filename"]).samefile(source)
                    and not info.get("dirty-flag", False), "unexpected qcow2 backing")
            subprocess.run([self.tool, "check", "-q", "-f", "qcow2", path], check=True, timeout=60)
            report[key] = dict(file=path.name, bytes=self.sizes[key], format="qcow2", backing=fmt,
                               writable=True, cache="writethrough", check_passed=True)
        return report

    def drives(self):
        args = ["-global", "virtio-mmio.force-legacy=false"]
        for key, path in self.top.items():
            args += ["-drive", f"if=none,id={key},format=qcow2,cache=writethrough,readonly=off,file={local(path)}",
                     "-device", f"virtio-blk-device,drive={key},logical_block_size=512"]
        return args

    def inspect(self, monitor, *, firmware=None, variables=None):
        rows = [r for r in monitor.command("query-block") if r.get("inserted") is not None]
        devices = {r["device"]: r["inserted"] for r in rows}
        allowed = set(self.sources)
        if firmware is not None:
            allowed.add("pflash0")
            rom = devices["pflash0"]
            require(rom["ro"] is True and rom["drv"] == "raw" and Path(rom["file"]).samefile(firmware)
                    and not rom.get("backing_file"), "unexpected QEMU boot firmware")
        if variables is not None:
            allowed.update(("esp", "pflash1"))
            require(devices["esp"]["ro"] is True and devices["pflash1"]["drv"] == "raw" and
                    Path(devices["pflash1"]["file"]).name == variables.name, "unexpected EFI disks")
        require(len(rows) == len(allowed) and devices.keys() == allowed, "unexpected drives")
        nodes = monitor.command("query-named-block-nodes")
        self.validate_views(devices, nodes)
        for node in nodes:
            if node["ro"] is True:
                continue
            name = Path(node["file"])
            if variables is not None and name == Path(variables.name):
                name = variables
            permitted = list(self.top.values()) + ([variables] if variables is not None else [])
            require(name.is_absolute() and any(name.samefile(path) for path in permitted),
                    "writable node outside the private disk set")
        return volumes.statistics(monitor, self.sizes, writable=True)

    def validate_views(self, devices, nodes):
        """Verify the system pair even when the caller also presents private Data."""
        for key, (fmt, source) in self.sources.items():
            disk = devices[key]
            base = disk["image"]["backing-image"]
            require(disk["ro"] is False and disk["drv"] == "qcow2" and
                    disk["cache"]["writeback"] is False and disk["cache"]["no-flush"] is False and
                    Path(disk["file"]).samefile(self.top[key]) and Path(disk["backing_file"]).samefile(source)
                    and base["format"] == fmt and not base.get("backing-image") and
                    disk["image"]["virtual-size"] == base["virtual-size"] == self.sizes[key],
                    "unexpected writable QEMU view " + key)
            if key == "d0":
                ufs_media.inspect_extents(base, self.sizes, self.files)

        for origin in self.files:
            matches = [row for row in nodes if row["drv"] == "file" and Path(row["file"]).is_absolute()
                       and Path(row["file"]).samefile(origin)]
            require(len(matches) == 1 and matches[0]["ro"] is True, "unexpected original disk access")

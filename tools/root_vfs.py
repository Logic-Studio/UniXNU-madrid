"""Observe XNU's native VFS_ROOT return and mount list at the root ioctl. Never call into the guest."""
from extract import check
from root_handoff import MIN_VA, direct_call

MAX_MOUNTS = 32
MNT_RDONLY = 0x1
MNT_ROOTFS = 0x4000
MNT_SNAPSHOT = 0x40000000
F_CAPABILITIES = 1 << 14
VOL_GROUPS = 0x01000000
SEALED = 0x02000000
VROOT = 1
VDIR = 2


def pointer(value):
    check(MIN_VA <= value < 1 << 64 and value % 8 == 0, "invalid VFS pointer")
    return value


def field(read, base, off, size):
    check(MIN_VA <= base and 0 <= off and 0 < size <= 64 and base + off <= (1 << 64) - size, "bad VFS range")
    value = read(base + off, size)
    check(len(value) == size, "short VFS read")
    return value


def number(read, base, off=0, size=8):
    return int.from_bytes(field(read, base, off, size), "little")


def classify(data, known):
    """Never record arbitrary mount names from guest memory."""
    return next((name for name in known if data.startswith(name.encode("ascii") + b"\0")), "other")


def root_source(source, publication):
    return source in ("root_device", publication["bsd"], "/dev/" + publication["bsd"])


def mounts(read, names, layout, publication, first, vnode):
    """Validate both directions and the tail pointer of the BSD TAILQ while the guest is stopped."""
    head = names["mountlist"]
    count = number(read, names["nummounts"], size=4)
    check(1 <= count <= MAX_MOUNTS, "bad mount count")
    current = number(read, head)
    check(current == first and vnode == number(read, names["rootvnode"]), "VFS root changed")
    device = number(read, names["rootdev"], size=4)
    check(device == publication["device"], "mounted device differs from BSD root")
    devvp = pointer(number(read, names["rootvp"]))
    check(devvp != vnode, "block and directory vnode alias")
    item, node = layout["mount"], layout["vnode"]
    check(number(read, vnode, *node["v_flag"]) & VROOT and number(read, vnode, *node["v_type"]) == VDIR,
          "expected directory vnode at filesystem root")
    known = ["root_device"]
    for volume in publication["volumes"].values():
        known.extend((volume["bsd"], "/dev/" + volume["bsd"]))
    rows, seen = [], set()
    previous = head
    for index in range(count):
        check(pointer(current) not in seen, "cycle in mount list")
        seen.add(current)
        check(number(read, current, *item["mnt_list.tqe_prev"]) == previous, "bad mount back reference")
        flags = number(read, current, *item["mnt_flag"])
        root = bool(flags & MNT_ROOTFS)
        check(root == (index == 0), "unexpected root flag")

        def text(key, choices):
            offset, width = item["mnt_vfsstat." + key]
            return classify(field(read, current, offset, min(64, width)), choices)

        row = dict(root=root, read_only=bool(flags & MNT_RDONLY), snapshot=bool(flags & MNT_SNAPSHOT),
                   fs=text("f_fstypename", ("apfs", "devfs")),
                   target=text("f_mntonname", ("/", "/dev")), source=text("f_mntfromname", known))
        if root:
            check(row["fs"] == "apfs" and row["target"] == "/" and row["read_only"],
                  "expected a read-only APFS root")
            check(number(read, current, *item["mnt_devvp"]) == devvp, "different root block device")
            check(root_source(row["source"], publication), "unrecognized or different root source")
        rows.append(row)
        previous = current + item["mnt_list.tqe_next"][0]
        current = number(read, current, *item["mnt_list.tqe_next"])
    check(current == 0 and number(read, head, 8) == previous, "mount count or tail mismatch")
    return dict(count=count, entries=rows, device=device, directory_root=True, device_vnode_matched=True,
                vnode_id=number(read, vnode, *node["v_id"]))


def volume_format(error, attr):
    """VFSATTR_INIT clears the masks only. Never use a stale capability slot."""
    supported = valid = value = None
    if not error:
        supported = bool(attr("f_supported") & F_CAPABILITIES)
        if supported:
            valid = attr("f_capabilities.valid[0]") & (VOL_GROUPS | SEALED)
            if valid:
                value = attr("f_capabilities.capabilities[0]") & valid

    def flag(bit):
        return bool(value & bit) if valid and valid & bit else None

    return dict(errno=error, supported=supported, valid=valid, value=value,
                volume_group=flag(VOL_GROUPS), sealed=flag(SEALED))


def check_format(fmt):
    check(isinstance(fmt, dict) and set(fmt) == {"errno", "supported", "valid", "value", "volume_group", "sealed"}
          and type(fmt["errno"]) is int and 0 <= fmt["errno"] <= 0xffffffff, "missing volume format")
    for name in ("volume_group", "sealed", "supported"):
        check(fmt[name] is None or type(fmt[name]) is bool, "invalid volume flag")
    fields = {"f_supported": F_CAPABILITIES if fmt["supported"] else 0,
              "f_capabilities.valid[0]": fmt["valid"], "f_capabilities.capabilities[0]": fmt["value"]}

    def actual(key):
        check(type(fields[key]) is int, "missing format mask")
        return fields[key]

    check(fmt == volume_format(fmt["errno"], actual), "inconsistent root volume attributes")


class Observer:
    """Observe only natural calls in the final kernel. Never follow signed vnode fields."""

    def __init__(self, image, names, read, info):
        self.names, self.read, self.info = names, read, info
        self.call = direct_call(image, names, "bsd_init", "VFS_ROOT")
        self.sites = (self.call, self.call + 4)
        self.frame = self.vnode = None
        self.result = info["vfs_root"] = dict(site=self.call - names["bsd_init"], samples=[])
        self.attrs = info["mount_layout"]["fields"].get("vfs_attr")
        self.attr_frame = self.mount = None
        if self.attrs:
            self.query = direct_call(image, names, "vfs_mountroot", "vfs_getattr")
            self.sites += (self.query, self.query + 4)
            check(len(set(self.sites)) == 4, "overlapping VFS sites")
            self.result["query_site"] = self.query - names["vfs_mountroot"]

    def query_visit(self, regs, cpu):
        sp, pc = regs[31:33]
        check(cpu and not self.frame and "format" not in self.result, "out-of-order volume query")
        if pc == self.query:
            mount, out, context = regs[:3]
            check(self.attr_frame is None and pointer(mount) == number(self.read, self.names["mountlist"])
                  and context == self.names["vfs_context0"] and out % 4 == 0
                  and sp <= out <= sp + 16384 - self.attrs["size"], "unexpected root volume query")
            check(number(self.read, out, *self.attrs["f_active"]) == F_CAPABILITIES and
                  number(self.read, out, *self.attrs["f_supported"]) == 0, "unexpected attribute request")
            self.attr_frame = (sp, cpu, out)
            self.mount = mount
            return
        check(pc == self.query + 4 and self.attr_frame and self.attr_frame[:2] == (sp, cpu)
              and self.mount == number(self.read, self.names["mountlist"]), "unpaired volume query")
        out = self.attr_frame[2]  # x1 is caller-saved and can change on return.
        self.result["format"] = volume_format(regs[0] & 0xffffffff,
                                              lambda key: number(self.read, out, *self.attrs[key]))
        self.attr_frame = None

    def visit(self, regs, cpu=None):
        sp, pc = regs[31:33]
        check(pointer(sp) % 16 == 0 and not self.vnode, "wrong VFS_ROOT stack or duplicate return")
        if self.attrs and pc in (self.query, self.query + 4):
            self.query_visit(regs, cpu)
            return
        if pc == self.call:
            first, out, context = regs[:3]
            if self.attrs:
                check("format" in self.result and self.mount == first, "missing or unrelated volume query")
            check(self.frame is None and pointer(first) == number(self.read, self.names["mountlist"])
                  and sp <= pointer(out) <= sp + 16384 - 8 and context == self.names["vfs_context0"]
                  and number(self.read, out) == 0, "wrong VFS_ROOT arguments")
            self.frame = (sp, first, out)
            return
        check(pc == self.call + 4 and self.frame and self.frame[0] == sp, "unpaired VFS_ROOT return")
        error = regs[0] & 0xffffffff
        self.result["errno"] = error
        check(not error, "VFS_ROOT failed")
        self.vnode = pointer(number(self.read, self.frame[2]))

    def snapshot(self, event, vnode):
        samples = self.result["samples"]
        check(len(samples) < 2 and event == ("ioctl_call", "ioctl_return")[len(samples)]
              and self.vnode and self.vnode == vnode, "ioctl did not use the returned VFS root")
        data = mounts(self.read, self.names, self.info["mount_layout"]["fields"],
                      self.info["publication"], self.frame[1], vnode)
        if samples:
            check(samples[0]["vnode_id"] == data["vnode_id"], "recycled root vnode")
        samples.append(dict(event=event, **data))
        if len(samples) == 2:
            self.result["same_root"] = True
            self.result["same_summary"] = all(samples[0][key] == value for key, value in data.items())


def confirm(info):
    record = info["vfs_root"]
    samples = record["samples"]
    check(record["errno"] == 0 and record.get("same_root") is True
          and [s["event"] for s in samples] == ["ioctl_call", "ioctl_return"]
          and all(s["device"] == info["publication"]["device"] == info["audit"][2] for s in samples)
          and samples[0]["vnode_id"] == samples[1]["vnode_id"], "unconfirmed VFS root handoff")
    before, after = ({k: v for k, v in row.items() if k != "event"} for row in samples)
    extended = "vfs_attr" in info.get("mount_layout", {}).get("fields", {})
    if extended or "query_site" in record or "format" in record:
        check(extended and type(record.get("query_site")) is int and record["query_site"] > 0
              and not record["query_site"] % 4, "missing VFS attribute observation")
        check_format(record.get("format"))
    check(record.get("same_summary") is (before == after), "inconsistent VFS summary")
    for sample in samples:
        entries = sample["entries"]
        check(1 <= len(entries) == sample["count"] <= MAX_MOUNTS
              and sample["directory_root"] and sample["device_vnode_matched"]
              and [i for i, row in enumerate(entries) if row["root"]] == [0]
              and entries[0]["read_only"] and entries[0]["fs"] == "apfs" and entries[0]["target"] == "/"
              and (not extended or type(entries[0].get("snapshot")) is bool)
              and root_source(entries[0]["source"], info["publication"]),
              "unconfirmed VFS mount summary")
    return [s["count"] for s in samples]

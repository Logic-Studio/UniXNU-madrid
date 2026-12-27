"""Observe XNU's native VFS_ROOT return and mount list at the root ioctl. Never call into the guest."""
from extract import check
from root_handoff import MIN_VA, direct_call

MAX_MOUNTS = 32
MNT_RDONLY = 0x1
MNT_ROOTFS = 0x4000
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

        row = dict(root=root, read_only=bool(flags & MNT_RDONLY), fs=text("f_fstypename", ("apfs", "devfs")),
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


class Observer:
    """Match one call in the final kernel, without following authenticated vnode fields."""

    def __init__(self, image, names, read, info):
        self.names, self.read, self.info = names, read, info
        self.call = direct_call(image, names, "bsd_init", "VFS_ROOT")
        self.sites = (self.call, self.call + 4)
        self.frame = self.vnode = None
        self.result = info["vfs_root"] = dict(site=self.call - names["bsd_init"], samples=[])

    def visit(self, regs):
        sp, pc = regs[31:33]
        check(pointer(sp) % 16 == 0 and not self.vnode, "wrong VFS_ROOT stack or duplicate return")
        if pc == self.call:
            first, out, context = regs[:3]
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
    check(record.get("same_summary") is (before == after), "inconsistent VFS summary")
    for sample in samples:
        entries = sample["entries"]
        check(1 <= len(entries) == sample["count"] <= MAX_MOUNTS
              and sample["directory_root"] and sample["device_vnode_matched"]
              and [i for i, row in enumerate(entries) if row["root"]] == [0]
              and entries[0]["read_only"] and entries[0]["fs"] == "apfs" and entries[0]["target"] == "/"
              and root_source(entries[0]["source"], info["publication"]),
              "unconfirmed VFS mount summary")
    return [s["count"] for s in samples]

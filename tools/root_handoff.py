"""Read only the guest's installed ADT and the public bsd_init root ioctl boundary."""
import hashlib
import struct

from extract import check
from stage5 import sha, unpack_adt

# XNU 12377 bsd/sys/fsctl.h and bsd/sys/ioccom.h: _IOW('h', 51, uint32_t).
ROOTAUTH = 0x80000000 | (4 << 16) | (ord("h") << 8) | 51
MIN_VA = 0xfffffff000000000
CHOSEN = "/device-tree/chosen"
SIDECARS = {"TrustCache": "trustcache", "RootPolicies": "vroot"}


def digest(read, address, length):
    """Stream reads through the firmware observer's bounded memory reader."""
    result = hashlib.sha256()
    for offset in range(0, length, 2048):
        size = min(2048, length - offset)
        block = read(address + offset, size)
        check(len(block) == size, "short guest read")
        result.update(block)
    return result.hexdigest()


def reconcile(original, live, maps):
    seed = original[CHOSEN]["random-seed"]
    check(len(seed) == 256 and any(seed), "missing staged QEMU seed")
    expected = {node: dict(properties) for node, properties in original.items()}
    # XNU has already consumed the seed by IOFindBSDRoot. Do not save it.
    expected[CHOSEN]["random-seed"] = bytes(len(seed))
    path = CHOSEN + "/memory-map"
    for key in SIDECARS:
        check(expected[path][key] == bytes(16), "memory-map must start with empty slots")
        expected[path][key] = struct.pack("<QQ", *maps[key])
    check(expected == live, "unexpected change to active guest ADT")
    payload = live[CHOSEN]["system-volume-auth-blob"]
    check(len(payload) == 208, "wrong forwarded payload length")
    return hashlib.sha256(payload).hexdigest()


def reserve(spans, address, length, base, limit):
    end = address + length
    check(0 < length and base <= address < end <= limit and
          all(end <= lo or address >= hi for lo, hi in spans), "overlapping or unowned guest input")
    spans.append((address, end))


def installed(read, names, handoff, image):
    """At IOFindBSDRoot compare XNU's SecureDT globals and the DarwinBoot boot arguments."""
    base, start = (int(handoff[k], 16) for k in ("physical_base", "virtual_base"))
    limit = base + handoff["window"]
    args = int(handoff["args_pa"], 16)
    spans = []
    reserve(spans, args, 0x480, base, limit)
    address, size = struct.unpack("<QI", read(start + args - base + 96, 12))
    adt = image.with_suffix(".macho.adt")
    check(size == handoff["adt_bytes"] == adt.stat().st_size and 0 < size < 1 << 20, "wrong live ADT size")
    reserve(spans, address - start + base, size, base, limit)

    def word(name):
        return struct.unpack("<Q", read(names[name], 8))[0]

    check((word("DTRootNode"), word("DTSize"), word("DTEnd")) == (address, size, address + size),
          "SecureDT and loader disagree")
    data = b"".join(read(address + i, min(2048, size - i)) for i in range(0, size, 2048))
    live = unpack_adt(data)
    maps = {k: struct.unpack("<QQ", live[CHOSEN + "/memory-map"][k]) for k in SIDECARS}
    payload = reconcile(unpack_adt(adt.read_bytes()), live, maps)
    files = {}
    for name, (physical, length) in maps.items():
        file = image.with_suffix(".macho." + SIDECARS[name])
        check(length == file.stat().st_size, "guest slot length mismatch: " + name)
        reserve(spans, physical, length, base, limit)
        actual = digest(read, start + physical - base, length)
        check(actual == sha(file), "changed guest sidecar: " + name)
        files[name] = dict(size=length, sha256=actual)
    return dict(live_adt=hashlib.sha256(data).hexdigest(), size=size, isys_payload=payload, files=files)


def callsite(path, names):
    return direct_call(path, names, "bsd_init", "VNOP_IOCTL")


def direct_calls(path, names, caller, callee):
    """Resolve direct calls and their continuations within a single kernel function."""
    from kc_image import Image, scan
    image = Image(path.read_bytes())
    kernel = Image(image.data, image.entries["com.apple.kernel"][1])
    starts = sorted(kernel.function_starts())
    base = names[caller]
    length = starts[starts.index(base) + 1] - base
    branches = scan(kernel.read(base, length), base)[0]
    sites = [pc for pc, target, link in branches if link and target == names[callee]]
    check(sites and len(sites) == len(set(sites)), "missing or duplicate calls in " + caller)
    for site in sites:
        instruction, = struct.unpack("<I", kernel.read(site, 4))
        check(site + 4 < base + length and instruction >> 26 == 0b100101, "expected direct ARM64 BL")
    return sites


def direct_call(path, names, caller, callee):
    sites = direct_calls(path, names, caller, callee)
    check(len(sites) == 1, "ambiguous call in " + caller)
    return sites[0]


def entry(regs, vnode, context):
    check(vnode >= MIN_VA and context >= MIN_VA and regs[31] >= MIN_VA and regs[31] % 16 == 0,
          "invalid kernel ioctl arguments")
    check(tuple(regs[:5]) == (vnode, ROOTAUTH, 0, 0, context), "not the original root authentication call")
    return (vnode, regs[31], regs[32])


def returned(regs, vnode, state):
    check(state is not None and (vnode, regs[31], regs[32]) == (state[0], state[1], state[2] + 4),
          "wrong root ioctl continuation")
    error = regs[0] & 0xffffffff
    check(error < 256, "invalid errno_t")
    return dict(command=hex(ROOTAUTH), call=hex(state[2]), continuation=hex(regs[32]), errno=error)


def confirm(info, media):
    check(info["live_inputs"]["isys_payload"] == media["forwarded"]["sha256"],
          "active guest root input differs from verified IPSW payload")
    check(info["root_ioctl"]["errno"] == info["apple_root_errno"] == info["audit"][0],
          "VNOP_IOCTL and the subsequent root audit disagree")

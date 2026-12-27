"""Check ordinary D93AP 23F77 driver imports using stock and local builds.

This is a host-only comparison. Never synthesize a provider or change a call.
"""
from collections import defaultdict
import hashlib

import apfs_imports
import d93ap
from extract import check

STORAGE = "com.apple.iokit.IOStorageFamily"
PLATFORM = "com.apple.driver.AppleARMPlatform"
OWNERS = (STORAGE, PLATFORM, "com.apple.iokit.IOReportFamily",
          "com.apple.iokit.IOSlowAdaptiveClockingFamily", "com.apple.iokit.CoreAnalyticsFamily",
          "com.apple.driver.AppleARMWatchdogTimer", "com.apple.driver.ApplePMGR",
          "com.apple.filesystems.apfs", "com.apple.iokit.IOSurface")

SUB = {31: "__ZN21IOSubMemoryDescriptor8redirectEP4taskb"}
CPU = {23: "__ZN5IOCPU11setPropertyEPK8OSSymbolP8OSObject",
       33: "__ZNK5IOCPU11getPropertyEPK8OSSymbol",
       43: "__ZNK5IOCPU19serializePropertiesEP11OSSerialize"}
PEER = {"_gate_destroy_internal", "_smr_leave", "_task_deallocate", "_ml_get_wake_timebase",
        "_ml_cpu_signal", "_kprintf", "_panic_with_options",
        "__ZN10IOReporter12updateReportEP19IOReportChannelListjPvS2_"}
TOPOLOGY = {"_ml_get_cpu_number", "_ml_get_cluster_number",
            "_ml_get_cpu_number_local", "_ml_get_cluster_number_local"}
REPORT = "__ZN10IOReporter16updateAllReportsEP5OSSetP19IOReportChannelListjPvS4_"
PUBLISH = "__ZN9IOService15publishResourceEPK8OSSymbolP8OSObject"
METAS = {"__ZN" + name + "9metaClassE" for name in ("8OSString", "9IOService", "5IOCPU")}
DATA = METAS | {"_gIOAllCPUInitializedKey", "_gIODTPHandleKey", "_PE_arm_debug_panic_hook"}
FUNCTIONS = PEER | TOPOLOGY | set(SUB.values()) | set(CPU.values()) | {
    "_zfree", "_decmpfs_cnode_free", "_vnode_setmountedon", "_uiomove", "_kern_os_zfree",
    REPORT, PUBLISH, "_cpu_broadcast_xcall", "_ml_set_reset_time"}


def unique(items, why):
    values = list(items)
    check(len(values) == 1, why)
    return values[0]


def sites(records, slots, other):
    """Require every listed constant reference, including sizes on the peer."""
    by_key = {(owner, offset): (owner, size, offset) for owner, size, offset in slots}
    check(len(by_key) == len(slots), "ambiguous constant segment")
    result, known, peers = {}, set(), set()
    for entry in records:
        label = entry["symbol"]
        keys = [by_key[tuple(site)] for site in entry["sites"]]
        address = unique({slots[key] for key in keys}, "inconsistent phone targets")
        peer = unique({other.get(key) for key in keys}, "inconsistent companion targets")
        check(peer is not None and peer not in peers and address not in known and label not in result
              and keys == sorted(site for site, target in slots.items() if target == address),
              "ambiguous or incomplete import sites")
        known.add(address)
        peers.add(peer)
        result[label] = (address, peer)
    return result


def named(image):
    by_name = defaultdict(list)
    for addr, names in image.symbols().items():
        for name in names:
            by_name[name].append(addr)
    return {label: addrs[0] for label, addrs in by_name.items() if len(addrs) == 1}


def flatten(mapping):
    return {int(address, 16): row for group in ("functions", "data")
            for address, row in mapping[group].items()}


def extent(pointers, start, count):
    return (start - 8 not in pointers and start + count * 8 not in pointers and
            all(start + 8 * i in pointers for i in range(count)))


def anchors(kernel, pointers, count, attributes):
    for seg in kernel.segments:
        if seg["name"] != "__DATA_CONST":
            continue
        lo, hi = seg["va"], seg["va"] + seg["filesize"] - count * 8
        for start in pointers:
            if lo <= start <= hi and extent(pointers, start, count) and all(
                    pointers[start + i * 8][1:] == attributes[i] for i in range(count)):
                yield start


def table(a, owner, offset, total, count, local, name, methods):
    """Identify the parent independently of the proposed member names."""
    from kc_image import Image

    child = Image(a.cache.data, a.cache.entries[owner][1])
    segment, = [s for s in child.segments if s["name"] == "__DATA_CONST"]
    start = segment["va"] + offset
    check(extent(a.fix, start, total), "unexpected driver table size")
    rows = [a.fix[start + i * 8] for i in range(total)]
    local_functions = child.function_starts()
    check({i for i, row in enumerate(rows) if row[0] in local_functions} == local | set(range(count, total)),
          "unexpected local method")
    inherited = set(range(count)) - local
    attrs = [r[1:] for r in rows[:count]]
    unique((p for p in anchors(a.phone, a.fix, count, attrs)
            if all(a.fix[p + i * 8] == rows[i] for i in inherited)), "ambiguous original parent")
    others = inherited - methods.keys()
    if owner == PLATFORM:
        others.remove(109)
        original = rows[109][0]
        existing = a.mapping[original]
        dest = int(existing["native"], 16)
        check(existing["how"] == "pure-leaf" and a.sizes[a.phone][original] == a.sizes[a.native][dest] == 8
              and a.phone.read(original, 8) == a.native.read(dest, 8), "unexpected equivalent leaf")
    targets = {i: int(a.mapping[rows[i][0]]["native"], 16) for i in others}
    parent = unique((p for p in anchors(a.native, a.nfix, count, attrs)
                     if all(a.nfix[p + i * 8][0] == ad for i, ad in targets.items())),
                    "ambiguous native parent")
    check(parent == a.names[name] + 16 and name in a.release_names, "wrong native parent")
    for index, symbol in methods.items():
        check(a.targets[symbol][0] == rows[index][0] and a.nfix[parent + index * 8][0] == a.names[symbol],
              "wrong inherited method")


def changes(first, second):
    check(len(first) == len(second), "different function lengths")
    return [(i, m, n) for i, (m, n) in enumerate(zip(first, second)) if m != n]


def has_phandle(a, image, address):
    """Find the AAPL,phandle key initialization from IODeviceTreeSupport."""
    hits = 0
    for pc, size in a.sizes[image].items():
        if not 176 <= size <= 65536:
            continue
        try:
            refs = a.analyze(image, pc)[1]
        except ValueError:
            continue
        for i, (_, ref, _) in enumerate(refs):
            if ref != address:
                continue
            for _, literal, kind in refs[max(0, i - 2):i]:
                if kind == "add":
                    try:
                        hits += image.cstring(literal) == "AAPL,phandle"
                    except (ValueError, KeyError):
                        pass
    return hits == 1


class Review:
    def __init__(self, raw, peer, native, release, ledger, original, companion):
        from kc_image import Image

        self.cache = Image(raw)
        self.phone, self.slots = d93ap.imports(raw, OWNERS)
        self.peer, other = d93ap.imports(peer, OWNERS)
        self.native, self.release = Image(native), Image(release)
        self.sizes = {m: apfs_imports.sizes(m) for m in (self.phone, self.peer, self.native, self.release)}
        self.mapping, self.paired = flatten(original), flatten(companion)
        self.names, self.release_names = named(self.native), named(self.release)
        self.fix, self.nfix = self.cache.fixups(), self.native.fixups()
        self.targets = sites(ledger["records"], self.slots, other)
        check(self.targets.keys() == FUNCTIONS | DATA, "unexpected symbol set")

    def analyze(self, image, addr):
        from kc_image import scan
        return scan(image.read(addr, self.sizes[image][addr]), addr)

    def check_data(self, symbol, fixture):
        adr, peer = self.targets[symbol]
        dest, rel = self.names[symbol], self.release_names[symbol]
        if symbol in METAS:
            obj = symbol.replace("9metaClassE", "10gMetaClassE")
            check(self.mapping[self.fix[adr][0]]["name"] == obj and obj in self.release_names
                  and self.nfix[dest][0] == self.names[obj] and self.fix[adr][1:] == self.nfix[dest][1:],
                  "wrong class anchor")
        elif symbol == "_gIOAllCPUInitializedKey":
            row = unique((r for r in fixture["data"] if r["original"] == hex(peer)), "unexpected CPU key")
            check(row["native_symbol"] == self.paired[peer]["name"] == symbol and row["addend"] == 0
                  and len({k[0] for k, p in self.slots.items() if p == adr}) == 2, "ambiguous CPU key")
        elif symbol == "_gIODTPHandleKey":
            check(all(has_phandle(self, m, p) for m, p in ((self.phone, adr), (self.peer, peer),
                                                         (self.native, dest), (self.release, rel))),
                  "unexpected phandle initialization")
        else:
            check(symbol == "_PE_arm_debug_panic_hook" and self.nfix[dest][0] == self.names["_PE_arm_panic_hook"]
                  and self.phone.read(adr, 8) == self.peer.read(peer, 8) == self.release.read(rel, 8) == bytes(8),
                  "unexpected watchdog callback")

    def check_code(self, symbol):
        src, alt = self.targets[symbol]
        dest, rel = self.names[symbol], self.release_names[symbol]
        inputs = ((self.phone, src), (self.peer, alt), (self.native, dest), (self.release, rel))
        left, right, dev, release = [self.analyze(m, p)[2] for m, p in inputs]
        if symbol in ("_zfree", "_decmpfs_cnode_free", "_uiomove", "_kern_os_zfree"):
            check(self.paired[alt]["name"] == symbol and self.paired[alt]["how"] == "reference-order",
                  "peer lacks matching original import")
        if symbol in ("_zfree", "_decmpfs_cnode_free"):
            check(apfs_imports.compare(symbol, self.phone, self.peer, src, alt, len(left)*4, len(right)*4),
                  "unexpected free call shape")
        elif symbol == "_kern_os_zfree":
            check(apfs_imports.same_free_body(left, right), "unexpected IOSurface deallocation")
            for (image, addr), mapping in zip(inputs[:2], (self.mapping, self.paired)):
                check([mapping[ad]["name"] for _, ad, _ in self.analyze(image, addr)[0]] ==
                      ["___bzero", "_zfree_ext"], "unexpected deallocation calls")
            check(self.analyze(self.native, dest)[0] == [(dest + 4, self.names["_zfree"], False)],
                  "native free wrapper changed")
        elif symbol == "_uiomove":
            check(len(left) == 2 and left == right == dev == release, "unexpected uiomove wrapper")
            for (image, addr), mapping in zip(inputs, (self.mapping, self.paired, None, None)):
                (_, target, link), = self.analyze(image, addr)[0]
                check(not link and (mapping[target]["name"] == "_uiomove64" if mapping is not None
                                    else "_uiomove64" in image.symbols()[target]), "wrong uiomove tail")
        elif symbol == "_vnode_setmountedon":
            clear = "_vnode_clearmountedon"
            other = unique((p for p, row in self.mapping.items() if row.get("name") == clear), "no clear peer")
            check(d93ap.offset_match(symbol, left, right), "unexpected mounted flag peer")
            for image, body, addr in ((self.phone, left, other), (self.native, dev, self.names[clear]),
                                      (self.release, release, self.release_names[clear])):
                (_, setop, clearop), = changes(body, self.analyze(image, addr)[2])
                check((setop, clearop) == (0xb2400108, 0x927ff908), "mounted flag pair changed")
        elif symbol in TOPOLOGY:
            (index, x, y), = changes(left, release)
            check(left == right and len(left) in (18, 27, 28) and index in (5, 6) and x ^ y == 0x6000
                  and x & 0xfffffc00 == 0x12003c00, "unexpected CPU topology lookup")
        elif symbol == REPORT:
            check(left == right and len(left) == 165 and
                  len({k[0] for k, p in self.slots.items() if p == src}) == 3, "unexpected IOReporter")
        elif symbol == PUBLISH:
            check(len(left) == 49 and changes(left, right) == [
                (28, 0xb90e7109, 0xb9027109), (29, 0xf946ea60, 0xf940ea60)], "unexpected publishResource")
        elif symbol == "_cpu_broadcast_xcall":
            for image, addr in inputs:
                calls, _, body = self.analyze(image, addr)
                check(body == [0xd503245f, 0x14000000] and calls == [(addr+4, addr+8, False)] and
                      400 <= self.sizes[image][addr+8] <= 540, "unexpected cross-call wrapper")
            check(self.names["_cpu_broadcast_xcall_internal"] == dest + 8 and
                  self.release_names["_cpu_broadcast_xcall_internal"] == rel + 8, "unexpected xcall body")
        else:
            check(symbol == "_ml_set_reset_time" and left == right == [0xd503245f, 0x90000008, 0xf9000100, 0xd65f03c0]
                  and dev == release == [0xd503245f, 0xd65f03c0], "unexpected reset timestamp interface")


def reviewed(phone, tablet, native, reference, review, fixture, original, companion, report):
    check(hashlib.sha256(phone).hexdigest() == review["phone"] and
          hashlib.sha256(tablet).hexdigest() == review["peer"] == fixture["inputs"]["kernelcache_sha256"],
          "unexpected comparison files")
    a = Review(phone, tablet, native, reference, review, original, companion)
    pending = set().union(*(set(m) for m in report["missing"].values()))
    used = {int(row["native"], 16) for row in a.mapping.values()}
    table(a, STORAGE, 8992, 47, 38, {0, 1, 7, 14}, "__ZTV21IOSubMemoryDescriptor", SUB)
    table(a, PLATFORM, 4648, 184, 184, {0, 1, 7, 86, 170, 171, 172, 173, 174, 175, 176, 183},
          "__ZTV5IOCPU", CPU)
    primary = d93ap.derive(phone, tablet, fixture, OWNERS)
    upstream = {item["native_symbol"]: item for item in primary["functions"]}
    result = dict(inputs=primary["inputs"], functions=[], data=[])
    for record in review["records"]:
        symbol = record["symbol"]
        addr, other = a.targets[symbol]
        dest = a.names[symbol]
        check(symbol in a.release_names and hex(addr) in pending and addr not in a.mapping
              and dest not in used and record["review"].strip(), "new binding conflicts with existing mapping")
        used.add(dest)
        row = dict(original=hex(addr), native_symbol=symbol, evidence=record["review"])
        if symbol in DATA:
            check("size" not in record and "sha256" not in record, "data marked as code")
            a.check_data(symbol, fixture)
            result["data"].append(dict(row, addend=0))
            continue
        size = a.sizes[a.phone][addr]
        digest = hashlib.sha256(a.phone.read(addr, size)).hexdigest()
        check(size == record["size"] and digest == record["sha256"] and dest in a.sizes[a.native]
              and a.release_names[symbol] in a.sizes[a.release], "changed reviewed function")
        if symbol in PEER:
            check(upstream[symbol]["original"] == hex(addr) and upstream[symbol]["original_sha256"] == digest
                  and a.paired[other]["name"] == symbol and a.paired[other]["how"] == "reviewed",
                  "missing companion evidence")
        elif symbol not in CPU.values() and symbol not in SUB.values():
            a.check_code(symbol)
        result["functions"].append(dict(row, original_size=size, original_sha256=digest))
    return result

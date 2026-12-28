"""Check Madrid's two arm64e clients against the unmodified V57AP HID provider.

This is a read-only ABI check. Keep the input fileset and the DEVELOPMENT
kernel separate. Never register the classes or install a provider here.
"""
from hashlib import sha256
import json
from struct import unpack_from

import hid_target
from wiring import require

FAMILY = "com.apple.iokit.IOHIDFamily"
TEXT = "36de7ac97f198a7d47e3fd402b16b0009527cb38e446b5a05da6b09c0ccabb25"
MAP = "cd165538ecca8115b8dd16eb915f2e5c62037ce993279632dc4e63daa3026836"
SERVICE_SLOTS, SLOTS, INSTANCE = 168, 207, 208
PURE = 180
# This is the ordered list of *names* in each compiler-produced vtable.
# Independently compare the relocation types and inherited methods below.
METHODS = {
    "digitizer": "8308a7dbfd2f5bab5963d8e9ac71ce18e693568666864c8b48ac733c77c0cd67",
    "qsh-device": "9d920839cb556a051a3ea2c25ccb9cd8076fae0f72b7b783674f87c3aedae550",
}
OVERRIDES = {
    "digitizer": (0, 1, 7, 171, 172, 173, 180, 182, 192),
    "qsh-device": (0, 1, 7, 171, 173, 180, 182, 183, 192),
}


def one(items, why):
    choices = list(items)
    require(len(choices) == 1, why)
    return choices[0]


def dispatch_slots(client, raw, count_expected, *, local_slots=()):
    """Resolve each ARM64_RELOC_AUTHENTICATED_POINTER by nlist index and owner."""
    local = {}
    records = hid_target.external_records(client, raw, local_methods=local if local_slots else None)
    _, kind, index, start = one((r for r in records.values() if r[0] == client.vtable), "HID class table")
    require(kind == 14 and index, "undefined HID vtable")
    pos, tables = 32, []
    for _ in range(unpack_from("<I", raw, 16)[0]):
        cmd, size = unpack_from("<II", raw, pos)
        if cmd == 25:  # LC_SEGMENT_64
            require(size >= 72, "HID segment")
            n, = unpack_from("<I", raw, pos + 64)
            require(72 + 80*n == size, "HID section bounds")
            tables.extend(pos + 72 + i*80 for i in range(n))
        pos += size
    require(index <= len(tables), "missing HID vtable section")
    section, segment, va, length, offset, _, reloc, count = unpack_from(
        "<16s16sQQIIII", raw, tables[index - 1])
    first = start - va + 16  # two zero words precede the address point
    end = first + count_expected*8
    require(section.rstrip(b"\0") == b"__const" and segment.rstrip(b"\0") == b"__DATA"
            and 16 <= first < end <= length and first % 8 == 0
            and pos <= offset < offset + length <= reloc < reloc + count*8 <= len(raw)
            and raw[offset+first-16:offset+first] == bytes(16), "HID vtable extent")
    slots = {}
    for i in range(count):
        off, bits = unpack_from("<II", raw, reloc + 8*i)
        require(off < length and not first-16 <= off < first and off != end, "HID relocation outside slots")
        if not first <= off < end:
            continue
        symbol = bits & 0xffffff
        require(bits >> 24 == 0xbe and off % 8 == 0 and off not in slots, "unexpected vtable relocation")
        slot = (off-first)//8
        if symbol in local:
            name, kind, sect, addr = local[symbol]
            require(slot in local_slots and 0 < sect <= len(tables), "unapproved local vtable method")
            sec, seg, base, span, start = unpack_from("<16s16sQQI", raw, tables[sect-1])
            require((sec.rstrip(b"\0"), seg.rstrip(b"\0")) == (b"__text", b"__TEXT")
                    and pos <= start < start+span <= len(raw) and addr % 4 == 0
                    and base <= addr <= base+span-4, "local method outside object text")
        else:
            require(symbol in records, "unknown method symbol")
            name, kind, _, _ = records[symbol]
        require(kind == (14 if client.name in name else 0), "unexpected HID method ownership")
        word, = unpack_from("<Q", raw, offset + off)
        require(word & 0xffff0000ffffffff == 0x8001000000000000, "HID pointer format or addend")
        slots[off] = name, (word >> 32) & 0xffff
    require(len(slots) == count_expected, "incomplete vtable " + client.name)
    return [slots[key] for key in sorted(slots)]


def object_slots(client, raw):
    result = dispatch_slots(client, raw, SLOTS)
    check_methods(client, result)
    return result


def check_methods(client, slots):
    names = [name for name, _ in slots]
    require(len(slots) == SLOTS and tuple(i for i, name in enumerate(names) if client.name in name)
            == OVERRIDES[client.label], "HID overrides")
    require(sha256("\n".join(names).encode("ascii")).hexdigest() == METHODS[client.label],
            "HID method order or prototype")


def section(image, segment, name):
    return one((s for s in image.sections if s["segment"] == segment and s["name"] == name),
               "missing or ambiguous HID " + name)


def inside(section, va, size=1):
    return section["va"] <= va < va + size <= section["va"] + section["size"]


def kernel_names(kernel):
    names, ambiguous = {}, set()
    for addr, group in kernel.symbols().items():
        for name in group:
            if names.setdefault(name, addr) != addr:
                ambiguous.add(name)
    return {name: addr for name, addr in names.items() if name not in ambiguous}


def provider_table(region, pointers, pure, types):
    """Only the abstract class has this complete ABI and one pure descriptor method."""
    choices = []
    for start in range(region["va"] + 16, region["va"] + region["size"] - 8*SLOTS + 1, 8):
        if (start not in pointers or start-8 in pointers or start-16 in pointers
                or start + 8*SLOTS in pointers or pointers.get(start + PURE*8, (None,))[0] != pure):
            continue
        rows = [pointers.get(start + i*8) for i in range(SLOTS)]
        if all(r and r[1:] == (1, 0, tag, 1) and (r[0] == pure) == (i == PURE)
               for i, (r, tag) in enumerate(zip(rows, types, strict=True))):
            choices.append((start, [r[0] for r in rows]))
    return one(choices, "no unique abstract V57AP HID provider")


def address(image, pc, reg, load=False):
    """Read a compiler-produced ADRP + ADD/LDR pair from this exact release."""
    page, use = unpack_from("<II", image.read(pc, 8))
    opcode = 0xf9400000 if load else 0x91000000
    require(page & 0x9f00001f == 0x90000000 | reg and
            use & 0xffc003ff == opcode | (reg << 5) | reg, "HID address operand")
    pages = ((page >> 5 & 0x7ffff) << 2) | (page >> 29 & 3)
    pages -= (pages & 0x100000) << 1
    return (pc & ~4095) + pages*4096 + (use >> 10 & 4095)*(8 if load else 1)


def check_call(image, pointers, pc, target, tail=False):
    inst, = unpack_from("<I", image.read(pc, 4))
    require(inst >> 26 == (5 if tail else 37), "HID parent call")
    delta = inst & 0x3ffffff
    stub = pc + (delta - ((delta & 0x2000000) << 1))*4
    require(inside(section(image, "__TEXT_EXEC", "__auth_stubs"), stub, 16),
            "HID parent import stub")
    slot = address(image, stub, 17)
    require(inside(section(image, "__DATA_CONST", "__auth_got"), slot, 8) and
            pointers.get(slot, (None,))[0] == target, "HID parent symbol")


def class_metadata(image, pointers, table, getter, starts, names, provider="IOHIDDevice", instance=INSTANCE):
    """Check the protected structors and class registration against named kernel imports."""
    parent = names["__ZN9IOService10gMetaClassE"]
    meta = address(image, getter + 4, 0)
    require(inside(section(image, "__DATA", "__common"), meta, 8) and
            pointers.get(table - 32, (None,))[0] == meta and
            pointers.get(table - 24, (None,))[0] == parent, "IOHIDDevice metaclass pair")
    # This layout is specific to the pinned text, with independent function
    # boundaries from LC_FUNCTION_STARTS. No search for approximate matches.
    ctor, dtor = getter - 64, getter - 8
    require(sorted(a for a in starts if ctor <= a <= getter) == [ctor, dtor, getter]
            and address(image, ctor + 20, 16) == table - 16 and
            unpack_from("<I", image.read(ctor + 28, 4))[0] == 0x91004210, "HID class constructor")
    check_call(image, pointers, ctor + 16, names["__ZN9IOServiceC2EPK11OSMetaClass"])
    check_call(image, pointers, dtor + 4, names["__ZN9IOServiceD2Ev"], tail=True)

    init = section(image, "__DATA_CONST", "__mod_init_func")
    # Identify the initializer by the first argument passed to OSMetaClass.
    boundaries = sorted(starts)
    ends = dict(zip(boundaries, boundaries[1:]))
    matches = []
    for a in range(init["va"], init["va"] + init["size"], 8):
        entry = pointers.get(a, (None,))[0]
        require(entry in ends, "HID initializer boundary")
        for pc in range(entry, ends[entry] - 28, 4):
            p, u = unpack_from("<II", image.read(pc, 8))
            if (p & 0x9f00001f == 0x90000000 and u & 0xffc003ff == 0x91000000
                    and address(image, pc, 0) == meta):
                matches.append(pc)
    pc = one(matches, "HID registration")
    name = address(image, pc + 8, 1)
    parent_ref = address(image, pc + 16, 2, load=True)
    size, = unpack_from("<I", image.read(pc + 24, 4))
    label = provider.encode("ascii") + b"\0"
    require(address(image, pc, 0) == meta and inside(section(image, "__TEXT", "__cstring"), name, len(label))
            and image.read(name, len(label)) == label
            and pointers.get(parent_ref, (None,))[0] == parent
            and size == 0x52800003 | (instance << 5), provider + " parent or instance size")
    check_call(image, pointers, pc + 28, names["__ZN11OSMetaClassC2EPKcPKS_j"])
    prefix = "__ZN" + str(len(provider)) + provider
    return {prefix+"10gMetaClassE": meta, prefix+"C2EPK11OSMetaClass": ctor, prefix+"D2Ev": dtor}


def inspect(candidate, objects, donor=None):
    """Return aggregate evidence and a private, in-memory map for Apple's link editor."""
    from kc_image import Image
    image = Image(candidate.data, candidate.entries[FAMILY][1])
    names = kernel_names(Image(candidate.data, candidate.entries["com.apple.kernel"][1]))
    pointers = candidate.fixups()
    starts = set(image.function_starts())
    code = section(image, "__TEXT_EXEC", "__text")
    text = image.read(code["va"], code["size"])
    require(sha256(text).hexdigest() == TEXT, "unexpected IOHIDFamily instructions")
    if donor is not None:
        original = Image(donor.data, donor.entries[FAMILY][1])
        for label in ("__text", "__auth_stubs"):
            before = section(original, "__TEXT_EXEC", label)
            after = section(image, "__TEXT_EXEC", label)
            require(original.read(before["va"], before["size"]) == image.read(after["va"], after["size"]),
                    "modified IOHIDFamily " + label)
    tables = {c.label: object_slots(c, objects[c.label]) for c in hid_target.CLIENTS}
    types = [tag for _, tag in tables["digitizer"]]
    require([tag for _, tag in tables["qsh-device"]] == types, "different HID table layouts")
    table, targets = provider_table(section(image, "__DATA_CONST", "__const"),
                                    pointers, names["___cxa_pure_virtual"], types)
    require(image.read(table - 16, 16) == bytes(16), "nonempty HID table header")
    base = names["__ZTV9IOService"] + 16
    require(base + SERVICE_SLOTS*8 not in pointers, "unexpected IOService table size")
    for i, target in enumerate(targets):
        own = i >= SERVICE_SLOTS
        if not own:
            row = pointers.get(base + 8*i)
            require(row and row[1:] == (1, 0, types[i], 1), "IOService prototype mismatch")
            own = target != row[0]
        if i != PURE and own:
            require(target in starts and inside(code, target, 4), "HID provider method boundary")
    special = class_metadata(image, pointers, table, targets[7], starts, names)
    bindings, clients = {}, {}
    for client in hid_target.CLIENTS:
        raw, methods = objects[client.label], tables[client.label]
        defined, imports = hid_target.symbols(client, raw)
        require(client.entries <= defined and client.bridge <= imports and not (client.entries & names.keys()),
                "HID client inputs")
        family = special.copy()
        inherited = 0
        for i, (name, _) in enumerate(methods):
            if i in OVERRIDES[client.label]:
                require(name in defined, "missing HID override")
            elif "11IOHIDDevice" in name:
                require(name not in family and (i >= SERVICE_SLOTS or pointers[base+8*i][0] != targets[i]),
                        "duplicate or inherited HID method")
                family[name] = targets[i]
            else:
                require(i < SERVICE_SLOTS and names.get(name) == targets[i] == pointers[base+8*i][0],
                        "inherited IOService method")
                inherited += 1
        require(len(family) == 52 and inherited == 149 and imports - names.keys() == family.keys(),
                "HID family imports differ from compiled client")
        for name, addr in family.items():
            require(bindings.setdefault(name, addr) == addr, "inconsistent HID class target")
        clients[client.label] = dict(object_sha256=sha256(raw).hexdigest(), imports=len(imports),
                                     kernel=len(imports) - len(family), inherited=inherited,
                                     provider_methods=len(family) - len(special),
                                     class_symbols=len(special), overrides=list(OVERRIDES[client.label]))
    require(len(bindings) == 53, "unexpected HID import union")
    # Relative offsets are stable across slides. Publish only the comparison digest.
    relative = {n: a - image.base for n, a in bindings.items()}
    result = dict(provider=FAMILY, text_sha256=TEXT, slots=SLOTS, pure_descriptor_slot=PURE,
                  instance_bytes=INSTANCE, distinct_imports=len(bindings), clients=clients,
                  map_sha256=sha256(json.dumps(relative, sort_keys=True).encode("ascii")).hexdigest(),
                  installed=False, runtime_qualified=False, hardware_tested=False)
    require(result["map_sha256"] == MAP, "unexpected HID provider target")
    return result, bindings


def verify(record, clients):
    """Validate the public report without distributing the Apple fileset."""
    expected = {c.label: dict(object_sha256=clients[c.label]["sha256"], imports=clients[c.label]["imports"],
                              kernel=clients[c.label]["imports"] - 52, inherited=149, provider_methods=49,
                              class_symbols=3, overrides=list(OVERRIDES[c.label])) for c in hid_target.CLIENTS}
    require(record == dict(provider=FAMILY, text_sha256=TEXT, slots=SLOTS, pure_descriptor_slot=PURE,
                           instance_bytes=INSTANCE, distinct_imports=53, clients=expected,
                           map_sha256=MAP, installed=False, runtime_qualified=False, hardware_tested=False),
            "V57AP IOHIDDevice ABI evidence")

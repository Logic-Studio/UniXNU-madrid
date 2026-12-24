"""Check D93AP IOKit class layouts before selecting a service provider."""
import struct


def check_tables(service, crypto, aes):
    if (len(service), len(crypto), len(aes)) != (168, 169, 181):
        raise ValueError("unexpected D93AP service vtable sizes")
    for base, derived, changed in (
        (service, crypto, {0, 1, 7}),
        (crypto, aes, {0, 1, 7, 86, 111, 117, 168}),
    ):
        overrides = set()
        for i, (a, b) in enumerate(zip(base, derived)):
            if a[1:] != b[1:]:
                raise ValueError(f"incompatible inherited method slot {i}")
            if a[0] != b[0]:
                overrides.add(i)
        if overrides != changed:
            raise ValueError("unexpected D93AP method overrides")


def constructor_matches(block, size):
    # Three ADRP pairs populate x0, x1 and x2. MOV W3 carries the instance size.
    words = struct.unpack("<7I", block)
    for reg in range(3):
        page, use = words[2 * reg:2 * reg + 2]
        if (page & 0x9f00001f) != (0x90000000 | reg):
            return False
        op = 0xf9400000 if reg == 2 and size == 136 else 0x91000000
        if (use & 0xffc003ff) != (op | (reg << 5) | reg):
            return False
    return words[-1] == (0x52800003 | (size << 5))


def audit(image, symbols, layout):
    """Follow the constructor arguments and getMetaClass of each table."""
    from kc_image import Image, scan
    family = "com.apple.iokit.IOCryptoAcceleratorFamily"
    module = Image(image.data, image.entries[family][1])
    fixups = image.fixups()

    def native(name, segment):
        addr, = (a for a, names in symbols.items() if name in names)
        move = layout[segment]
        return addr + int(move["new"], 16) - int(move["old"], 16)

    def span(items, name, size):
        part, = (s for s in items if s["name"] == name)
        return range(part["va"], part["va"] + part[size])

    code = span(module.segments, "__TEXT_EXEC", "filesize")
    const = span(module.segments, "__DATA_CONST", "filesize")
    strings = span(module.sections, "__cstring", "size")
    constructor = native("__ZN11OSMetaClassC2EPKcPKS_j", "__TEXT_EXEC")
    sizes = {b"IOCryptoAccelerator": 136, b"IOAESAccelerator": 288}
    classes = {}
    for pc, target, link in scan(image.read(code.start, len(code)), code.start)[0]:
        if not link or target != constructor or pc - 28 not in code:
            continue
        block = image.read(pc - 28, 28)
        refs = scan(block, pc - 28)[1]
        if len(refs) != 3 or refs[1][1] not in strings:
            continue
        meta, name_addr, parent = (ref[1] for ref in refs)
        name, end, _ = image.read(name_addr, min(32, strings.stop - name_addr)).partition(b"\0")
        if not end or name not in sizes:
            continue
        # x0 = class, x1 = name, x2 = direct parent or its GOT slot, w3 = size.
        kind = "ldst" if name == b"IOCryptoAccelerator" else "add"
        if (name in classes or [r[2] for r in refs] != ["add", "add", kind]
                or not constructor_matches(block, sizes[name])):
            raise ValueError("unexpected service constructor")
        classes[name] = (meta, fixups[parent][0] if kind == "ldst" else parent)
    if (classes.keys() != sizes.keys()
            or classes[b"IOCryptoAccelerator"][1] != native("__ZN9IOService10gMetaClassE", "__DATA")
            or classes[b"IOAESAccelerator"][1] != classes[b"IOCryptoAccelerator"][0]):
        raise ValueError("inconsistent service hierarchy")

    def method(a):
        return a in fixups and fixups[a][1:3] == (1, 0)

    def table(a, bounds=None):
        entries = []
        while (bounds is None or a in bounds) and method(a):
            entries.append(fixups[a])
            a += 8
        return entries

    # The first two words of the Itanium vtable precede the method address point.
    service = table(native("__ZTV9IOService", "__DATA_CONST") + 16)
    types = {meta for meta, parent in classes.values()}
    tables = {}
    for a in fixups:
        if a not in const or not method(a) or method(a - 8):
            continue
        entries = table(a, const)
        if len(entries) <= max(7, len(service)) or entries[7][0] not in code:
            continue
        getter = entries[7][0]
        if getter + 15 not in code:
            continue
        body = image.read(getter, 16)
        bti, page, add, ret = struct.unpack("<4I", body)
        if (bti != 0xd503245f or ret != 0xd65f03c0
                or page & 0x9f00001f != 0x90000000 or add & 0xffc003ff != 0x91000000):
            continue
        refs = scan(body, getter)[1]
        if len(refs) != 1 or refs[0][2] != "add" or refs[0][1] not in types:
            continue
        meta = refs[0][1]
        overrides = [f for i, f in enumerate(entries) if i >= len(service) or f != service[i]]
        if meta in tables or any(f[0] not in code for f in overrides):
            raise ValueError("ambiguous or external service methods")
        tables[meta] = entries
    if tables.keys() != types:
        raise ValueError("missing service method table")
    check_tables(service, tables[classes[b"IOCryptoAccelerator"][0]],
                 tables[classes[b"IOAESAccelerator"][0]])
    return {name.decode(): len(tables[meta]) for name, (meta, parent) in classes.items()}

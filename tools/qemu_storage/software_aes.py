"""Bind the unmodified UniXNU SoftwareAES subclass to the D93AP 24A446 family."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

from extract import check as require
from qemu_storage.abi import object_info, reference_command

SOURCE = {
    "NativeAES.cpp": "7bf55cb0d8913a83941b05ea776defe5eb194cb1c29be805fbc7e3d2c8755479",
    "OriginalAESABI.h": "2b3f65a6244a20b23429725d16cdff87e36331602b893e863ebc44578a74dcf7",
}
# Only the unslid D93AP collection is supported. Measured against both page
# configurations, including the original IOAESAccelerator vtable at +0x30.
ATTRS = "27bd32b846d701a47fd51aa750bc7bd15e3053d4ee0fa04f9fb79a2f8b8de117"
TEXT = 0xfffffff009fa8a40
VTABLE = 0xfffffff00827b810
META = 0xfffffff00b951378
PARENT = 0xfffffff00b951400
METHODS = {
    173: ("17performAESQuantumEP23IOAESAcceleratorCommand", 0x1334),
    174: ("18completeAESQuantumEP23IOAESAcceleratorCommand", 0x1238),
    175: ("19performImmediateAESEP23IOAESAcceleratorCommand", 0x1360),
    176: ("18disableHardwareKeyEj", 0x1370),
    177: ("17createSpecialKeysEv", 0x183c),
    178: ("12_queueLockedEP23IOAESAcceleratorCommand", 0x139c),
    179: ("13_startCommandEv", 0x1554),
    180: ("12_completeAESEP23IOAESAcceleratorCommand", 0x1630),
}
FAMILY = "com.apple.iokit.IOCryptoAcceleratorFamily"


def verify_attrs(values):
    require(len(values) == 181 and hashlib.sha256(json.dumps(values).encode()).hexdigest() == ATTRS,
            "expected D93AP IOAESAccelerator method metadata")


def verify_family(image):
    from kc_image import Image, scan
    family = Image(image.data, image.entries[FAMILY][1])
    sections = {s["name"]: s for s in family.segments}
    require(sections["__TEXT_EXEC"]["va"] == TEXT and sections["__DATA_CONST"]["va"] + 48 == VTABLE
            and sections["__DATA"]["va"] + 0x150 == META, "wrong AES family layout")
    fix = image.fixups()
    table = [fix[VTABLE + 16 + 8*i] for i in range(181)]
    verify_attrs([row[1:] for row in table])
    require(fix[VTABLE - 16][0] == META and fix[VTABLE - 8][0] == PARENT
            and table[7][0] == TEXT + 0x134 and table[0][0] == TEXT + 0xcc,
            "unexpected AES metaclass references")
    starts = set(family.function_starts())
    for index, (_, offset) in METHODS.items():
        require(table[index][0] == TEXT + offset and TEXT + offset in starts, "wrong inherited AES method")
    for start, end, target in ((0x54, 0x8c, VTABLE), (0x134, 0x144, META)):
        require({TEXT + start, TEXT + end} <= starts, "missing AES method boundary")
        _, refs, _ = scan(image.read(TEXT + start, end - start), TEXT + start)
        require([address for _, address, kind in refs if kind == "add"] == [target], "AES class address changed")
    for offset in (0xc4, 0xcc):
        address = TEXT + offset
        require(address in starts and scan(image.read(address, 8), address)[0] ==
                [(address + 4, TEXT + 0x2fd0, False)], "wrong AES base destructor")


def archive_objects(tree, record, out, defer):
    source = Path(os.environ["MADRID_SOFTWARE_AES"]).resolve()
    for name, digest in SOURCE.items():
        require(hashlib.sha256((source / name).read_bytes().replace(b"\r\n", b"\n")).hexdigest() == digest,
                "unexpected upstream SoftwareAES source " + name)
    obj = out / "NativeAES.o"
    cmd = reference_command(record, tree, source / "NativeAES.cpp", obj)
    subprocess.run(cmd + ["-DNATIVE_AES_DARWIN26=1"], cwd=record["directory"], check=True)
    entries, attrs, imports = object_info(obj.read_bytes(), "NativeAES")
    verify_attrs(attrs)
    functions = {"__ZN16IOAESAcceleratorC2EPK11OSMetaClass": TEXT + 0x54,
                 "__ZN16IOAESAcceleratorD2Ev": TEXT + 0xc4}
    data = {"__ZN16IOAESAccelerator10gMetaClassE": META, "__ZN19IOCryptoAccelerator10gMetaClassE": PARENT,
            "__ZTV16IOAESAccelerator": VTABLE}
    for index, (name, offset) in METHODS.items():
        symbol = "__ZN16IOAESAccelerator" + name
        require(entries[index][0] == symbol, "wrong inherited AES method " + name)
        functions[symbol] = TEXT + offset
    used = {name for name in imports if "16IOAESAccelerator" in name or "19IOCryptoAccelerator" in name}
    require(set(functions) <= used <= functions.keys() | data.keys(), "unexpected AES imports " + repr(sorted(used)))
    # Keep the target entry points in the original kext. Separate absolute
    # symbols and direct calls as in UniXNU's arm64e driver archive builders.
    stubs, symbols = [".text", ".p2align 2"], []
    for name in sorted(used):
        if name in functions:
            target = name + ".original"
            stubs.extend([f".globl {name}", name + ":", " bti c", " b " + target])
            address = functions[name]
        else:
            target, address = name, data[name]
        symbols.extend([f".globl {target}", f".set {target}, {address:#x}"])
    objects = [defer(obj, "NativeAES")]
    for stem, lines in (("aes-methods", stubs), ("aes-symbols", symbols)):
        path = out / (stem + ".S")
        path.write_text("\n".join(lines) + "\n", encoding="utf8")
        objects.append(path.with_suffix(".o"))
        subprocess.run(["xcrun", "--sdk", "iphoneos", "clang", "-target", "arm64e-apple-ios27.0",
                        "-c", path, "-o", objects[-1]], check=True)
    return objects

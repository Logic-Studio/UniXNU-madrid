"""Verify the public DriverKit 27 IOService::CallPlatformFunction ABI on V57AP."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import tomllib

from check_board import DEVICE, PROFILE, UPSTREAM
from wiring import require

SYMBOL = "__ZN9IOService20CallPlatformFunctionEP8OSStringbP12OSDictionaryPS3_PFiP15OSMetaClassBase5IORPCE"
INVOKE = "__ZN15OSMetaClassBase6InvokeE5IORPC"
DICTIONARY = "__ZN12OSDictionary10gMetaClassE"
V57 = 0xfffffe000b2c66cc
IMPORT = 0xfffffe0007f7a180
METHOD = 0xbf66f4287c60ef85
DIGEST = "830925cf73ce371842fbd3e3c01157a4730719902ade1ee51e9bd3addd3f4f2c"
REFERENCE = "macos-27.3-26C5035r"
RECORD = DEVICE / "evidence/platform-function.json"
STORAGE = "_kernel_image4_storage_data"
STORAGE_ADDR = 0xfffffe000b43664c
STORAGE_PIN = "270e3f8691f72932d5b54c15ba75782fa0a900b4afe6ad4133552961da730434"
STORAGE_CLIENT = "com.apple.security.AppleImage4"
V2_CLIENT = "com.apple.security.Image4"
V2_REQUIRED = ("_image4_v2_load_diavlo_root_ca", "_image4_v2_load_local_policy",
               "_image4_v2_roll_nonce", "_image4_v2_set_nonce_digest")


def literal(code, number):
    # IIG with clang can materialize a constant in a consecutive MOVZ/MOVK chain.
    words = [w for w, in struct.iter_unpack("<I", code)]
    for pos, word in enumerate(words):
        if word & 0xff800000 != 0xd2800000:
            continue
        value = 0
        for index, item in enumerate(words[pos:pos+4]):
            if item & 31 != word & 31 or (index and item & 0xff800000 != 0xf2800000):
                break
            shift = ((item >> 21) & 3) * 16
            value = (value & ~(0xffff << shift)) | ((item >> 5) & 0xffff) << shift
            if value == number:
                return True
    return False


def inspect_method(image, address, symbols=None):
    from kc_image import scan
    starts = image.function_starts()
    require(address in starts and image.section(address)["name"] == "__text", "platform RPC entry")
    size = starts[starts.index(address)+1] - address
    code = image.read(address, size)
    calls, refs, _ = scan(code, address)
    targets = [dest for _, dest, link in calls if link]
    loads = [image.read(dst, 8) for _, dst, kind in refs if kind == "ldst"
             and image.section(dst) and image.section(dst)["segment"] == "__TEXT"]
    require(literal(code, METHOD) or struct.pack("<Q", METHOD) in loads, "platform function message ID")
    if symbols is not None:
        require(symbols[INVOKE] in targets, "typed IORPC dispatch")
    return code, refs, targets


def named(image):
    symbols = {s: addr for addr, names in image.symbols().items() for s in names}
    code, refs, _ = inspect_method(image, symbols[SYMBOL], symbols)
    return code, refs, symbols


def original(image):
    code, refs, calls = inspect_method(image, V57)
    require(len(code) == 480 and sha256(code).hexdigest() == DIGEST, "V57AP CallPlatformFunction")
    require(len(calls) == 1 and len(refs) == 5, "platform RPC call shape")
    return code, refs


def import_table(collection, client):
    from kc_image import Image
    module = Image(collection.data, collection.entries[client][1])
    section, = [s for s in module.sections if s["name"] == "__auth_got"]
    require(section["size"] % 8 == 0, "controller import table")
    fixups = collection.fixups()
    return [fixups[section["va"] + offset][0] for offset in range(0, section["size"], 8)]


def storage(collection, kernel):
    start = import_table(collection, STORAGE_CLIENT)[62]
    starts = kernel.function_starts()
    require(start == STORAGE_ADDR and starts[starts.index(start)+1] - start == 16
            and sha256(kernel.read(start, 16)).hexdigest() == STORAGE_PIN, "V57AP storage API")


def imports(v57, mac, left, right, names):
    storage(v57, left)
    apple = import_table(mac, STORAGE_CLIENT)
    require(apple[61:64] == [names[name] for name in ("_kernel_image4_monitor_trap", STORAGE,
                                                    "_kernel_thread_start")], "named storage API")
    addr = names[STORAGE]
    starts = right.function_starts()
    require(starts[starts.index(addr)+1] - addr == 16 and right.read(addr, 16) == left.read(STORAGE_ADDR, 16),
            "storage function identity")
    # These are import names only. Never create mappings from table position or function size.
    abi = import_table(mac, V2_CLIENT)
    client = import_table(v57, V2_CLIENT)
    require(len(abi) == len(client) == 79 and abi[55:59] == [names[n] for n in V2_REQUIRED],
            "Image4 V2 reference import set")
    def spans(image, targets):
        starts = image.function_starts()
        return [starts[starts.index(p)+1] - p for p in targets]
    require(spans(left, client[55:59]) == spans(right, abi[55:59]), "Image4 dependency sizes")
    return {"storage_export": STORAGE, "storage_sha256": STORAGE_PIN, "storage_bytes": 16,
            "companion_v2_imports": list(V2_REQUIRED), "v2_mappings_added": 0}


def compare(cache, companion):
    from kc_image import Image

    v57 = DEVICE / "os-profiles" / PROFILE / "profile.toml"
    mac = UPSTREAM / "profiles/os" / REFERENCE / "profile.toml"
    for path, data in ((v57, cache), (mac, companion)):
        spec = tomllib.loads(path.read_text("utf8"))["kernel"]["prelink"]
        require(sha256(data).hexdigest() == spec["kernelcache_sha256"], "unrecognized ABI input")
    v57_root, mac_root = Image(cache), Image(companion)
    left = Image(cache, v57_root.entries["com.apple.kernel"][1])
    right = Image(companion, mac_root.entries["com.apple.kernel"][1])
    src, src_refs = original(left)
    ref, ref_refs, names = named(right)
    require(len(src) == len(ref) and len(ref_refs) == 5 and ref_refs[-1][1] == names[DICTIONARY],
            "dictionary RPC reply type")
    for a, b in zip(src_refs[:4], ref_refs[:4], strict=True):
        require(a[2] == b[2] == "ldst" and left.read(a[1], 8) == right.read(b[1], 8), "RPC arguments")
    # Compare all 120 instructions. Only the address operands of the 5 ADRP pairs
    # and the direct Invoke call differ. Keep register and operation bits intact.
    masks = {off: 0x9f00001f for off in (68, 92, 176, 216, 356)}
    masks.update({off+4: 0xffc003ff for off in tuple(masks)})
    masks[236] = 0xfc000000
    def normalized(blob):
        data = bytearray(blob)
        for off, mask in masks.items():
            word, = struct.unpack_from("<I", data, off)
            struct.pack_into("<I", data, off, word & mask)
        return bytes(data)
    require(normalized(src) == normalized(ref), "different DriverKit RPC")
    return {"interface": "https://developer.apple.com/documentation/driverkit/ioservice/callplatformfunction",
            "symbol": SYMBOL, "selector": hex(METHOD), "bytes": len(src), "v57ap_sha256": DIGEST,
            "reference_profile": REFERENCE, "reference_kernelcache_sha256": sha256(companion).hexdigest(),
            "reference_sha256": sha256(ref).hexdigest(), "address_operands": sorted(masks),
            "normalized_sha256": sha256(normalized(src)).hexdigest(), "callee": INVOKE, "reply_type": DICTIONARY,
            "other_imports": imports(v57_root, mac_root, left, right, names)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("v57ap", type=Path)
    parser.add_argument("mac17j", type=Path, help="symbol-bearing companion for read-only comparison")
    args = parser.parse_args()
    sys.path.insert(0, str(UPSTREAM / "kits/XnuPrelink"))
    report = compare(args.v57ap.read_bytes(), args.mac17j.read_bytes())
    require(report == json.loads(RECORD.read_bytes()), "DriverKit method evidence")
    print(json.dumps(report, indent=2))

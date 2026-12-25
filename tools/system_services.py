"""Read-only Image4 checkpoints for the D93AP dual-volume ESP."""
import struct

from image4_registration import LEGACY, REGISTER, V2, interfaces
from image4_service import driver_state
from official_boot import require

ROOT = "rootvp not authenticated after mounting @%s:%d"
MAGAZINE = '"Image4: unable to initialize magazine: %u" @%s:%d'


def panic_site(report, image, status):
    """Decode only the two known Darwin arm64 variadic panic layouts."""
    fmt = report.get("argument_memory", {}).get("x0")
    if fmt not in (ROOT, MAGAZINE):
        return None
    index = int(fmt == MAGAZINE)
    stack = bytes.fromhex(report["stack_bytes"])
    require(len(stack) >= 8 * (index + 2) and int(report["sp"], 16) % 16 == 0,
            "invalid panic argument stack")
    address, line = struct.unpack_from("<QI", stack, 8 * index)
    pointer = report["stack_pointer_memory"][str(index)]
    filename = b"IOKit.cpp\0" if index else b"bsd_init.c\0"
    require(int(pointer["address"], 16) == address and bytes.fromhex(pointer["bytes"]).startswith(filename)
            and image.read(address, len(filename)) == filename and line > 0
            and image.read(int(report["x0"], 16), len(fmt) + 1) == fmt.encode() + b"\0",
            "panic source or format differs from collection")
    result = dict(file=filename[:-1].decode(), line=line)
    if index:
        value, = struct.unpack_from("<I", stack)
        require(status is None or status == value, "conflicting magazine status")
        result.update(status=value, console_agrees=status == value if status is not None else None)
    return result


def trace_sites(kernel, names, points):
    (match, client), = points["clients"].items()
    after = points["pairs"][match]
    # sites() has already bound both calls in this AppleImage4 requester
    # through their original serviceMatching and waitForMatchingService imports.
    probes = dict(legacy_register=names["_img4_interface_register"], v2_register=names[REGISTER],
                  native_start=names["__ZN9NativeAES5startEP9IOService"], root_lookup=names["_IOFindBSDRoot"],
                  mountroot=names["_vfs_mountroot"], load_init=names["_load_init_program"])
    require(set(probes.values()) <= set(kernel.function_starts()) and after == match + 12,
            "unexpected service trace sites")
    probes.update(client_start=client, dictionary=match, wait=after - 4, service=after)
    require(len(set(probes.values())) == len(probes), "ambiguous service trace sites")
    return probes


def first_hits(events, probes, candidate):
    labels = {pc: name for name, pc in probes.items()}
    seen = {}
    for event in events:
        name = labels.get(int(event["pc"], 16))
        require(name and name not in seen, "unexpected or repeated service checkpoint")
        seen[name] = event
    order = list(seen)
    required = ["client_start", "dictionary", "wait", "service"]
    require([k for k in order if k in required] == required and "native_start" in seen
            and order.index("native_start") < order.index("service"), "incomplete or unordered AES trace")
    client, match, wait, service = (seen[k] for k in required)
    require(int(client["lr"], 16) in candidate, "wrong AppleImage4 start caller")
    dictionary = int(match["x0"], 16)
    provider = int(service["x0"], 16)
    require(all(0xfffffff000000000 <= p < 2**64 and p % 8 == 0 for p in (dictionary, provider))
            and dictionary != provider and dictionary == int(wait["x0"], 16)
            and int(wait["x1"], 16) == 2**64 - 1, "wrong AppleImage4 wait arguments")
    require(provider == int(seen["native_start"]["x0"], 16), "AES return differs from NativeAES instance")
    return dict(first_hits=order, same_dictionary=True, returned_native_aes=True)


def service_trace(report, probes, image, names, points):
    from kc_image import Image
    modules = {owner: Image(image.data, image.entries[owner][1]) for owner in (LEGACY, V2)}
    interfaces(report, names, modules)
    driver_state(report, names)
    return first_hits(report["trace_events"], probes, points["candidate"])

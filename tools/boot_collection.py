"""Check what arm_init, arm_vm_init and KLDBootstrap can see after placement."""
from graphlib import TopologicalSorter
import plistlib
import re
import struct

from wiring import require

PAGE = 16384
LINK = 0xfffffff007004000
IN_CACHE = 0x80000000
PROVIDER = "com.apple.kec.corecrypto"
EXTERNAL = {"com.apple.kec.Libm", "com.apple.kec.Compression", PROVIDER}
SUMMARY = {"entry": "__start", "primary_fileset": True, "dependencies": 230, "external_closure": 9,
           "security_closure": 22, "executable_modules": 33, "initializers": 477,
           "external_components": sorted(EXTERNAL), "core_provider_records": 1}


def version(value):
    """OSKextVersion.c ordering for the decimal versions carried in 24A446."""
    match = isinstance(value, str) and re.fullmatch(
        r"([0-9]{1,4})(?:\.([0-9]{1,4})(?:\.([0-9]{1,4}))?)?(?:(d|a|b|fc?)([0-9]{1,3}))?", value)
    require(match, "invalid kext version")
    major, minor, revision, stage, level = match.groups()
    level = int(level or 0)
    rank = {"d": 1, "a": 3, "b": 5, "f": 7, "fc": 7, None: 9}[stage]
    require(level <= 255 and (rank != 7 or level), "invalid kext stage")
    return int(major), int(minor or 0), int(revision or 0), rank, level


def dependencies(records):
    """OSKext checks both version numbers against the provided version."""
    graph = {}
    for name, row in records.items():
        require(row["CFBundleIdentifier"] == name and row["CFBundlePackageType"] == "KEXT"
                and isinstance(row["CFBundleExecutable"], str) and row["CFBundleExecutable"]
                and (row.get("OSKernelResource") is True) == name.startswith("com.apple.kpi."),
                "bundle " + name)
        provided = version(row["CFBundleVersion"])
        if "OSBundleCompatibleVersion" in row:
            require(version(row["OSBundleCompatibleVersion"]) <= provided, "bundle version " + name)
        libraries = row.get("OSBundleLibraries", {})
        require(isinstance(libraries, dict), "library list " + name)
        for library, required in libraries.items():
            other = records.get(library)
            require(other and "OSBundleCompatibleVersion" in other
                    and version(required) <= version(other["CFBundleVersion"]),
                    f"{name} incompatible dependency {library}")
        graph[name] = libraries
    closures = {}
    for name in TopologicalSorter(graph).static_order():
        closures[name] = {name}.union(*(closures[k] for k in graph[name]))

    def members(key):
        return {k for k, row in records.items() if row.get(key) is True}

    def count(key):
        return len(set().union(*(closures[k] for k in members(key))))

    return dict(dependencies=sum(map(len, graph.values())), external_closure=count("AppleKernelExternalComponent"),
                security_closure=count("AppleSecurityExtension"),
                external_components=sorted(members("AppleKernelExternalComponent")))


def storage(records):
    family = "com.apple.iokit.IOStorageFamily"
    apfs = "com.apple.filesystems.apfs"
    for bundle, label, provider, expected in (
        (family, "IOBlockStorageDriver", "IOBlockStorageDevice", {"device-type": "Generic"}),
        (family, "IOGUIDPartitionScheme", "IOMedia", {"Whole": True}),
        (apfs, "AppleAPFSContainerSchemeWholeDisk", "IOMedia", [{"Whole": True}]),
        (apfs, "AppleAPFSContainerScheme", "IOMedia", [{"Content Hint": "7C3457EF-0000-11AA-AA11-00306543ECAC"}]),
        (apfs, "AppleAPFSContainer", "IOMedia", [{"Content Hint": "EF57347C-0000-11AA-AA11-00306543ECAC"}]),
        (family, "IOMediaBSDClient", "IOMedia", None),
        (apfs, "AppleAPFSVolumeBSDClient", "AppleAPFSVolume", None),
    ):
        item = records[bundle]["IOKitPersonalities"].get(label, {})
        require(item.get("CFBundleIdentifier") == item.get("IOPersonalityPublisher") == bundle
                and item.get("IOClass") == label.removesuffix("WholeDisk") and item.get("IOProviderClass") == provider
                and item.get("IOPropertyMatch") == expected
                and (expected is not None or item.get("IOResourceMatch") == "IOBSD"), "root driver " + label)


def entry_point(image):
    thread, = [(offset, size) for cmd, offset, size in image.commands if cmd == 5]
    offset, size = thread
    require(size == 288 and struct.unpack_from("<II", image.data, offset+8) == (6, 68),
            "arm64 LC_UNIXTHREAD")
    return struct.unpack_from("<Q", image.data, offset+272)[0]


def header(collection, kernel):
    # osfmk/arm/arm_init.c uses the *embedded* MH_DYLIB_IN_CACHE flag and
    # the first LC_SEGMENT_64 to discover the primary header after sliding.
    va, offset = collection.entries["com.apple.kernel"]
    flags, = struct.unpack_from("<I", collection.data, offset+24)
    primary = {s["name"]: s for s in collection.segments}
    native = {s["name"]: s for s in kernel.segments}
    require(collection.kind == 12 and kernel.kind == 2 and flags & IN_CACHE
            and collection.data[4:12] == collection.data[offset+4:offset+12]
            and len(primary) == len(collection.segments) and len(native) == len(kernel.segments)
            and collection.base == primary["__TEXT"]["va"] == LINK and primary["__TEXT"]["fileoff"] == 0
            and kernel.commands[0][:2] == (0x19, offset+32) and kernel.segments[0]["name"] == "__TEXT"
            and native["__TEXT"]["va"] == kernel.base == va == LINK+offset and offset % PAGE == 0,
            "XNU cannot discover primary fileset")
    pc = entry_point(collection)
    names = kernel.symbols()
    require(pc == entry_point(kernel) and "__start" in names.get(pc, ())
            and "__mh_execute_header" in names.get(va, ()) and kernel.section(pc)["segment"] == "__TEXT_EXEC",
            "arm64 boot entry or kernel header")
    for key in ("__PLK_TEXT_EXEC", "__PLK_DATA_CONST", "__PRELINK_DATA", "__PRELINK_TEXT", "__PRELINK_INFO"):
        require(native[key]["va"] and not native[key]["size"], "nonempty kernel marker " + key)
    for key, marker in (("__TEXT_EXEC", "__LAST"), ("__DATA_CONST", "__LASTDATA_CONST"),
                        ("__DATA", "__PRELINK_DATA")):
        outer, end = primary[key], native[marker]
        require(outer["va"] <= end["va"] and end["va"]+end["size"] <= outer["va"]+outer["size"],
                "marker outside fileset " + marker)
    require(native["__LASTDATA_CONST"]["size"] and 0 < primary["__PRELINK_TEXT"]["size"] < 0x03000000,
            "arm64 prelink ranges")
    return primary["__PRELINK_INFO"]


def prelink(image, segment):
    # KLDBootstrap calls getsectbynamefromheader() and OSUnserializeXML().
    # The kit independently reads the containing segment by file offset.
    section, = [s for s in image.sections if s["segment"] == "__PRELINK_INFO" and s["name"] == "__info"]
    require(section["va"] == segment["va"] and 0 < section["size"] <= segment["filesize"]
            and image.offset(section["va"]) == segment["fileoff"], "primary prelink section")
    xml, zero, rest = image.read(section["va"], section["size"]).partition(b"\0")
    require(zero and not any(rest) and xml.startswith(b"<?xml"), "prelink XML termination")
    root = plistlib.loads(xml)
    require(isinstance(root.get("_PrelinkKCID"), bytes) and len(root["_PrelinkKCID"]) == 16
            and root.get("OSPrelinkInfoContainsUUIDs") is True, "primary KC identity")
    rows = root["_PrelinkInfoDictionary"]
    result = {row["CFBundleIdentifier"]: row for row in rows}
    require(len(result) == len(rows), "duplicate extension")
    return result


def provider_records(component, mod):
    # Mirror the pinned source-corecrypto14-bootstrap.patch's early lookup.
    # Only this lookup uses the kmod name rather than the bundle ID.
    matches = []
    for s in component.segments:
        protection, = struct.unpack_from("<I", component.data, s["command_offset"]+60)
        if not protection & 2 or s["filesize"] < 196:
            continue
        raw = component.read(s["va"], s["filesize"])
        name = PROVIDER.encode() + b"\0"
        cursor = raw.find(name)
        while cursor >= 0:
            start = cursor - 16
            if 0 <= start <= len(raw)-196 and start % 4 == 0 and struct.unpack_from("<I", raw, start+8)[0] == 1:
                matches.append(s["va"]+start)
            cursor = raw.find(name, cursor+1)
    require(matches == [mod], "early core provider lookup")
    return len(matches)

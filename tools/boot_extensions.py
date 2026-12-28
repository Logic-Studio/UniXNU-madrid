"""Validate the native startup path in a V57AP fileset without executing it."""
import struct

import boot_collection
from wiring import require

APPLE = "com.apple.security.AppleImage4"
V2 = "com.apple.security.Image4"
AMFI = "com.apple.driver.AppleMobileFileIntegrity"
SANDBOX = "com.apple.security.sandbox"
AKS = "com.apple.security.AKSAnalytics"
CORE = "com.apple.kext.CoreTrust"
SECURITY = {APPLE, V2, AMFI, SANDBOX, AKS, CORE}
APFS = "com.apple.filesystems.apfs"
COMPRESSION = "com.apple.kec.Compression"
DECMPFS = "com.apple.AppleFSCompression.AppleFSCompressionTypeZlib"
ROOTS = SECURITY | {APFS, COMPRESSION, DECMPFS, "com.apple.kec.Libm", "com.apple.kec.corecrypto"} | {
    "com.apple.iokit." + name for name in ("IOStorageFamily", "IOAudio2Family", "IOHIDFamily", "IOSurface",
                                          "IOGPUFamily", "IOMobileGraphicsFamily")}
CLOSURE, EXECUTABLES = 40, 33
TYPES = (3, 4, 7, 8, 9, 10, 11, 12)
# Constructor counts and the minimum imports that must resolve inside the new kernel.
CONTRACT = {
    APPLE: (2, ("_img4_interface_register", "_mac_policy_register")),
    V2: (2, ("_image4_v2_interface_register",)),
    AMFI: (4, ("_amfi_interface_register", "_amfi_core_entitlements_register", "_mac_policy_register")),
    CORE: (0, ("_coretrust_interface_register",)),
    SANDBOX: (0, ("_mac_policy_register",)),
    AKS: (2, ("_mac_policy_register",)),
    COMPRESSION: (0, ("_compression_interface_register",)),
    DECMPFS: (1, ("_register_decmpfs_decompressor",)),
    APFS: (2, ("_decmpfs_init", "_decmpfs_read_compressed", "_decmpfs_pagein_compressed")),
}
KLD = ("__ZL32bootstrapRecordStartupExtensionsv", "__ZN12KLDBootstrap21readStartupExtensionsEv",
       "__ZN12KLDBootstrap23readPrelinkedExtensionsEP14mach_header_647kc_kind",
       "__ZN12KLDBootstrap28loadKernelExternalComponentsEv", "__ZL31bootstrapLoadSecurityExtensionsv",
       "__ZN12KLDBootstrap22loadSecurityExtensionsEv")
STARTUP = ("_arm_init", "_PE_set_kc_header", "_PE_get_kc_header", "_source_corecrypto14_original",
           "_source_corecrypto14_start_once", "_mac_policy_initmach", "_trust_cache_runtime_init", "_load_static_trust_cache",
           "_source_pthread_bootstrap", "_pthread_kext_register", "_source_corecrypto14_bootstrap",
           "__ZN6OSKext22loadKextWithIdentifierEPKcbbhhP7OSArray", "__ZN6OSKext5startEb", "_bsd_init")
MASK = (1 << 64) - 1
# arm64 kmod_info_t in osfmk/mach/kmod.h uses 4-byte packing, even for pointers.
KMOD_START = 180


def check_roots(roots):
    require(len(roots) == len(ROOTS) and set(roots) == ROOTS, "V57AP startup roots")


def metadata(original, linked, roots):
    check_roots(roots)
    for rows in (original, linked):
        require({k for k, r in rows.items() if r.get("AppleSecurityExtension") is True} == SECURITY,
                "V57AP security extension set")
    for name in CONTRACT:
        row = linked[name]
        required = "Local-Root" if name in (APPLE, V2, APFS) else "Root"
        require(row["OSBundleRequired"] == required and "_NativePrelinkEarlySecurityInit" not in row
                and set(row["OSBundleLibraries"]) <= linked.keys(), "startup dependency " + name)
        for key in ("OSBundleRequired", "OSBundleLibraries", "IOKitPersonalities", "_InfoPlistDigest"):
            require(row.get(key) == original[name].get(key), "changed startup metadata " + name)
    require(linked[COMPRESSION].get("AppleKernelExternalComponent") is True, "compression kernel component")
    for name, cls, match in ((APPLE, "AppleImage4", "defaults"), (V2, "Image4", "defaults"),
                             (AMFI, "AppleMobileFileIntegrity", "IOBSD"), (AKS, "AKSAnalytics", "IOKit"),
                             (APFS, APFS, "IOBSD"), (DECMPFS, DECMPFS, "IOBSD")):
        item = linked[name].get("IOKitPersonalities", {}).get(cls, {})
        device = match == "defaults"
        require(item.get("CFBundleIdentifier") == name and item.get("IOClass") == cls.replace(".", "_")
                and item.get("IOProviderClass") == ("IOPlatformDevice" if device else "IOResources")
                and item.get("IONameMatch" if device else "IOResourceMatch") == match,
                "startup personality " + name)
    provider = linked[DECMPFS]["IOKitPersonalities"][DECMPFS]
    require(all(provider.get(f"com.apple.AppleFSCompression.providesType{t}") is True for t in TYPES),
            "missing decmpfs compression type")


def kernel_symbols(kernel):
    symbols = kernel.symbols()
    names = {n: pc for pc, ns in symbols.items() for n in ns}
    starts = set(kernel.function_starts())
    for name in KLD:
        # __KLD text is outside the kernel's LC_FUNCTION_STARTS range.
        section = kernel.section(names[name]) if name in names else None
        require(section and section["name"] == "__text" and section["segment"] == "__KLD",
                "startup loader " + name)
    imports = {n for _, api in CONTRACT.values() for n in api}
    for name in imports.union(STARTUP):
        require(names.get(name) in starts and kernel.section(names[name])["name"] == "__text",
                "startup function " + name)
    return {names[n]: n for n in imports}


def entry_points(before, after, slide, old, new, mod):
    """Every start and C++ constructor must still point to its original function."""
    code, = [s for s in after.sections if s["name"] == "__text" and s["segment"] == "__TEXT_EXEC"]
    old_code, = [s for s in before.sections if s["name"] == "__text" and s["segment"] == "__TEXT_EXEC"]
    require(old_code["va"] + slide == code["va"] and old_code["size"] == code["size"] > 0
            and before.read(old_code["va"], code["size"]) == after.read(code["va"], code["size"]),
            "changed extension code")
    start = mod + KMOD_START
    data = after.section(mod)
    require(data and data["segment"] == "__DATA" and after.section(start+7) == data
            and after.read(mod+16, 128) == before.read(mod+16-slide, 128), "extension identity")
    slots = [start]
    for section in after.sections:
        if section["name"] == "__mod_init_func":
            require(section["segment"] == "__DATA_CONST" and section["size"] % 8 == 0, "initializer table")
            slots.extend(range(section["va"], section["va"]+section["size"], 8))
    functions = set(after.function_starts())
    for site in slots:
        require(site-slide in old and site in new, "extension entry fixup absent")
        target, *attrs = new[site]
        require(old[site-slide] == (target-slide, *attrs) and target in functions and after.section(target) == code,
                "extension entry target changed")
    return len(slots) - 1


def bindings(image, pointers, imports, required):
    targets = set()
    for section in image.sections:
        if section["name"] in ("__got", "__auth_got", "__auth_ptr"):
            for slot in range(section["va"], section["va"]+section["size"], 8):
                if slot in pointers and pointers[slot][0] in imports:
                    targets.add(imports[pointers[slot][0]])
    require(set(required) <= targets, "missing startup imports " + str(sorted(set(required)-targets)))
    return sorted(targets.intersection(required))


def expected():
    return {"image4_match": "defaults", "security_extensions": sorted(SECURITY), "decmpfs_types": list(TYPES),
            "components": {n: {"initializers": count, "imports": sorted(api)} for n, (count, api) in CONTRACT.items()},
            "bootstrap": boot_collection.SUMMARY.copy(), "runtime_qualified": False}


def inspect(source, candidate, original, linked, roots):
    from kc_image import Image
    metadata(original, linked, roots)
    kernel = Image(candidate.data, candidate.entries["com.apple.kernel"][1])
    imports = kernel_symbols(kernel)
    info = boot_collection.header(candidate, kernel)
    observed = boot_collection.prelink(candidate, info)
    require(observed == linked, "KLD and kit prelink readers disagree")
    boot_collection.storage(observed)
    bootstrap = boot_collection.dependencies(observed)
    bootstrap.update(entry="__start", primary_fileset=True, executable_modules=0, initializers=0)
    old, new = source.fixups(), candidate.fixups()
    slide = candidate.base - source.base
    proof = {}
    for name in sorted(set(candidate.entries) - {"com.apple.kernel"}):
        before = Image(source.data, source.entries[name][1])
        after = Image(candidate.data, candidate.entries[name][1])
        mod = linked[name]["_PrelinkKmodInfo"] & MASK
        require(mod - slide == original[name]["_PrelinkKmodInfo"] & MASK, "extension kmod address " + name)
        require(struct.unpack("<I", after.read(mod+8, 4))[0] == 1, "kmod version " + name)
        if name == boot_collection.PROVIDER:
            bootstrap["core_provider_records"] = boot_collection.provider_records(after, mod)
        ctors = entry_points(before, after, slide, old, new, mod)
        bootstrap["executable_modules"] += 1
        bootstrap["initializers"] += ctors
        if name not in CONTRACT:
            continue
        count, required = CONTRACT[name]
        require(ctors == count, "extension initializers " + name)
        proof[name] = {"initializers": ctors, "imports": bindings(after, new, imports, required)}
    result = {"image4_match": linked[APPLE]["IOKitPersonalities"]["AppleImage4"]["IONameMatch"],
              "security_extensions": sorted(n for n, r in linked.items() if r.get("AppleSecurityExtension")),
              "decmpfs_types": list(TYPES), "components": proof, "bootstrap": bootstrap, "runtime_qualified": False}
    require(result == expected(), "startup extension coverage")
    return result

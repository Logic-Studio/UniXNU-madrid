"""23F77 arm64e imports needed for AMFI and APFS. Never exports addresses."""
import hashlib

from kernel_registration import AMFI

APFS = "com.apple.filesystems.apfs"
COMPRESSION = "com.apple.AppleFSCompression.AppleFSCompressionTypeZlib"
WATCHDOG = "com.apple.driver.AppleARMWatchdogTimer"
ARM = "com.apple.driver.AppleARMPlatform"
PMGR = "com.apple.driver.ApplePMGR"

# Reviewed against XNU 12377.121.6 exports and definitions. Each row identifies
# a run of imported functions between named entries in the same constant table.
# Sizes refer to the pinned phone image, not the DEVELOPMENT implementation.
GROUPS = [
    (APFS, "_zdestroy", "_zone_create", [("_zfree", 80)]),
    (APFS, "_cluster_lock_direct_read", "_cluster_pagein", [("_cluster_max_io_size", 120)]),
    (APFS, "_vnode_setasnamedstream", "_vnode_setmultipath", [("_vnode_setmountedon", 196)]),
    (APFS, "_decmpfs_cnode_destroy", "_decmpfs_cnode_get_vnode_cached_nchildren",
     [("_decmpfs_cnode_free", 84)]),
    (APFS, "_uio_setresid", "_upl_dirty_page", [("_uiomove", 8)]),
    (WATCHDOG, "_vm_kernel_addrperm_external", "_PE_halt_restart",
     [("_PE_arm_debug_panic_hook", None)]),
    (ARM, "_clock_absolutetime_interval_to_deadline", "_clock_get_system_microtime",
     [("_clock_get_calendar_microtime", 324)]),
    (AMFI, "_kauth_cred_unref", "_kfree_data", [("_kern_os_zfree", 80)]),
    (AMFI, "_kernel_sysctlbyname", "_thread_call_allocate_with_options",
     [("_task_set_cs_auxiliary_info", 32)]),
    (PMGR, "_clock_interval_to_deadline", "_cpu_event_register_callback",
     [("_cpu_broadcast_xcall", 8)]),
    (PMGR, "_ml_set_interrupts_enabled", "_nanoseconds_to_absolutetime",
     [("_ml_set_reset_time", 16)]),
    (ARM, "_ml_get_boot_cpu_number", "_ml_get_cpu_count", [("_ml_get_cluster_number", 108)]),
    (ARM, "_ml_get_cpu_count", "_ml_get_interrupts_enabled", [("_ml_get_cpu_number", 72)]),
    (PMGR, "_memset", "_ml_get_interrupts_enabled",
     [("_ml_get_cluster_number_local", 112), ("_ml_get_cpu_number_local", 72)]),
    (AMFI, "_csblob_get_platform_binary", "_csblob_get_size", [("_csblob_get_signer_type", 12)]),
    (AMFI, "_kmem_free", "_lck_grp_alloc_init", [("_launch_constraint_data_get_launch_type", 12)]),
    (AMFI, None, "_code_signing_configuration", [("_check_trust_cache_runtime_for_uuid", 128)]),
    (AMFI, "_ptrauth_utils_sign_blob_generic", "_restricted_execution_mode_enable",
     [("_query_trust_cache", 168), ("_query_trust_cache_for_rem", 124)]),
    (AMFI, "_scnprintf", "_snprintf",
     [("_set_compilation_service_cdhash", 8), ("_set_local_signing_public_key", 76)]),
    (AMFI, "_mach_msg_send_from_kernel_proper", "_memchr", [("_match_compilation_service_cdhash", 8)]),
    (AMFI, "_garbage_collect_provisioning_profiles", "_get_lockdown_mode_state",
     [("_get_local_signing_public_key", 84)]),
    (AMFI, "_unload_trust_cache", "_update_csm_device_state", [("_unrestrict_local_signing_cdhash", 76)]),
    (AMFI, "_csfg_get_teamid", "_csproc_get_blob", [("_csm_resolve_os_entitlements_from_proc", 252)]),
    (AMFI, "_csblob_os_entitlements_set", "_csblob_set_auxiliary_info", [("_csblob_register_profile", 152)]),
    (AMFI, "_zone_create_ro", None, [("_zone_require_ro", 128)]),
    (ARM, "__ZN9IOService15getPMRootDomainEv", "__ZN9IOService15publishResourceEPKcP8OSObject",
     [("__ZN9IOService15publishResourceEPK8OSSymbolP8OSObject", 196)]),
    (ARM, "__ZN10IOReporter15configureReportEP19IOReportChannelListjPvS2_",
     "__ZN10IOReporter19configureAllReportsEP5OSSetP19IOReportChannelListjPvS4_",
     [("__ZN10IOReporter16updateAllReportsEP5OSSetP19IOReportChannelListjPvS4_", 660)]),
    (ARM, "__os_log_default", "_gIODTPlane",
     [("_gIOAllCPUInitializedKey", None), ("_gIODTPHandleKey", None)]),
]

# The two OS builds differ in instrumentation for these three routines.
# Require the same external call forms and number of data references.
DIFFERENCES = {
    "_kern_os_zfree": (88, [True, False], 0),
    "_csm_resolve_os_entitlements_from_proc": (256, [True] * 4, 5),
    "_zone_require_ro": (132, [True], 3),
}

VIRTUAL = {
    "__ZNK5IOCPU19serializePropertiesEP11OSSerialize": 188,
    "__ZNK5IOCPU11getPropertyEPK8OSSymbol": 20,
    "__ZN5IOCPU11setPropertyEPK8OSSymbolP8OSObject": 20,
}


def locate(slots, names, owner, left, right, count):
    matches = []
    for site in slots:
        bundle, size, start = site
        if bundle != owner:
            continue
        def at(i):
            return bundle, size, start + 8 * i
        if left and names.get(slots.get(at(-1))) != left:
            continue
        if right and names.get(slots.get(at(count))) != right:
            continue
        if not left and names.get(slots.get(at(count + 1))) != "_complete_security_boot_mode":
            continue
        if not right and names.get(slots.get(at(-2))) != "_zfree_ro":
            continue
        if all(at(i) in slots for i in range(count)):
            matches.append([at(i) for i in range(count)])
    if len(matches) != 1:
        raise ValueError(f"ambiguous or absent import group in {owner}: {left}, {right}")
    return matches[0]


def same_free_body(phone, reference):
    for args in ([0xaa0103e0, 0xaa1603e1], [0xaa1603e1]):
        sequence = [0xd503419f, *args, 0x94000000, 0xd503409f]
        for i in range(len(reference) - len(sequence) + 1):
            if reference[i:i+len(sequence)] == sequence:
                return phone == reference[:i] + sequence[1:-1] + reference[i+len(sequence):]
    return False


def compare(symbol, phone, reference, original, other, size, ref_size):
    from kc_image import scan

    def analyze(image, start, length):
        calls, refs, code = scan(image.read(start, length), start)
        external = [link for _, target, link in calls if not start <= target < start + length]
        return code, external, len(refs)

    a, b = analyze(phone, original, size), analyze(reference, other, ref_size)
    if symbol in ("_zfree", "_decmpfs_cnode_free"):
        # The other release surrounds bzero with two extra instructions.
        return same_free_body(a[0], b[0]) and a[1:] == b[1:]
    if symbol == "_cluster_max_io_size":
        # Both are leaf functions. The companion fixture and two adjacent
        # functions in the kernel identify the page-size-specific variant.
        return ref_size == 100 and a[1:] == b[1:] == ([], 0)
    if symbol == "_vnode_setmountedon":
        from kernel_inputs import offset_match
        return offset_match(symbol, a[0], b[0])
    if symbol in DIFFERENCES:
        expected, calls, refs = DIFFERENCES[symbol]
        return ref_size == expected and a[1:] == b[1:] == (calls, refs)
    if size != ref_size:
        return False
    if a[0] == b[0]:
        return True
    changes = [(i, j) for i, j in zip(a[0], b[0]) if i != j]
    limit = {"_clock_get_calendar_microtime": 1,
             "__ZN9IOService15publishResourceEPK8OSSymbolP8OSObject": 2}
    return len(changes) == limit.get(symbol) and all(
        i & 0xffc00000 in (0xb9400000, 0xb9000000, 0xf9400000)
        and not (i ^ j) & ~0x3ffc00 for i, j in changes)


GATE_ABI = (
    ("_lck_rw_gate_close", "_gate_close", 284, 6),
    ("_lck_rw_gate_destroy", "_gate_destroy_internal", 312, 4),
)


def verify_gate_abi(words, index):
    # LDR W8,[X1,#16] reads the gate type from argument 2. The internal
    # single-argument helper would instead treat the lock in X0 as a gate.
    if words[index:index+3] != [0xb9401028, 0x52a000c9, 0x6a28013f]:
        raise ValueError("unexpected APFS rw-gate calling convention")


def extend(phone, reference, native, pairing, result):
    from kc_image import Image, scan
    from kernel_inputs import imports

    def lengths(image):
        starts = sorted(image.function_starts())
        return {x: y - x for x, y in zip(starts, starts[1:])}

    image = Image(native)
    owners = (ARM, PMGR, AMFI, APFS, WATCHDOG)
    kernel, slots = imports(phone, owners)
    ref, comparison = imports(reference, owners)
    sizes, ref_sizes = lengths(kernel), lengths(ref)
    names = {int(addr, 16): entry["name"] for group in ("functions", "data")
             for addr, entry in pairing[group].items()}
    symbols = {}
    for addr, group in image.symbols().items():
        for name in group:
            symbols.setdefault(name, set()).add(addr)

    ordered = sorted(sizes)
    native_fixups = image.fixups()

    def add(site, symbol, size, evidence):
        address, other = slots[site], comparison[site]
        if len(symbols.get(symbol, ())) != 1 or sizes.get(address) != size:
            raise ValueError(f"provider symbol or size mismatch: {symbol}")
        if symbol == "_PE_arm_debug_panic_hook":
            # pexpert/arm/hwtrace/hwtrace.c declares this slot const NULL
            # in RELEASE, initialized to PE_arm_panic_hook in DEVELOPMENT.
            slot, = symbols[symbol]
            handler, = symbols["_PE_arm_panic_hook"]
            if (kernel.read(address, 8) != bytes(8) or ref.read(other, 8) != bytes(8)
                    or native_fixups.get(slot, (None,))[0] != handler):
                raise ValueError("unverified watchdog debug callback")
        if symbol == "_cluster_max_io_size":
            i = ordered.index(address)
            if (names.get(ordered[i-1]), names.get(ordered[i+1])) != (
                    "_cluster_init", "_cluster_throttle_io_limit"):
                raise ValueError("unexpected cluster I/O function order")
        if symbol in ("_zfree", "_decmpfs_cnode_free", "_uiomove"):
            calls = scan(kernel.read(address, size), address)[0]
            expected = ["_uiomove64"] if symbol == "_uiomove" else ["___bzero", "_zfree_ext"]
            if [names.get(dest) for _, dest, _ in calls] != expected:
                raise ValueError(f"unexpected APFS callee: {symbol}")
        if address in names and names[address] != symbol:
            raise ValueError(f"conflicting provider identity: {symbol}")
        if size and not compare(symbol, kernel, ref, address, other, size, ref_sizes[other]):
            raise ValueError(f"provider code mismatch: {symbol}")
        if address in names:
            return
        entry = dict(original=hex(address), native_symbol=symbol, evidence=evidence)
        if size:
            entry.update(original_size=size, original_sha256=hashlib.sha256(kernel.read(address, size)).hexdigest())
            result["functions"].append(entry)
        else:
            entry.update(addend=0)
            result["data"].append(entry)
        names[address] = symbol

    for owner, left, right, group in GROUPS:
        sites = locate(slots, names, owner, left, right, len(group))
        for site, (symbol, size) in zip(sites, group):
            add(site, symbol, size, f"23F77 and 23F84 {owner} import group between {left} and {right}")

    # Optimized RELEASE wrappers inline the helper. Function order alone
    # therefore selected two DEVELOPMENT helpers with incompatible arguments.
    gates = locate(slots, names, APFS, "_lck_rw_free", "_lck_rw_gate_init", 2)
    for site, (wrapper, helper, length, index) in zip(gates, GATE_ABI):
        address = slots[site]
        if names.get(address) not in (None, helper, wrapper):
            raise ValueError("conflicting APFS gate identity")
        words = scan(kernel.read(address, length), address)[2]
        verify_gate_abi(words, index)
        # A reference fixture can already contain the inlined helper's
        # name. Resolve this exact slot before passing records to XnuPrelink,
        # where the first reviewed binding takes precedence.
        prior = [row for row in result["functions"] if int(row["original"], 16) == address]
        if prior:
            if len(prior) != 1 or prior[0]["native_symbol"] not in (helper, wrapper):
                raise ValueError("conflicting reviewed gate import")
            result["functions"].remove(prior[0])
        if names.get(address) == helper:
            del names[address]
        add(site, wrapper, length, "APFS rw-gate import order, gate tag load via x1 and matching 23F84 code")

    original_fixups = Image(phone).fixups()
    for name, size in VIRTUAL.items():
        target, = symbols[name]
        tags = {ptr[1:] for ptr in native_fixups.values() if ptr[0] == target}
        if len(tags) != 1 or not next(iter(tags))[2]:
            raise ValueError("unverified IOCPU virtual slot")
        candidates = {ptr[0] for ptr in original_fixups.values() if ptr[1:] in tags}
        sites = [site for site, addr in slots.items() if site[0] == ARM
                 and addr in candidates and sizes.get(addr) == size]
        if len({slots[site] for site in sites}) != 1:
            raise ValueError(f"ambiguous IOCPU virtual import: {name}")
        add(sites[0], name, size, "IOCPU virtual method descriptor, import owner, size and reference code")

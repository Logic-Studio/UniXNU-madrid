"""Check the linked QEMU storage archive and its call sites without executing the guest."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import sys
import tomllib

from official_boot import DEVICE, PROFILE, require, sha
from storage_contract import compare_source

START = "_madrid_qemu_storage_start"
READ = "_native_virtio_read_checkpoint"
DRIVER_START = "__ZN17NativeVirtioBlock5startEP9IOService"
INITIALIZERS = ("__GLOBAL__sub_I_IOBlockStorageDevice.cpp", "__GLOBAL__sub_I_NativeVirtioBlock.cpp")
PUBLISH = "__ZL16publishTransportv"
REGISTRATION = ("_PE_parse_boot_argn", "_OSKextLoadKextWithIdentifier",
                "__ZN11OSMetaClass10preModLoadEPKc", *INITIALIZERS,
                "__ZN11OSMetaClass11postModLoadEPv", PUBLISH)


def methods(table, fixups, names, slots, attributes):
    require(len(slots) == len(attributes) == 190 and table + 16 + 8 * 190 not in fixups,
            "unexpected block method count")
    for i, ((name, kind), expected) in enumerate(zip(slots, attributes)):
        site = table + 16 + 8 * i
        require(site in fixups and kind == 11, f"missing block method relocation {i}")
        target, *actual = fixups[site]
        require(actual == expected and actual[0] == 1, f"wrong block method attributes {i}")
        require(names.get(name) == [target], f"wrong block method target {i}")


def call_sites(calls, names, sequence):
    sites = []
    for label in sequence:
        targets = names.get(label, [])
        found = [pc for pc, target, link in calls if link and targets == [target]]
        require(len(found) == 1, "missing or ambiguous direct call to " + label)
        sites.append(found[0])
    require(sites == sorted(set(sites)), "unexpected call site order")
    return sites


def automatic(kernel, fixups, deferred):
    sites = set()
    for section in kernel.sections:
        require(section["name"] != "__init_offsets", "unexpected initializer format")
        if section["name"] != "__mod_init_func":
            continue
        require(section["size"] % 8 == 0, "partial initializer")
        for site in range(section["va"], section["va"] + section["size"], 8):
            require(site in fixups and site not in sites, "unresolved or duplicate initializer")
            require(fixups[site][0] not in deferred, "storage constructor runs automatically")
            sites.add(site)
    require(sites, "missing XNU initializer sections")
    return len(sites)


def verify(kernel, fixups, probe):
    from kc_image import scan
    names = defaultdict(list)
    for pc, labels in kernel.symbols().items():
        for label in labels:
            names[label].append(pc)
    starts = sorted(kernel.function_starts())
    ends = dict(zip(starts, starts[1:]))

    def address(name):
        require(len(names[name]) == 1, "expected one definition of " + name)
        return names[name][0]

    def calls(name, sequence):
        start = address(name)
        require(start in ends, "missing function start " + name)
        edges = scan(kernel.read(start, ends[start] - start), start)[0]
        return [pc - start for pc in call_sites(edges, names, sequence)]

    for name in probe["driver_imports"]:
        address(name)
    # XnuPrelink relocates the kernel segments separately. Compare offsets in
    # the corresponding inner kernel segment, not native virtual addresses.
    segment, = [s for s in kernel.segments if s["name"] == "__DATA_CONST"]
    tables = {}
    for key, name in (("base", "__ZTV20IOBlockStorageDevice"), ("driver", "__ZTV17NativeVirtioBlock")):
        table = address(name)
        methods(table, fixups, names, probe[key], probe[key + "_attributes"])
        offset = table - segment["va"]
        require(0 <= offset <= segment["filesize"] - (16 + 190 * 8), "method table outside kernel __DATA_CONST")
        tables[key] = hex(offset)
    require(probe["driver"][86][0] == DRIVER_START, "unexpected block start slot")
    require(all(address(label) in ends for label in (*INITIALIZERS, READ)), "missing storage function")
    for label in ("_madrid_qemu_storage_phase", "_madrid_qemu_storage_error", "_native_virtio_ready",
                  "_native_virtio_sectors", "_native_virtio_mmio_physical", "_native_virtio_first_sector_sha256"):
        address(label)
    init_count = automatic(kernel, fixups, {address(label) for label in INITIALIZERS})
    vfs, hook = calls("_bsd_init", ("_vfsinit", START))
    require(hook == vfs + 4, "storage hook not directly after vfsinit")
    return dict(data_const_offsets=tables, methods_per_table=190, unique_import_names=len(probe["driver_imports"]),
                automatic_initializers=init_count, bsd_init_offsets=[vfs, hook],
                registration_offsets=calls(START, REGISTRATION),
                add_drivers_offset=calls(PUBLISH, ("__ZN11IOCatalogue10addDriversEP7OSArrayb",))[0],
                read_checkpoint_offset=calls(DRIVER_START, (READ,))[0])


def configuration(status):
    from qemu_storage.build import PAGES
    name = status["configuration"].removesuffix("_defconfig")
    require(name in PAGES and status["configuration"] == name + "_defconfig"
            and status["output"].endswith(f"/madrid/{PROFILE}/{name}"), "unexpected source kernel configuration")
    return name, PAGES[name]


def archive_build(archive, digest, page, evidence):
    require(archive["page"] == page, "archive and configuration page sizes differ")
    # Only the recorded first 4 KiB build predates the compile record digest.
    if page == 4096 and digest == evidence["storage_link"]["manifest"]:
        return {}
    record = archive.get("compile_record")
    require(isinstance(record, str) and re.fullmatch("[0-9a-f]{64}", record)
            and archive.get("attributes_sha256") == evidence["storage_contract"]["attributes_sha256"],
            "missing compile record or wrong archive method attributes")
    return dict(page=page, compile_record=record)


def audit(artifact, objects, collection=None):
    from kc_image import Image
    status_path = artifact / "status.json"
    status = json.loads(status_path.read_bytes())
    config, page = configuration(status)
    work = artifact / "madrid" / PROFILE / config
    source = work / "kernel/kernel.macho"
    manifest = work / "tree/build/madrid-qemu-storage/archive.json"
    board = tomllib.loads((DEVICE / "board.toml").read_text("utf8"))
    archives = board["kernel"]["archives"] + ["component:VirtioMmioBlock", "device:tools/qemu_storage/build.py --archive"]
    require(status["board"]["kernel"]["archives"] == archives and
            status["patch_order"][-1] == status["device"] + "/patches/xnu/madrid-qemu-storage.patch",
            "unexpected QEMU source configuration")
    archive = json.loads(manifest.read_bytes())
    evidence = json.loads((DEVICE / "evidence/kernel-runtime.json").read_bytes())
    reference = evidence["storage_import_check"]["source_comparison"]
    probe = json.loads(objects.read_bytes())
    require((compare_source(probe, evidence["storage_contract"]) | {"report_sha256": sha(objects)}) == reference,
            "wrong unlinked compiler report")
    require(archive["driver_imports"] == probe["driver_imports"] and archive["overrides"] == probe["overrides"]
            and archive["method_count"] == 190 and not archive["runtime_verified"]
            and set(archive["inputs"]) == {"IOBlockStorageDevice.late.o", "NativeVirtioBlock.late.o", "MadridQemuStorage.o"},
            "archive differs from the reference objects")
    meta = json.loads(source.with_suffix(".json").read_bytes())
    digest = sha(source)
    require(meta["mode"] == "native-only" and meta["prelink_skipped"] and not meta["boot_verified"]
            and meta["native_sha256"] == meta["candidate_sha256"] == digest
            and meta["candidate_bytes"] == source.stat().st_size, "unverified native input")
    require(meta["native"].startswith(status["output"] + "/tree/build/xnu/") and not meta["kernelcache_kexts_added"],
            "expected a standalone native build from the selected configuration")
    manifest_digest = sha(manifest)
    build = archive_build(archive, manifest_digest, page, evidence)
    native = Image(source.read_bytes())
    require(native.kind == 2 and native.data[8] == 2, "expected arm64e executable")
    result = dict(native=digest, native_bytes=source.stat().st_size, manifest=manifest_digest, archive=archive["archive"],
                  status=sha(status_path), patches=len(status["patch_order"]), objects=sha(objects),
                  linked=verify(native, native.fixups(), probe), runtime_verified=False, **build)
    if collection:
        from official_boot import inspect_kernel
        from kernel_platform import diagnostic_policy
        from platform_init import TRAPS
        plan = json.loads(collection.with_suffix(".json").read_bytes())
        diagnostic_policy(plan, {"com.apple.security.Image4": TRAPS["com.apple.security.Image4"]})
        require(plan["inputs"]["native_sha256"] == digest, "collection built from different native input")
        image, _ = inspect_kernel(collection, page, expected_traps=plan["stubbed"])
        inner = Image(image.data, image.entries["com.apple.kernel"][1])
        installed = verify(inner, image.fixups(), probe)
        require(installed == result["linked"], "storage link changed in collection")
        result["collection"] = sha(collection)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("upstream", "artifact", "objects", "out"):
        parser.add_argument("--" + key, required=True, type=Path)
    parser.add_argument("--collection", type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(args.upstream.resolve() / "kits/XnuPrelink"))
    report = audit(args.artifact, args.objects, args.collection)
    with args.out.open("x", encoding="utf8") as stream:
        print(json.dumps(report, indent=2), file=stream)
    print("Verified linked QEMU storage methods and static call sites. No runtime result.")

"""Cross-check two Linux builds, AArch64 release EFI and XNU artifacts with local inputs."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import tomllib

import build_drivers
import boot_extensions
import boot_collection
import darwin_loader
import fileset_budget
import hid_target
import hid_abi
import hid_link
import storage_target
from check_board import DEVICE, PROFILE, SOC, UPSTREAM
from relink import products_at
from stage_ramdisk import DRIVER, stage
from verify_prelink import LIBRARIES
from verify_efi import CASES, inspect, recorded_case, release_driver, snapshot_checks
from wiring import compile_tree, require

sys.path.insert(0, str(DEVICE))
sys.path.insert(0, str(UPSTREAM / "kits/XnuPrelink"))
from package import check

OS = tomllib.loads((DEVICE / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))
SPEC = OS["kernel"]["prelink"]


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def report(directory, name):
    return json.loads((directory / (name + ".json")).read_bytes())


def archive(directory, standalone):
    qsh = DEVICE.parent / "QcomQshSensors"
    _, ar = build_drivers.toolchain(qsh)
    _, sources = build_drivers.inputs(UPSTREAM, qsh)
    expected = {s.stem + ".o" for s in sources}
    expected.update({"NativeIOA2Core.o", "IOAudio2Bindings.o"} if standalone else {"MadridBoard.o"})
    name = "libMadridPortable.a" if standalone else "libMadrid.a"
    library = directory / name
    summary = report(directory, "objects")
    require(summary["triple"] == build_drivers.TRIPLE and summary["abi"] == build_drivers.ABI
            and summary["standalone"] is standalone and summary["sha256"] == digest(library), name)
    members = subprocess.check_output([ar, "t", library], text=True).splitlines()
    require(len(members) == len(expected) and set(members) == set(summary["objects"]) == expected,
            "extra, duplicate or missing archive members")
    board_objects = {}
    for obj in members:
        raw = subprocess.check_output([ar, "p", library, obj])
        require(build_drivers.check_object_data(obj, raw) == summary["objects"][obj], obj)
        if obj.startswith("Madrid"):
            board_objects[obj] = fileset_budget.object_usage(raw)
    return {"file": name, "arm64e_objects": len(members), "sha256": summary["sha256"],
            "madrid_sections": fileset_budget.object_totals(board_objects)}


def linux(x86, arm):
    require(not x86.samefile(arm), "two independent build directories required")
    for name in ("objects.json", "libMadridPortable.a", "madrid.dtb"):
        require((x86 / name).read_bytes() == (arm / name).read_bytes(), "Linux outputs disagree: " + name)
    with tempfile.TemporaryDirectory(prefix="madrid-check-") as tmp:
        dtb = Path(tmp) / "madrid.dtb"
        compile_tree(DEVICE / "dts/madrid.dts", SOC, dtb)
        require((x86 / dtb.name).read_bytes() == dtb.read_bytes(), "DTB differs from this device tree")
    return archive(x86, True)


def firmware(efi, dtb):
    result = report(efi, "uefi-test")
    require(result["machine"] == "QEMU virt" and result["xnu_executed"] is False and
            result["hardware_tested"] is False and result["boot_image_created"] is False, "guest scope")
    require(digest(dtb) == result["dtb_sha256"] and dtb.stat().st_size == result["dtb_bytes"],
            "guest and Linux DTB mismatch")
    require(result["fileset_test_only"] is True and result["fileset_bytes"] == result["guest_bytes"]+16384
            and result["fileset_sha256"] != result["guest_sha256"]
            and all(re.fullmatch("[0-9a-f]{64}", result[k]) for k in ("guest_sha256", "fileset_sha256")),
            "synthetic Mach-O controls")
    hashes = {}
    for name in ("UniXNU.efi", "DarwinBoot.efi"):
        hashes[name] = inspect((efi / name).read_bytes(), application=name == "UniXNU.efi")
        require(hashes[name] == result["efi_sha256"][name], "unexpected EFI binary")
    checks = [recorded_case(efi, case) for case in CASES]
    require(checks == result["cases"], "UEFI serial, screenshot or milestone mismatch")
    with tempfile.TemporaryDirectory() as tmp:
        handoff = stage(Path(tmp) / "driver")
    handoff["release"] = release_driver((efi / DRIVER).read_bytes(), checks)
    hashes[DRIVER] = handoff["release"]["sha256"]
    require(hashes[DRIVER] == result["efi_sha256"][DRIVER], "release DXE digest")
    require(handoff == result["ramdisk"], "UEFI RAM disk stage or reserved ranges mismatch")
    return {"efi_sha256": hashes, "dtb_sha256": digest(dtb), "ramdisk": handoff,
            "ufs": runpy.run_path(str(DEVICE / "tests/qemu/ufs.py"))["audit"](efi/"ufs"),
            "handoffs": snapshot_checks(checks, result["handoffs"]),
            "guest_checks": {case["mode"]: len(case["milestones"]) for case in checks}}


def verify_volume(data, size, kernel_hash, fileset):
    expected = "strict V57AP fileset" if fileset else "native kernel"
    require(data["scope"] == f"temporary {expected} transport test" and data["test_geometry"] is True
            and all(data[k] is False for k in ("boot_image_created", "hardware_tested", "runtime_qualified")),
            "volume scope")
    require(data["file_count"] == 4 and data["kernel_bytes"] == size and data["kernel_sha256"] == kernel_hash
            and data["trust_bytes"] == 95004 and [data["trust_cache_sha256"]] == OS["payload"]["trust_cache_sha256"],
            "volume inputs")
    require(data["command_bytes"] == check.command_size(" ".join(check.BOARD["payload"]["kernel_args"]))
            and data["command_limit"] == check.COMMAND_LIMIT, "command budget")
    darwin_loader.validate(data["loader"], data["adt_bytes"], data["trust_bytes"])
    require(data["root_volume_uuid"] == OS["root"]["os_volume_uuid"], "ADT root media UUID")
    security = data["security_inputs"]
    require(type(security["amfi_only_platform_code"]) is int and security["manifest_properties"] is True
            and type(security["kernel_ctrr_to_be_enabled"]) is int
            and security == {"amfi_only_platform_code": 1, "crypto_hash_method": "sha2-384", "kernel_ctrr_to_be_enabled": 0,
                             "osenvironment": "main", "manifest_properties": True}, "ADT security inputs")
    if fileset:
        require(data["loader"]["span"] == size, "fileset mapped size")
    encoded = data["encoded_bytes"]
    require(data["payload_bytes"] == 192 << 20 and data["uefi_chunks"] == 192 and data["adt_bytes"] > 0
            and 0 < encoded < data["payload_bytes"] and encoded % 8 == 0
            and data["encoded_padded_bytes"] == (encoded+4095) & ~4095, "compressed FAT dimensions")
    for key in ("adt_sha256", "fat_sha256", "encoded_sha256"):
        require(re.fullmatch("[0-9a-f]{64}", data[key]), "missing volume digest")
    wrapper = data["v4_transport"]
    require(wrapper["executable"] is False and wrapper["firmware_included"] is False
            and re.fullmatch("[0-9a-f]{64}", wrapper["dtb_sha256"])
            and 0 < wrapper["gzip_bytes"] <= data["payload_bytes"] and 40 <= wrapper["dtb_bytes"] <= 16 << 20
            and wrapper["padded_bytes"] == 4096 + ((wrapper["gzip_bytes"] + wrapper["dtb_bytes"] + 4095) & ~4095),
            "v4 transport report")
    check.budget(wrapper["padded_bytes"])
    # A consistency check on one test component. A real boot image has independent headers,
    # firmware, compression and alignment and must still pass package/check.py in its entirety.
    check.budget(data["encoded_padded_bytes"] + 4096)
    return data["encoded_padded_bytes"]


def mapping(data, native, reference, fileset):
    expected = {"kernelcache_sha256": SPEC["kernelcache_sha256"], "native_sha256": native,
                "entry": "com.apple.kernel"}
    require(data["inputs"] == expected and data["reference_sha256"] == reference
            and data["page_size"] == 16384 and data["mapping_complete"] is True
            and data["runtime_qualified"] is False and data["candidate_written"] is fileset
            and data["unresolved"] == 0 and data["per_component"] == {}, "strict binding")
    require(data["scope"] == (PROFILE if fileset else "framework ABI test")
            and data["roots"] == (SPEC["roots"] if fileset else LIBRARIES)
            and data["closure_count"] == (boot_extensions.CLOSURE if fileset else 9), "unexpected dependencies")
    if fileset:
        require(data["loadable"] is False and data["monitor_available"] is False
                and data["bytes"] > 0 and data["bytes"] % 16384 == 0
                and re.fullmatch("[0-9a-f]{64}", data["sha256"]), "fileset scope")
        boot_extensions.check_roots(data["roots"])
        require(data["collection"] == {"retained_kexts": boot_extensions.EXECUTABLES, "metadata_only": 7,
                                      "root_personalities": 27, "dependencies_without_matching": 8,
                                      "apple_image4_match": "defaults", "startup": boot_extensions.expected()},
                "fileset membership")


def kernels(directory, linked=None):
    from kc_image import Image
    development, release = products_at(directory)
    native, reference = digest(development), digest(release)
    donor, probe = report(directory, "donor"), report(directory, "signing")
    require(donor["device_class"] == "v57ap" and donor["build"] == "24A446"
            and donor["fileset_entries"] == 301 and donor["selected_roots"] == len(boot_extensions.ROOTS),
            "V57AP manifest")
    require(probe["name"] == "probe.dylib" and probe["pagesize"] == 16384
            and re.fullmatch("[0-9a-f]{40}", probe["cdhash"]), "signing probe")
    bindings = report(directory, "audio-verification")
    audio = report(directory, "ioaudio2")
    require(bindings["binding"] == audio["abi"] == build_drivers.ABI and bindings["verified_slots"] == 197
            and bindings["identical_to_compiled_input"] is True and audio["triple"] == build_drivers.TRIPLE
            and audio["component"] == "NativeIOA2Audio", "IOAudio2 verification")
    data = report(directory, "prelink")
    image = Image(development.read_bytes())
    layout = fileset_budget.validate(data["layout"], image)
    objects = {c.label: (directory / c.obj).read_bytes() for c in hid_target.CLIENTS}
    hid = {c.label: hid_target.audit(c, objects[c.label], image, report(directory, c.label))
           for c in hid_target.CLIENTS}
    require(report(directory, "digitizer")["headers"] == report(directory, "qsh-device")["headers"],
            "mixed IOHIDFamily headers")
    hid_abi.verify(data["hid_abi"], hid)
    proof = report(directory, "hid-link")
    require(proof == hid_link.proof(objects, data["sha256"], data["hid_abi"]), "HID link evidence")
    root = storage_target.audit(directory, image)
    storage = storage_target.link_report(root, data["storage_abi"], data["sha256"])
    require(report(directory, "storage-link") == storage, "storage link evidence")
    for name, result in (("prelink", data), ("frameworks", report(directory, "frameworks"))):
        mapping(result, native, reference, name == "prelink")
        if linked:
            require(result == report(linked, name), "independent relink mismatch")
    require((directory / "prelinked.sha256").read_text("ascii").split() == [data["sha256"], "kernel.macho"],
            "fileset manifest digest")
    if linked:
        candidate = linked / "kernel.macho"
        require(candidate.stat().st_size == data["bytes"] and digest(candidate) == data["sha256"],
                "private fileset mismatch")
        full = Image(candidate.read_bytes())
        require(fileset_budget.collection(full) == layout,
                "private fileset layout mismatch")
        require(hid_abi.inspect(full, objects)[0] == data["hid_abi"], "private HID provider mismatch")
        require(storage_target.inspect(full, root)[0] == data["storage_abi"], "private storage provider mismatch")
        kernel = Image(full.data, full.entries["com.apple.kernel"][1])
        rows = boot_collection.prelink(full, boot_collection.header(full, kernel))
        boot_collection.storage(rows)
        graph = boot_collection.dependencies(rows)
        require(graph == {k: boot_collection.SUMMARY[k] for k in graph}, "private extension dependency graph")
    verify_volume(report(directory, "volume"), development.stat().st_size, native, False)
    padded = verify_volume(report(directory, "fileset-volume"), data["bytes"], data["sha256"], True)
    return {"archive": archive(directory, False), "development": native, "release": reference,
            "fileset_loader": report(directory, "fileset-volume")["loader"],
            "v4_data_only": report(directory, "fileset-volume")["v4_transport"],
            "offline_fileset": data["sha256"], "fileset_bytes": data["bytes"],
            "collection": data["collection"], "layout": layout, "hid_clients": hid,
            "storage_abi": data["storage_abi"], "storage_link": storage,
            "hid_abi": data["hid_abi"], "hid_link": proof,
            "independent_relink_compared": linked is not None, "test_fat_padded_bytes": padded,
            "boot_limit": check.BOARD["bootimg"]["max_image_bytes"]}


def arguments(cli):
    for flag in ("x86", "arm", "efi", "xnu"):
        cli.add_argument("--" + flag, type=Path, required=True, help="Extracted artifact directory")
    cli.add_argument("--linked", type=Path, help="Private independent output of tools/relink.py")
    cli.add_argument("--standalone", type=Path, help="madrid-standalone from the same XNU build")
    cli.add_argument("--observation", type=Path, help="Source-only native.json and serial.log")


def inspect_outputs(args):
    summary = {"profile": PROFILE, "portable": linux(args.x86, args.arm),
               "firmware": firmware(args.efi, args.x86 / "madrid.dtb"),
               "kernels": kernels(args.xnu, args.linked), "boot_image_created": False,
               "hardware_tested": False, "runtime_qualified": False}
    summary["standalone"] = None
    observation = getattr(args, "observation", None)
    require(not observation or args.standalone, "observation requires the standalone image")
    for name in ("volume", "fileset-volume"):
        wrapper = report(args.xnu, name)["v4_transport"]
        require(wrapper["dtb_sha256"] == summary["firmware"]["dtb_sha256"]
                and wrapper["dtb_bytes"] == (args.x86 / "madrid.dtb").stat().st_size, "transport DTB")
    if args.standalone:
        from standalone import verified_input
        image, info = verified_input(args.standalone, args.xnu)
        summary["standalone"] = {k: info[k] for k in ("sha256", "thread_starts_bytes", "fileset_input_sha256")}
        if observation:
            import boot_observation
            summary["observation"] = boot_observation.audit_suite(observation, args.efi, image, info, args.xnu)
    return summary


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    arguments(cli)
    print(json.dumps(inspect_outputs(cli.parse_args()), indent=2))

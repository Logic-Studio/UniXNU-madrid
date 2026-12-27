"""Assemble a QEMU-only D93AP collection, retaining original security providers."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tomllib

from check_board import ROOT, PROFILE
from d93ap import AMFI, TRAP, identities, matched_initializer, verify
from extract import check
from stage5 import check_build, inputs, sha

APPLE_IMAGE4 = "com.apple.security.AppleImage4"
STORAGE_ROOTS = ("com.apple.filesystems.apfs", "com.apple.AppleFSCompression.AppleFSCompressionTypeZlib",
                 APPLE_IMAGE4)
IMAGE4 = "com.apple.security.Image4"
# Only the D93AP sites matched to the four J820AP upstream diagnostic sites.
D93AP = (0xfffffff00b11bf90, 0xfffffff00b11bfb0, 0xfffffff00b11bf24, 0xfffffff00b11beac)
J820AP = (0xfffffe000b2a1778, 0xfffffe000b2a1798, 0xfffffe000b2a170c, 0xfffffe000b2a1694)
IMAGE4_IMPORTS = {IMAGE4: {hex(addr): 1 for addr in D93AP}}


def image4_slots(image):
    """Read actual chained pointers. A provider registration says nothing about these calls."""
    from kc_image import Image
    module = Image(image.data, image.entries[IMAGE4][1])
    seg, = [s for s in module.segments if s["name"] == "__DATA_CONST"]
    check(seg["size"] == 0x3290, "unrecognized Image4 import section")
    fixups = image.fixups()
    slots = [fixups[seg["va"] + off] for off in range(0x3140, 0x3160, 8)]
    check(all(row[1:] == (1, 0, 0, 1) for row in slots), "changed Image4 pointer attributes")
    return tuple(row[0] for row in slots)


def storage_build(a, revision):
    from qemu_storage.policy import PIN
    folder = a.kernel
    check_build(folder, revision, ["archive.json", "storage-modules.txt"])
    archive = json.loads((folder / "archive.json").read_bytes())
    evidence = json.loads((ROOT / "evidence/d93-storage-abi.json").read_bytes())
    for path in (a.kernel, a.package):
        status = json.loads((path / "status.json").read_bytes())
        check(status["board"]["kernel"]["archives"][-2:] == [
            "component:VirtioMmioBlock", "device:tools/qemu_storage/build.py --archive"],
            "storage profile required")
    records = (folder / "storage-modules.txt").read_text().splitlines()
    check(len(records) == 3, "expected the storage components")
    for path in ("drivers/VirtioMmioBlock", "drivers/SoftwareAES", "kits/VerifiedRoot"):
        commit = subprocess.check_output(["git", "-C", a.upstream, "rev-parse", revision + ":" + path],
                                         text=True).strip()
        check(any(row.startswith(f" {commit} {path} ") for row in records), "unexpected " + path)
    check(archive["page"] == 16384 and archive["method_count"] == 190
          and archive["attributes_sha256"] == evidence["storage_contract"]["attributes_sha256"]
          and archive["overrides"] == evidence["storage_objects"]["overrides"]
          and archive["inputs"]["RootAnchor.o"] == PIN["policy"]["anchor_object"]
          and archive["verified_root"] == PIN["policy"], "unreviewed storage archive")
    return {"archive_sha256": archive["archive"], "metadata_sha256": sha(folder / "archive.json"),
            "policy_sha256": archive["verified_root"]["bundle"]}


def check_storage(image, report, sites):
    from qemu_storage.software_aes import verify_family
    from kc_image import Image
    check(set(STORAGE_ROOTS).issubset(report["closure"]) and
          report["stubbed"] == sites and sites in ({}, IMAGE4_IMPORTS),
          "missing storage dependencies or unexpected unbound imports")
    verify_family(image)
    kernel = Image(image.data, image.entries["com.apple.kernel"][1])
    symbols = {name: address for address, labels in kernel.symbols().items() for name in labels}
    names = symbols.keys()
    targets = image4_slots(image)
    if sites:
        check(targets == (symbols[TRAP],) * 4, "diagnostic sites and Image4 slots disagree")
    else:
        check(symbols.get(TRAP) not in targets and len(set(targets)) == 4,
              "unexpected Image4 diagnostic target in strict build")
    check({"_madrid_platform_rpc", "_madrid_qemu_storage_start", "_native_owner_root_checkpoint",
           "_native_owner_root_apple_autherr", "_native_owner_root_trust_enabled",
           "_native_aes_registered", "_native_virtio_verified_devices"} <= names, "missing storage symbols")



def validate_report(report, allowed):
    check(not report["missing"] and report["mapping_complete"], "incomplete fileset")
    check(report["page_size"] == 16384 and int(report["collection_slide"], 16) == 0,
          "unexpected collection layout")
    check({"com.apple.security.AppleImage4", "com.apple.security.Image4", AMFI}.issubset(report["closure"]),
          "expected both Image4 providers and AMFI")
    check(not report["runtime_qualified"] and not report["loadable"], "diagnostic only")
    check(report["stub_symbol"] in (None, TRAP), "unexpected diagnostic routine")
    for owner, counts in report["stubbed"].items():
        for target, count in counts.items():
            check(allowed.get(owner, {}).get(target) == count, "unreviewed reporting trap")


def check_reference(kernel, reference):
    folder = reference.parent
    check(reference.name == "mach.release.bcm2837.unstripped.noctf", "expected RELEASE-LTO reference")
    sums = {line[66:]: line[:64] for line in (folder / "SHA256SUMS").read_text().splitlines()}
    for name in ["device.txt", "upstream.txt", "modules.txt"]:
        check(sha(folder / name) == sums[name] == sha(kernel / name), "mixed reference inputs")
    check(sha(reference) == sums[reference.name], "wrong RELEASE file")
    # Different OS profiles can share all three revisions. Bind new references
    # to the actual native output and resolved configuration of their build.
    pair = "native-inputs.sha256"
    manifest = kernel / "SHA256SUMS"
    native = {line[66:]: line[:64] for line in manifest.read_text().splitlines()} if manifest.is_file() else {}
    if pair in sums or pair in native or (folder / pair).exists() or (kernel / pair).exists():
        check(pair in sums and pair in native and (folder / pair).is_file() and (kernel / pair).is_file(),
              "missing native and RELEASE pairing")
        check(sha(folder / pair) == sums[pair] == native[pair] == sha(kernel / pair),
              "mixed native and RELEASE builds")
        expected = [f"{sha(kernel / name)}  {name}" for name in ("kernel.macho", "kernel.json", "status.json")]
        check((kernel / pair).read_text().splitlines() == expected, "stale native and RELEASE pairing")


def assemble(a):
    revision = inputs(a)
    check_reference(a.kernel, a.reference)
    spec = tomllib.loads((ROOT / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))
    prelink = spec["kernel"]["prelink"]
    profile = a.upstream / "profiles/os/ipados-27.0.1-24A446/profile.toml"
    reference = tomllib.loads(profile.read_text("utf8"))["kernel"]["prelink"]
    check(sha(a.phone) == prelink["kernelcache_sha256"] and
          sha(a.tablet) == reference["kernelcache_sha256"], "expected D93AP and J820AP 24A446")
    # XnuPrelink discovers board identity fixtures relative to its own directory.
    kit = a.out / "XnuPrelink"
    shutil.copytree(a.upstream / "kits/XnuPrelink", kit,
                    ignore=shutil.ignore_patterns(".git", "__pycache__"))
    sys.path.insert(0, str(kit))
    from fileset_emit import Image, emit_images, write_candidate
    from fileset_match import match_images
    from d93_layout import d93_layout

    phone, tablet = Image(a.phone.read_bytes()), Image(a.tablet.read_bytes())
    native = Image((a.kernel / "kernel.macho").read_bytes())
    check(native.kind == 2 and native.fixups(), "chained native image needed")
    roots = [*prelink["roots"], AMFI]
    if a.storage:
        from qemu_storage.software_aes import verify_family
        check(image4_slots(phone) == D93AP and image4_slots(tablet) == J820AP,
              "different original Image4 slot identities")
        verify_family(phone)
        transport = storage_build(a, revision)
        check(set(STORAGE_ROOTS) <= set(reference["roots"]) and IMAGE4 not in reference["roots"],
              "review changed upstream 24A446 storage or Image4 roots")
        roots.extend(STORAGE_ROOTS)
    owner, value = reference["early_security_init"].split("=")
    check(owner == AMFI, "wrong AMFI initializer owner")
    init = matched_initializer(phone, tablet, int(value, 16), words=8, edges=16)
    allowed = identities(phone, tablet, kit, a.upstream, roots)
    options = dict(early_security_init=init, page_size=16384)

    def pair():
        pairs = match_images(phone.data, native.data, reference_data=a.reference.read_bytes())
        check(pairs["reference_sha256"] == sha(a.reference), "unmatched RELEASE input")
        return pairs

    mapping = pair()
    if a.storage:
        import apfs_imports
        with d93_layout():
            before = emit_images(phone.data, native.data, mapping, roots, **options)[1]
        (a.out / "before-storage.json").write_text(json.dumps(before, indent=2))
        targets = apfs_imports.extend(kit, phone, tablet, native, mapping, before)
        updated = pair()
        apfs_imports.check_scope(phone, before["closure"], mapping, updated, targets)
        mapping = updated
    (a.out / "mapping.json").write_text(json.dumps(mapping))
    with d93_layout():
        image, report = emit_images(phone.data, native.data, mapping, roots, **options)
        (a.out / "strict.json").write_text(json.dumps(report, indent=2))
        unresolved = report["missing"]
        if a.storage:
            check(unresolved in ({}, IMAGE4_IMPORTS), "unresolved storage imports")
            for key in ("inputs", "closure", "page_size", "reference_sha256", "early_security_init",
                        "personalities_dropped"):
                check(before[key] == report[key], "different second prelink " + key)
        if unresolved and a.report_unmapped:
            # Same non-returning panic reporter as the upstream 24A446 bring-up profile.
            # Reject every site outside the upstream policy and fail on any executed trap.
            image, report = emit_images(phone.data, native.data, mapping, roots, stub_symbol=TRAP, **options)
            check(report["stubbed"] == unresolved, "reporter does not match strict diagnostic")
    validate_report(report, allowed)
    candidate = Image(image)
    verify(candidate, init, int(report["collection_slide"], 16))
    if a.storage:
        check_storage(candidate, report, unresolved)
        report["qemu_storage"] = transport
        report["storage_imports"] = apfs_imports.verify_sites(candidate, phone, targets)
        report["storage_matching"] = apfs_imports.verify_matching(phone, candidate)
    report.update(upstream=revision, tablet_sha256=sha(a.tablet),
                  device=(a.kernel / "device.txt").read_text().strip())
    write_candidate(image, report, a.out / "kernel.macho", a.out / "kernel.json")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ["upstream", "kernel", "package", "phone", "tablet", "reference", "out"]:
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--report-unmapped", action="store_true",
                        help="accept only reviewed non-returning diagnostics on QEMU")
    parser.add_argument("--storage", action="store_true", help="require matching read-only QEMU storage build and APFS")
    a = parser.parse_args()
    a.out.mkdir(parents=True, exist_ok=False)
    assemble(a)


if __name__ == "__main__":
    main()

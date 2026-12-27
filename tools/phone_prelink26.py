"""Strict host comparison of D93AP 23F77 storage imports. Never writes a KC."""
import argparse
from contextlib import redirect_stdout
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib

from check_board import ROOT, CONFIG
from check_variants import selection
from collection import AMFI, STORAGE_ROOTS, check_reference
from extract import check
from stage5 import check_native, sha

PROFILE = "ios-26.5-23F77"
PEER = "ipados-26.5.2-23F84"


def git(path, *args):
    return subprocess.check_output(["git", "-C", path, *args], text=True).strip()


def deployment(data):
    check(len(data) >= 32, "short native header")
    magic, cpu, subtype, kind, count, size = struct.unpack_from("<6I", data)
    check((magic, cpu, subtype & 0xffffff, kind) == (0xfeedfacf, 0x100000c, 2, 2), "expected arm64e native image")
    offset, versions = 32, []
    check(offset + size <= len(data), "truncated Mach-O commands")
    for _ in range(count):
        check(offset + 8 <= 32 + size, "truncated Mach-O command")
        cmd, length = struct.unpack_from("<II", data, offset)
        check(length >= 8 and offset + length <= 32 + size, "bad Mach-O command")
        if cmd == 0x32:
            check(length >= 24, "truncated LC_BUILD_VERSION")
            versions.append(struct.unpack_from("<II", data, offset + 8))
        offset += length
    check(offset == 32 + size and versions == [(2, 26 << 16)], "expected one iOS 26.0 deployment")



def native_record(kernel):
    names = ("device.txt", "upstream.txt", "modules.txt", "kernel.macho", "kernel.json",
             "status.json", "native-inputs.sha256")
    manifest = (kernel / "SHA256SUMS").read_text().splitlines()
    for name in names:
        check([line for line in manifest if line[66:] == name] == [f"{sha(kernel / name)}  {name}"],
              "mismatched native input " + name)
    data = json.loads((kernel / "kernel.json").read_bytes())
    check(data["mode"] == "native-only" and data["format"] == "MH_EXECUTE" and data["prelink_skipped"]
          and data["boot_verified"] is False and data["kernelcache_kexts_added"] is False
          and data["candidate_bytes"] == (kernel / "kernel.macho").stat().st_size
          and data["native_sha256"] == data["candidate_sha256"] == sha(kernel / "kernel.macho"),
          "expected a native-only prelink input")


def inputs(args):
    profile = tomllib.loads((ROOT / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))
    peer = tomllib.loads((args.upstream / "profiles/os" / PEER / "profile.toml").read_text("utf8"))
    review = json.loads((ROOT / "evidence/23f77-imports.json").read_bytes())
    check(sha(args.phone) == review["phone"] == profile["kernel"]["prelink"]["kernelcache_sha256"]
          and sha(args.tablet) == review["peer"] == peer["kernel"]["prelink"]["kernelcache_sha256"],
          "expected D93AP 23F77 and J820AP 23F84")
    kernel = args.kernel
    reference = args.reference
    check((kernel / "native-inputs.sha256").is_file(), "new paired native inputs required")
    native_record(kernel)
    check_reference(kernel, reference)
    check_native(kernel / "kernel.macho")
    status = json.loads((kernel / "status.json").read_bytes())
    board = status["board"]
    check(selection(board, profile)["build"] == "23F77" and status["name"] == "madrid" and status["configured"]
          and status["configuration"] == CONFIG and board["os"] == profile["os"]
          and board["kernel"]["prelink"] == profile["kernel"]["prelink"]
          and board["components"]["include"] == ["ArmDTPlatform", "ArmCpu", "DarwinBoot", "XnuPrelink"],
          "expected the 23F77 component build")
    kit = args.upstream / "kits/XnuPrelink"
    revision = (kernel / "upstream.txt").read_text().strip()
    modules = [line.split()[:2] for line in (kernel / "modules.txt").read_text().splitlines()]
    submodule, = [rev for rev, name in modules if name == "kits/XnuPrelink"]
    check(git(args.upstream, "rev-parse", "HEAD") == revision and
          git(args.upstream, "rev-parse", "HEAD:kits/XnuPrelink") == git(kit, "rev-parse", "HEAD") == submodule
          and not git(kit, "status", "--porcelain", "--untracked-files=all"), "use the original matching XnuPrelink")
    roots = profile["kernel"]["prelink"]["roots"]
    storage = sorted(set(roots) | set(STORAGE_ROOTS) | {AMFI})
    check(len(roots) == 5 and len(storage) == 8 and all(not name.startswith("!") for name in storage),
          "unexpected root selection")
    info = dict(upstream=revision, prelink=submodule, source=(kernel / "device.txt").read_text().strip(),
                phone=review["phone"], comparison=review["peer"], profile=PROFILE, deployment="26.0",
                native=sha(kernel / "kernel.macho"), reference=sha(reference),
                pairing=sha(kernel / "native-inputs.sha256"), review=sha(ROOT / "evidence/23f77-imports.json"))
    return kit, {"profile": roots, "storage": storage}, review, info


def summarize(report):
    missing = report["missing"]
    check(not report["stubbed"] and report["stub_symbol"] is None and not report["early_security_init"]
          and report["page_size"] == 16384 and not report["runtime_qualified"] and not report["loadable"]
          and report["mapping_complete"] == (not missing), "unexpected prelink mode")
    owners = {k: dict(targets=len(v), uses=sum(v.values())) for k, v in missing.items()}
    return dict(owners=owners, targets=len(set().union(*(set(v) for v in missing.values()))),
                uses=sum(row["uses"] for row in owners.values()), closure=report["closure"],
                mapping_complete=report["mapping_complete"], matcher=report["matcher_signature"],
                generated_stubs=0, candidate_written=False, runtime_qualified=False)


def preserved(before, after):
    check(before["closure"] == after["closure"] and
          all(count <= before["missing"].get(owner, {}).get(address, 0)
              for owner, rows in after["missing"].items() for address, count in rows.items()),
          "closure changed or an import regressed")


def compare_maps(before, after, retained):
    lost, gained = [], []
    for group in ("functions", "data"):
        old, new = before[group], after[group]
        check(all(old[x]["native"] == new[x]["native"] for x in old.keys() & new.keys()),
              "existing mapping changed")
        for key in old.keys() - new.keys():
            check(int(key, 16) not in retained, "dropped a retained import")
            lost.append(old[key].get("name"))
        gained.append(len(new.keys() - old.keys()))
    return dict(added_functions=gained[0], added_data=gained[1], lost_outside_closure=sorted(lost))



def block_table(cache, mapping, contract):
    """Compare the original public storage method table. No address is reused across OS releases."""
    from kc_image import Image
    from storage_imports26 import STORAGE, extent, unique

    child = Image(cache.data, cache.entries[STORAGE][1])
    local = set(child.function_starts())
    seg, = [s for s in child.segments if s["name"] == "__DATA_CONST"]
    pointers = cache.fixups()
    lo, end = seg["va"], seg["va"] + seg["filesize"]
    found = []
    for start in pointers:
        if not lo <= start <= end - 190 * 8 or not extent(pointers, start, 190):
            continue
        entries = [pointers[start + i * 8] for i in range(190)]
        members = [i for i, row in enumerate(entries) if row[0] in local]
        if members != contract["local_slots"]:
            continue
        names = [None if row[0] in local else mapping["functions"][hex(row[0])]["name"] for row in entries]
        attributes = [row[1:] for row in entries]
        validated = verify_table(names, attributes, members, contract)
        found.append(dict(validated, offset=start - lo))
    return unique(found, "missing or ambiguous IOBlockStorageDevice table")


def verify_table(names, attributes, members, contract):
    def digest(items):
        return hashlib.sha256(json.dumps(items).encode()).hexdigest()
    pure = [i for i, name in enumerate(names) if name == "___cxa_pure_virtual"]
    check(len(names) == len(attributes) == 190 and len(pure) == len(members) == 14
          and members == contract["local_slots"] == [i for i, value in enumerate(names) if value is None]
          and pure == contract["pure_slots"] and digest(names) == contract["methods_sha256"]
          and digest(attributes) == contract["attributes_sha256"], "changed storage ABI")
    return dict(slots=len(names), local=len(members), pure=len(pure), inherited=len(names) - len(members) - len(pure),
                methods_sha256=digest(names), attributes_sha256=digest(attributes))


def run(args, directory):
    source, roots, review, result = inputs(args)
    kit = directory / "XnuPrelink"
    shutil.copytree(source, kit, ignore=shutil.ignore_patterns(".git", "__pycache__"))
    sys.path.insert(0, str(kit))
    import fileset_match
    from fileset_emit import dependency_closure, emit_images
    from kc_image import Image
    from d93_layout import d93_layout
    from storage_imports26 import reviewed
    check(Path(fileset_match.__file__).resolve().parent == kit, "not using the isolated kit")
    native = (args.kernel / "kernel.macho").read_bytes()
    reference = args.reference.read_bytes()
    for blob in (native, reference):
        deployment(blob)
    phone, tablet = args.phone.read_bytes(), args.tablet.read_bytes()
    cache = Image(phone)
    check(cache.kind == 12 and Image(native).fixups(), "expected a fileset and native chained fixups")

    def measure(mapping):
        check(mapping["reference_sha256"] == result["reference"], "wrong RELEASE map")
        reports = {}
        for tag, selection in roots.items():
            with d93_layout():
                image, row = emit_images(phone, native, mapping, selection, page_size=16384)
            del image
            check(set(row["closure"]) == dependency_closure(cache, selection), "dependency drift")
            reports[tag] = row
        return reports

    original = fileset_match.match_images(phone, native, reference_data=reference)
    before = measure(original)
    companion = fileset_match.match_images(tablet, native, reference_data=reference)
    fixture = json.loads((kit / "fixtures/fileset-23F84-symbols.json").read_bytes())
    extra = reviewed(phone, tablet, native, reference, review, fixture, original, companion, before["storage"])
    path = kit / "fixtures/fileset-23F77-madrid-storage-symbols.json"
    with path.open("x", encoding="utf8", newline="\n") as stream:
        stream.write(json.dumps(extra, indent=2, sort_keys=True) + "\n")
    revised = fileset_match.match_images(phone, native, reference_data=reference)
    after = measure(revised)
    for group in ("functions", "data"):
        for row in extra[group]:
            record = revised[group].get(row["original"], {})
            check(record.get("name") == row["native_symbol"] and record.get("how") == "reviewed",
                  "reviewed symbol was not used")
    for tag in roots:
        preserved(before[tag], after[tag])
    # Compare all original chained pointers owned by retained modules, not
    # only slots where a new name was proposed.
    retained = set()
    pointers = cache.fixups()
    for name in after["storage"]["closure"]:
        if name in cache.entries:
            child = Image(phone, cache.entries[name][1])
            spans = [(s["va"], s["va"] + s["filesize"]) for s in child.segments]
            retained.update(p[0] for at, p in pointers.items() if any(lo <= at < hi for lo, hi in spans))
    contract = json.loads((ROOT / "evidence/d93-storage-abi.json").read_bytes())["storage_contract"]
    result["block_table"] = block_table(cache, revised, contract)
    result.update(delta=compare_maps(original, revised, retained), fixture_sha256=sha(path),
                  reviewed={group: len(extra[group]) for group in ("functions", "data")},
                  roots=roots, page_size=16384, scope="host only")
    for label, reports in (("before", before), ("after", after)):
        result[label] = {name: summarize(record) for name, record in reports.items()}
    check(all(sha(path) == sha(source / path.name) for path in kit.glob("*.py")), "prelink script changed")
    check(sha(args.phone) == result["phone"] and sha(args.tablet) == result["comparison"] and
          sha(args.kernel / "kernel.macho") == result["native"] and sha(args.reference) == result["reference"],
          "unexpected input change")
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("upstream", "phone", "tablet", "kernel", "reference", "out"):
        cli.add_argument("--" + name, type=Path, required=True)
    args = cli.parse_args()
    check(not args.out.exists(), "report path already exists")
    with tempfile.TemporaryDirectory(prefix="madrid-23f77-") as tmp, redirect_stdout(sys.stderr):
        report = run(args, Path(tmp).resolve())
    with args.out.open("x", encoding="utf8", newline="\n") as stream:
        stream.write(json.dumps(report, sort_keys=True, indent=2) + "\n")
    for name in report["roots"]:
        print(name, report["before"][name]["uses"], "->", report["after"][name]["uses"])
    if not all(row["mapping_complete"] for row in report["after"].values()):
        sys.exit("Strict mapping incomplete. No kernel collection written.")


if __name__ == "__main__":
    main()

"""Run the unmodified XnuPrelink CLI on J820AP 23F84. Keep only a host summary."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from check_board import ROOT
from collection import check_reference
from extract import check
from phone_prelink26 import deployment, git, native_record
from stage5 import check_native, sha
import tablet_native


def scopes(spec):
    roots = spec["roots"]
    # Only share bundle names. No D93AP image, address, fixture or map is an input.
    prior = json.loads((ROOT / "evidence/23f77-prelink.json").read_bytes())
    storage = prior["roots"]["storage"]
    check(len(roots) == len(set(roots)) == 31 and len(storage) == len(set(storage)) == 8
          and set(storage) <= set(roots) and all(i and not i.startswith("!") for i in roots)
          and spec["tool"] == "kits/XnuPrelink/emit_prelink.py" and not spec.get("extra_args"),
          "unexpected J820AP root sets or prelink tool")
    return {"profile": roots, "storage": storage}


def inputs(args):
    upstream = args.upstream.resolve(strict=True)
    kernel = args.kernel
    native_record(kernel)
    check_reference(kernel, args.reference)
    check_native(kernel / "kernel.macho")
    deployment((kernel / "kernel.macho").read_bytes())
    state = json.loads((kernel / "status.json").read_bytes())
    profile = tablet_native.profile(upstream)
    tablet_native.verify_status(state, profile)
    spec = profile["kernel"]["prelink"]
    revision = (kernel / "upstream.txt").read_text().strip()
    kit = upstream / "kits/XnuPrelink"
    modules = [line.split()[:2] for line in (kernel / "modules.txt").read_text().splitlines()]
    link, = [rev for rev, name in modules if name == "kits/XnuPrelink"]
    check(git(upstream, "rev-parse", "HEAD") == revision
          and git(upstream, "rev-parse", "HEAD:kits/XnuPrelink") == git(kit, "rev-parse", "HEAD") == link
          and not git(kit, "status", "--porcelain", "--untracked-files=all")
          and not git(upstream, "status", "--porcelain", "--", "profiles/os/" + tablet_native.PROFILE),
          "expected the matching upstream OS profile and unchanged XnuPrelink")
    check(sha(args.tablet) == spec["kernelcache_sha256"], "expected the original J820AP 23F84 collection")
    info = dict(profile=tablet_native.PROFILE, source=(kernel / "device.txt").read_text().strip(),
                upstream=revision, prelink=link, tablet=spec["kernelcache_sha256"],
                native=sha(kernel / "kernel.macho"), reference=sha(args.reference),
                pairing=sha(kernel / "native-inputs.sha256"), page_size=16384, boot_verified=False)
    return upstream / spec["tool"], scopes(spec), spec, info


def summarize(report, result, written, expected, closure):
    check(report["format"] == "MH_FILESET" and report["inputs"] == expected["inputs"]
          and report["reference_sha256"] == expected["reference"] and report["page_size"] == 16384
          and report["early_security_init"] == expected["init"] and report["closure"] == sorted(closure)
          and not report["runtime_qualified"] and not report["loadable"] and not report["stubbed"]
          and report["stub_symbol"] is None and not report.get("allow_missing"), "wrong strict prelink inputs")
    # XnuPrelink reports a signed delta, but its missing keys are rebased uint64 addresses.
    delta = expected["base"] - expected["origin"]
    check(report["missing_address_space"] == "output collection"
          and report["collection_base"] == hex(expected["base"]) and report["collection_slide"] == hex(delta),
          "unexpected collection address space")
    missing = report["missing"]
    check(set(missing) <= set(closure) and all(row and all(type(n) is int and n > 0 for n in row.values())
                                              for row in missing.values()), "malformed prelink counts")
    complete = not missing
    check(report["mapping_complete"] is complete and report["candidate_written"] is complete
          and written is complete and result == (0 if complete else 1), "inconsistent strict prelink result")
    owners = {k: {"targets": len(row), "uses": sum(row.values())} for k, row in missing.items()}
    return dict(closure=sorted(closure), owners=owners, targets=len(set().union(*missing.values())),
                uses=sum(row["uses"] for row in owners.values()), mapping_complete=complete,
                matcher=report["matcher_signature"], generated_stubs=0, retained_image=False,
                missing_address_space=report["missing_address_space"], different_base=delta != 0)


def compare(args):
    cli, roots, spec, info = inputs(args)
    sys.path.insert(0, str(cli.parent))
    from fileset_emit import dependency_closure
    from kc_image import Image
    cache = Image(args.tablet.read_bytes())
    native = Image((args.kernel / "kernel.macho").read_bytes())
    check(cache.kind == 12 and native.fixups(), "fileset inputs required")
    owner, address = spec["early_security_init"].split("=")
    expected = dict(inputs={"entry": "com.apple.kernel", "kernelcache_sha256": info["tablet"],
                            "native_sha256": info["native"]}, reference=info["reference"],
                    init={owner: hex(int(address, 0))}, base=native.base, origin=cache.base)
    info.update(roots=roots, results={})
    with tempfile.TemporaryDirectory(prefix="madrid-23f84-") as tmp:
        folder = Path(tmp)
        shared = folder / "profile.map.json"
        for group, entries in roots.items():
            closure = dependency_closure(cache, entries)
            out = folder / (group + ".macho")
            command = [sys.executable, "-B", cli, "--kernel", args.kernel / "kernel.macho",
                       "--prelinked", args.tablet, "--fileset-reference", args.reference,
                       "--slide=" + spec["slide"], "--page-size", "16384",
                       "--early-security-init", spec["early_security_init"], "--output", out]
            if group == "storage":
                command += ["--fileset-map", shared]
            for name in entries:
                command += ["--root", name]
            process = subprocess.run(command, text=True, stdout=sys.stderr, stderr=subprocess.PIPE)
            record = out.with_suffix(".json")
            if process.returncode and (not record.is_file() or "Incomplete pairing:" not in process.stderr):
                sys.stderr.write(process.stderr)
                process.check_returncode()
            report = json.loads(record.read_bytes())
            summary = summarize(report, process.returncode, out.is_file(), expected, closure)
            if out.is_file():
                check(sha(out) == report["candidate_sha256"], "unexpected strict candidate")
            info["results"][group] = summary
            print(group, len(entries), len(closure), summary["targets"], summary["uses"], flush=True)
    check(info["results"]["profile"]["matcher"] == info["results"]["storage"]["matcher"], "matcher changed")
    return info


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("upstream", "kernel", "reference", "tablet", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    check(not args.out.exists(), "fresh report required")
    data = compare(args)
    with args.out.open("x", encoding="utf8", newline="\n") as output:
        output.write(json.dumps(data, indent=2, sort_keys=True) + "\n")
    if not all(row["mapping_complete"] for row in data["results"].values()):
        sys.exit("Strict J820AP mapping incomplete. No image retained.")


if __name__ == "__main__":
    main()

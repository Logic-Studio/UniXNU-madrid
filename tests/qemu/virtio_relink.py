"""Strictly relink the QEMU storage variant from a matched Madrid build and local V57AP inputs."""
import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import virtio_link
from check_board import DEVICE, UPSTREAM
from verify_outputs import SPEC, mapping, products_at, report
from wiring import require

AUXILIARY = ("libMadrid.a", "objects.json", "MadridDigitizer.o", "digitizer.json", "MadridQshDevice.o",
             "qsh-device.json", "MadridRootDevice.o", "root-device.json", "madrid.release.noctf")


def identity(xnu, extra):
    development, reference = products_at(xnu)
    m = report(xnu, "prelink")
    inputs = report(xnu, "kernels")
    mapping(m, inputs["development"]["sha256"], inputs["release"]["sha256"], True)
    require(m["sha256"] == report(xnu, "fileset-volume")["kernel_sha256"], "device collection mismatch")
    certificate = virtio_link.audit_link(extra/development.name, development)
    require(report(extra, "virtio") == certificate, "QEMU-only kernel does not match the Madrid build")
    return certificate, inputs["release"]


def verify(xnu, extra, linked):
    proof, reference = identity(xnu, extra)
    primary, frameworks, record = (report(linked, n) for n in ("prelink", "frameworks", "qemu-relink"))
    for data, fileset in ((primary, True), (frameworks, False)):
        mapping(data, proof["development"]["sha256"], reference["sha256"], fileset)
    require(record["kernel_sha256"] == primary["sha256"] and type(record["repeated"]) is bool and
            record["virtio"] == proof and record["reference"] == reference, "QEMU prelink mismatch")
    return primary


def root_object(parent, inputs):
    """Audit the uninstalled object against the device build before checking the LUN fileset."""
    proof, reference = identity(parent, inputs)
    require("root_object_sha256" in proof and reference["sha256"] ==
            sha256((inputs/"madrid.release.noctf").read_bytes()).hexdigest(), "wrong virtual LUN parent")
    # identity replays audit_link, including the independent ABI audit of this
    # exact object against the parent where the client is still out of line.
    for name in ("MadridRootDevice.o", "root-device.json"):
        require((parent/name).read_bytes() == (inputs/name).read_bytes(), "mixed root client " + name)
    raw = (inputs/"MadridRootDevice.o").read_bytes()
    require(sha256(raw).hexdigest() == proof["root_object_sha256"], "virtual LUN root object")
    overlay = (inputs/virtio_link.QEMU_ROOT).read_bytes()
    require(sha256(overlay).hexdigest() == proof["overlay_object_sha256"], "QEMU overlay client")
    return overlay


def link(xnu, extra, donor, destination, *, repeat=False):
    proof, reference = identity(xnu, extra)
    require(not destination.exists() and all(not destination.is_relative_to(path)
            for path in (xnu, extra, DEVICE, UPSTREAM)), "use a new private directory outside the repos")
    with donor.open("rb") as f:
        require(file_digest(f, "sha256").hexdigest() == SPEC["kernelcache_sha256"], "unexpected V57AP kernelcache")
    with tempfile.TemporaryDirectory(prefix="madrid-storage-") as tmp:
        folder = Path(tmp)
        inputs, check = folder/"inputs", folder/"check"
        inputs.mkdir()
        for name in AUXILIARY:
            shutil.copyfile(xnu/name, inputs/name)
        name = "madrid.development.macho"
        shutil.copyfile(extra/name, inputs/name)
        (inputs/"kernels.json").write_text(json.dumps(dict(development=proof["development"], release=reference)),
                                          encoding="utf8")
        options = []
        if "root_object_sha256" in proof:
            shutil.copyfile(extra/"virtio.json", inputs/"virtio.json")
            shutil.copyfile(extra/virtio_link.QEMU_ROOT, inputs/virtio_link.QEMU_ROOT)
            options = ["--qemu-lun-parent", xnu]
        outputs = (destination, check) if repeat else (destination,)
        for out in outputs:
            subprocess.run([sys.executable, DEVICE/"tools/relink.py", donor, inputs, out, "--upstream", UPSTREAM, *options],
                           check=True)
        if repeat:
            for key in ("prelink", "frameworks"):
                require(report(check, key) == report(destination, key), "variant binding changed between runs")
        candidate = report(destination, "prelink")["sha256"]
        for folder in outputs:
            require(sha256((folder/"kernel.macho").read_bytes()).hexdigest() == candidate, "variant image changed")
    (destination/"qemu-relink.json").write_text(json.dumps(dict(virtio=proof, reference=reference,
        kernel_sha256=candidate, repeated=repeat), indent=2)+"\n", encoding="utf8")
    verify(xnu, extra, destination)
    print("QEMU-only storage relink", candidate)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("bundle", "virtio-kernel", "kernelcache", "output"):
        parser.add_argument("--"+key, type=Path, required=True)
    parser.add_argument("--repeat", action="store_true", help="rebuild once more to compare reproducibility")
    args = parser.parse_args()
    link((args.bundle/"xnu").resolve(strict=True), args.virtio_kernel.resolve(strict=True),
         args.kernelcache.resolve(strict=True), args.output.resolve(), repeat=args.repeat)

"""Perform a private MH_OBJECT link with Apple's ld-classic. No executable is emitted."""
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tempfile

import build_drivers
import hid_abi
import hid_target
from wiring import require


def imports_for(objects):
    pairs = [hid_target.symbols(c, objects[c.label]) for c in hid_target.CLIENTS]
    (left, first), (right, second) = pairs
    require(not left & right and not (left | right) & (first | second), "unexpected cross-client definition")
    return first | second


def proof(objects, collection_hash, abi):
    names = imports_for(objects)
    require(len(names) > abi["distinct_imports"] and all(re.fullmatch(r"_[a-zA-Z_0-9]+", n) for n in names),
            "unexpected HID link symbols")
    return dict(target=build_drivers.TRIPLE, linker="ld-classic -r", output="MH_OBJECT",
                fileset_sha256=collection_hash, map_sha256=abi["map_sha256"],
                objects={label: sha256(raw).hexdigest() for label, raw in objects.items()},
                names_sha256=sha256("\n".join(sorted(names)).encode("ascii")).hexdigest(),
                distinct_imports=len(names), provider=abi["distinct_imports"],
                kernel=len(names)-abi["distinct_imports"], undefined=0, installed=False,
                runtime_qualified=False, hardware_tested=False)


def verify_merged(raw, targets):
    # A relocatable link preserves imports as named, absolute definitions.
    # Require every exact value. No extra zero-valued placeholders or shims.
    records = hid_target.external_records(hid_target.DIGITIZER, raw)
    require(not any(kind == 0 for _, kind, _, _ in records.values()), "undefined HID symbol after link")
    absolute = [(n, value) for n, kind, _, value in records.values() if kind == 2]
    require(len(absolute) == len(targets) and dict(absolute) == targets, "HID provider symbol value")
    defined = {n for n, kind, _, _ in records.values() if kind == 14}
    for client in hid_target.CLIENTS:
        require(client.entries | {client.vtable} <= defined, "HID client entry removed by linker")


def link(candidate, objects, abi, provider):
    """Resolve imports only in an ephemeral link input, never in a deployable kernel."""
    from kc_image import Image
    evidence = proof(objects, sha256(candidate.data).hexdigest(), abi)
    native = hid_abi.kernel_names(Image(candidate.data, candidate.entries["com.apple.kernel"][1]))
    names = imports_for(objects)
    require(names - native.keys() == provider.keys() and len(provider) == abi["distinct_imports"],
            "HID import partition")
    targets = {n: native[n] if n in native else provider[n] for n in names}
    require(all(targets.values()), "empty HID symbol")
    linker = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--find", "ld-classic"], text=True).strip()
    with tempfile.TemporaryDirectory() as scratch:
        folder = Path(scratch)
        files = []
        for client in hid_target.CLIENTS:
            path = folder / client.obj
            path.write_bytes(objects[client.label])
            files.append(path)
        declarations = folder / "providers.s"
        declarations.write_text("".join(f".globl {n}\n.set {n}, {value:#x}\n"
                                        for n, value in sorted(targets.items())), encoding="ascii")
        symbols, result = folder / "providers.o", folder / "clients.o"
        subprocess.run(["xcrun", "--sdk", "iphoneos", "clang", "-target", build_drivers.TRIPLE,
                        "-c", declarations, "-o", symbols], check=True)
        subprocess.run([linker, "-r", "-arch", "arm64e", "-platform_version", "ios", "27.0", "27.0",
                        *files, symbols, "-o", result], check=True)
        verify_merged(result.read_bytes(), targets)
    return evidence


def write(directory, candidate, objects, abi, provider):
    output = directory / "hid-link.json"
    output.unlink(missing_ok=True)
    record = link(candidate, objects, abi, provider)
    output.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf8")

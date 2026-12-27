"""Stage unmodified XnuPrelink sources and verified V57AP platform ABI identities."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
import tomllib

from check_board import DEVICE, PROFILE, UPSTREAM
from wiring import require
import platform_rpc

TOOL_PIN = "d4ab8036538ff00e29e1ba99d7ee65d4cdd72f3cece4dce46d2b52ae67be9891"
WATCHDOG = 0xfffffe00070446b8
RESET_TIME = 0xfffffe000ad56f44
WATCHDOG_NAME = "_PE_arm_debug_panic_hook"
RESET_NAME = "_ml_set_reset_time"
WINDOW_PIN = "c1e33d32ab2eca42b046a7c1d80b337a4bafc96ffa6e23565b29553c157c4e2d"
RESET_PIN = "e4b9650433dc76362f97e7a4f742b785d7f1034f1f542f33cd28987d9f5d42db"


def sources(root):
    """Pin every script and reviewed fixture. Ignore only host git line endings."""
    kit = root / "kits/XnuPrelink"
    files = sorted(kit.glob("*.py")) + sorted((kit / "fixtures").glob("fileset-*-symbols.json"))
    checksum, payload = sha256(), {}
    for file in files:
        content = file.read_bytes().replace(b"\r\n", b"\n")
        checksum.update(file.name.encode() + b"\0" + content)
        payload[file.relative_to(kit)] = content
    require(checksum.hexdigest() == TOOL_PIN, "expected UniXNU/XnuPrelink 0ac4483 sources and fixtures")
    return payload


def unique(symbols, name):
    targets = [address for address, labels in symbols.items() if name in labels]
    require(len(targets) == 1, "missing or ambiguous " + name)
    return targets[0]


def check_watchdog(data, release, native):
    # The two XNU variants declare the same object. It is const only for RELEASE.
    window = data.read(WATCHDOG - 64, 136)
    require(sha256(window).hexdigest() == WINDOW_PIN and data.data.count(window) == 1
            and release.data.count(window) == 1, "watchdog data context")
    for image, section in ((release, "__const"), (native, "__data")):
        symbols = image.symbols()
        addr = unique(symbols, WATCHDOG_NAME)
        require(image.section(addr)["name"] == section, "debug hook storage")
        if image is release:
            require(release.read(addr - 64, 136) == window and image.read(addr, 8) == bytes(8),
                    "watchdog symbol offset")
        else:
            # hwtrace.c initializes DEVELOPMENT to its own handler through a chained fixup.
            pointer = image.fixups().get(addr)
            require(pointer and pointer[0] == unique(symbols, "_PE_arm_panic_hook"),
                    "development watchdog handler")


def check_reset(data, release, native):
    from kc_image import scan
    starts = data.function_starts()
    code = data.read(RESET_TIME, 16)
    require(RESET_TIME in starts and starts[starts.index(RESET_TIME) + 1] == RESET_TIME + 16
            and sha256(code).hexdigest() == RESET_PIN, "reset-time function")
    calls, refs, _ = scan(code, RESET_TIME)
    require(not calls and len(refs) == 1 and refs[0][2] == "ldst"
            and data.read(refs[0][1], 8) == b"\xff" * 8, "wake_conttime initializer")
    for image in (native, release):
        labels = image.symbols()
        addr = unique(labels, RESET_NAME)
        require(addr in image.function_starts() and image.section(addr)["name"] == "__text" and
                unique(labels, "_ml_get_abstime_offset") < addr < unique(labels, "_ml_set_max_cpus"),
                "clock routine export and order")


def reviewed(cache, products):
    spec = tomllib.loads((DEVICE / "os-profiles" / PROFILE / "profile.toml").read_text("utf8"))["kernel"]["prelink"]
    digest = sha256(cache).hexdigest()
    require(digest == spec["kernelcache_sha256"], "V57AP donor")
    from kc_image import Image
    collection = Image(cache)
    original = Image(cache, collection.entries["com.apple.kernel"][1])
    native = Image((products / "madrid.development.macho").read_bytes())
    release = Image((products / "madrid.release.noctf").read_bytes())
    fixups = collection.fixups()
    for client, site, section, target in (
            ("AppleARMWatchdogTimer", 0xfffffe0007f7bfb0, "__got", WATCHDOG),
            ("ApplePMGR", 0xfffffe0008145b50, "__auth_got", RESET_TIME)):
        module = Image(cache, collection.entries["com.apple.driver." + client][1])
        require(module.section(site)["name"] == section and fixups[site][0] == target, client + " import")
    check_watchdog(original, release, native)
    check_reset(original, release, native)
    platform = Image(cache, collection.entries["com.apple.driver.AppleARMPlatform"][1])
    require(platform.section(platform_rpc.IMPORT)["name"] == "__auth_got" and
            fixups[platform_rpc.IMPORT][0] == platform_rpc.V57, "AppleARMPlatform import")
    platform_rpc.original(original)
    platform_rpc.storage(collection, original)
    v2 = platform_rpc.checked_v2(collection, original)
    for image in (native, release):
        platform_rpc.named(image)
        symbols, starts = image.symbols(), set(image.function_starts())
        for symbol in (platform_rpc.STORAGE, *platform_rpc.V2_REQUIRED):
            require(unique(symbols, symbol) in starts, "native Image4 API " + symbol)
    return {
        "inputs": {"kernelcache_sha256": digest, "entry": "com.apple.kernel"},
        "functions": [{
            "original": hex(RESET_TIME), "original_size": 16, "original_sha256": RESET_PIN,
            "native_symbol": RESET_NAME,
            "evidence": "ApplePMGR imports the single-argument wake-time setter. The donor stores x0 to a "
                        "UINT64_MAX-initialized global between the time-offset and max-CPU routines. "
                        "osfmk/arm/machine_routines.h names ApplePMGR as its caller. The definition in "
                        "machine_routines_common.c uses wake_conttime on continuous-clock targets and specifies "
                        "no action otherwise. Both Madrid kernels export the original XNU API."
        }, {
            "original": hex(platform_rpc.V57), "original_size": 480,
            "original_sha256": platform_rpc.DIGEST, "native_symbol": platform_rpc.SYMBOL,
            "evidence": "AppleARMPlatform imports IOService::CallPlatformFunction. The named 26C5035r "
                        "wrapper matches all 120 V57AP instructions after normalizing only address operands. "
                        "The IORPC ID, request lengths, OSMetaClassBase::Invoke and OSDictionary reply agree. "
                        "Both native builds export the matching IIG method. See evidence/platform-function.json."
        }, {
            "original": hex(platform_rpc.STORAGE_ADDR), "original_size": 16,
            "original_sha256": platform_rpc.STORAGE_PIN, "native_symbol": platform_rpc.STORAGE,
            "evidence": "AppleImage4 imports kernel_image4_storage_data. The complete 16-byte function "
                        "is identical to the named function in the 26C5035r kernel. Both new kernels "
                        "export the Apple API declared in bsd/sys/code_signing.h and implemented by "
                        "bsd/kern/kern_codesigning.c. No change to the native implementation."
        }, *v2],
        "data": [{
            "original": hex(WATCHDOG), "native_symbol": WATCHDOG_NAME,
            "evidence": "AppleARMWatchdogTimer GOT points at the null hook within a unique 136-byte "
                        "constant-data window. The same offset within the only matching RELEASE window "
                        "has the IOKit.arm64 export PE_arm_debug_panic_hook. pexpert/pexpert/pexpert.h "
                        "declares it writable for DEVELOPMENT and const for RELEASE. The development "
                        "fixup names PE_arm_panic_hook as required by hwtrace.c."
        }]
    }


def stage(upstream, cache, products, destination):
    payload = sources(upstream)
    sys.path.insert(0, str(upstream / "kits/XnuPrelink"))
    record = reviewed(cache.read_bytes(), products)
    fixture = Path("fixtures/fileset-madrid-24A446-symbols.json")
    payload[fixture] = (json.dumps(record, indent=2) + "\n").encode()
    target = destination / "kits/XnuPrelink"
    require(target.resolve() != (upstream / "kits/XnuPrelink").resolve(), "private staging tree required")
    existing = {f.relative_to(target) for f in target.rglob("*") if f.is_file() and "__pycache__" not in f.parts}
    require(existing <= payload.keys(), "unexpected inputs in staging directory")
    for name, blob in payload.items():
        outfile = target / name
        require(outfile.resolve().is_relative_to(target.resolve()), "staging path")
        outfile.parent.mkdir(parents=True, exist_ok=True)
        if not outfile.exists():
            with outfile.open("xb") as stream:
                stream.write(blob)
        require(outfile.read_bytes() == blob, "stale staging file " + str(name))
    print("Verified eight V57AP imports against the donor and both XNU builds. No signing monitor.")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("kernelcache", type=Path)
    cli.add_argument("products", type=Path)
    cli.add_argument("stage", type=Path, help="dedicated build directory outside the source submodule")
    cli.add_argument("--upstream", type=Path, default=UPSTREAM)
    args = cli.parse_args()
    stage(args.upstream, args.kernelcache, args.products, args.stage)

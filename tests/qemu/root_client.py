"""Build the EL1 Madrid root-client test against the pinned XNU digest sources."""
from io import BytesIO
from pathlib import Path
import subprocess
import tarfile
import tomllib

from check_board import DEVICE
from wiring import require

SOURCES = ("ccsha256_di", "ccsha256_initial_state", "ccsha256_K", "ccsha256_ltc_compress",
           "ccsha256_ltc_di", "ccdigest_init", "ccdigest_update", "ccdigest_final_64be", "cc_clear", "cc_dit")
REVISION = tomllib.loads((DEVICE/"unixnu.lock").read_text("utf8"))["source"]["xnu"]["commit"]


def build(work, repo):
    # Do not consume untracked headers or local modifications to XNU.
    data = subprocess.check_output(["git", "-C", repo, "archive", "--format=tar", REVISION, "--",
                                    "osfmk/corecrypto", "EXTERNAL_HEADERS/corecrypto"])
    tree = work/"crypto"
    with tarfile.open(fileobj=BytesIO(data)) as archive:
        for item in archive:
            if not item.isfile() or not item.name.endswith((".h", ".c")):
                continue
            out = tree/item.name
            require(item.name.startswith(("osfmk/corecrypto/", "EXTERNAL_HEADERS/corecrypto/"))
                    and out.resolve().is_relative_to(tree.resolve()), "unexpected digest source")
            out.parent.mkdir(exist_ok=True, parents=True)
            with out.open("xb") as dst:
                dst.write(archive.extractfile(item).read())
    compat = work/"compat"
    compat.mkdir()
    # The guest supplies memcpy and memset. Keep assertions enabled.
    for name, source in {
        "assert.h": "#define assert(cond) do { if (!(cond)) __builtin_trap(); } while (0)\n",
        "stdio.h": "",
        "stdlib.h": "#include <stddef.h>\nvoid abort(void) __attribute__((noreturn));\n",
        "string.h": ("#include <stddef.h>\nvoid *memcpy(void *,const void *,size_t);\n"
                     "void *memset(void *,int,size_t);\nint memcmp(const void *,const void *,size_t);\n"
                     "void *memmove(void *,const void *,size_t);\n"),
    }.items():
        (compat/name).write_text(source, encoding="ascii")
    d = tree/"osfmk/corecrypto"
    inputs = [d/(n+".c") for n in SOURCES]+[Path(__file__).with_name("root_digest.c").resolve()]
    subprocess.run(["clang", "--target=aarch64-none-elf", "-mcpu=cortex-a710", "-Oz", "-ffreestanding",
                    "-fno-stack-protector", "-mstrict-align", "-mgeneral-regs-only", "-std=gnu11", "-DCC_USE_ASM=0",
                    "-I", tree/"EXTERNAL_HEADERS", "-I", d, "-I", compat, "-c", *inputs], cwd=work, check=True)
    for h in ("IOService.h", "IOLib.h", "IOLocks.h", "IOKitKeys.h", "storage/IOBlockStorageDevice.h"):
        file = work/"IOKit"/h
        file.parent.mkdir(exist_ok=True, parents=True)
        file.touch()
    return [work/(f.stem+".o") for f in inputs]

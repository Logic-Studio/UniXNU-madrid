"""Exercise the same partition parser as the Madrid guest, without running a VM."""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from window_pins import generate


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--zig", type=Path)
    args = cli.parse_args()
    compiler = [str(args.zig.resolve()), "c++", "-nostdinc++", "-nostdlib++"] if args.zig else ["c++"]
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        exe = out / ("layout.exe" if sys.platform == "win32" else "layout")
        head = generate(out)
        data = out / "headers.bin"
        size = struct.unpack_from("<Q", head, 16)[0]
        with data.open("wb") as stream:
            def emit(h, accept=False, capacity=size):
                stream.write(struct.pack("<BQ", int(accept), capacity))
                stream.write(h)
                stream.write(hashlib.sha256(h).digest() + hashlib.sha256(h[:4064]).digest())

            emit(head, True)
            emit(head, capacity=size - 4096)
            emit(head, capacity=size + 4096)
            for offset in (0, 8, 12, 16, 280, 4063, 4064, 4095, *(
                    24 + row * 128 + col for row in (0, 1)
                    for col in (0, 31, 32, 39, 40, 47, 48, 52, 56, 87, 88, 127))):
                bad = head.copy()
                bad[offset] ^= 1
                if offset < 4064:
                    bad[4064:] = hashlib.sha256(bad[:4064]).digest()
                emit(bad)
            for value in (0, 1 << 20, size, (1 << 64) - 4096):
                bad = head.copy()
                struct.pack_into("<Q", bad, 184, value)
                bad[4064:] = hashlib.sha256(bad[:4064]).digest()
                emit(bad)
            bad = head.copy()
            bad[152:184] = head[24:56]
            bad[4064:] = hashlib.sha256(bad[:4064]).digest()
            emit(bad)
        subprocess.run([*compiler, "-std=c++17", "-fno-exceptions", "-fno-rtti", "-Wall", "-Wextra",
                        "-Werror", "-O2", "-I", out, HERE / "test_root_layout.cpp", "-o", exe], cwd=out, check=True)
        subprocess.run([exe, data], cwd=out, check=True)
        clock = exe.with_name("pl031" + exe.suffix)
        subprocess.run([*compiler, "-std=c++17", "-fno-exceptions", "-fno-rtti", "-Wall", "-Wextra",
                        "-Werror", "-O2", HERE / "test_pl031.cpp", "-o", clock], cwd=out, check=True)
        subprocess.run([clock], cwd=out, check=True)
        print("Checked PL031 identification, offsets and unsigned time")


if __name__ == "__main__":
    main()

"""Compile the exact patch body against a host DriverKit wire fixture."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zig", type=Path, help="zig executable for Windows hosts")
    args = parser.parse_args()
    compiler = [str(args.zig.resolve()), "c++", "-nostdinc++", "-nostdlib++"] if args.zig else ["c++"]
    source = root / "tools/platform_rpc.cpp"
    diff = (root / "patches/xnu/d93-platform-rpc.patch").read_text("utf8")
    client = "".join(line[1:] for line in diff.splitlines(keepends=True)
                     if line.startswith("+") and not line.startswith("+++"))
    with tempfile.TemporaryDirectory() as base:
        folder = Path(base)
        (folder / "rpc-client.inc").write_text(client, encoding="utf8")
        binary = folder / ("rpc_test.exe" if sys.platform == "win32" else "rpc_test")
        subprocess.run([*compiler, "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-fno-exceptions", "-fno-rtti", "-I", folder, source, "-o", binary],
                       cwd=folder, check=True)
        subprocess.run([binary], cwd=folder, check=True)
    print("Passed client dispatch, dictionary ownership, error propagation and malformed replies")


if __name__ == "__main__":
    main()

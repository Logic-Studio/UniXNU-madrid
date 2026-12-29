"""Interactive SDL dual-panel test for the combined Madrid GPU and input ELF.

The QEMU windows own their input. Only event counts are recorded in live mode.
--smoke forces dummy video and sends known QMP events instead of using a desktop.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import input_virtio as guest
from qmp import Monitor, require


class Console:
    """Consume complete guest lines from an in-memory serial ring, without logging key codes."""

    def __init__(self, monitor):
        self.monitor = monitor
        self.pending = ""
        self.counts = {"DSI1": 0, "DSI2": 0, "KEY": 0}

    def poll(self):
        raw = self.monitor.command("ringbuf-read", device="uart", size=65536)
        lines = (self.pending+raw).split("\n")
        self.pending = lines.pop()
        require(len(self.pending) < 130, "invalid guest serial frame")
        for line in lines:
            if line == guest.READY:
                continue
            kind = line.partition(" ")[0]
            require(kind in self.counts, "input guest rejected an event or failed to initialize")
            self.counts[kind] += 1
        return lines

    def expect(self, expected):
        deadline = time.monotonic()+10
        while time.monotonic() < deadline:
            lines = self.poll()
            if lines:
                require(lines == [expected], "unexpected SDL guest response")
                return
            time.sleep(.01)
        raise RuntimeError("SDL input guest timed out")


def smoke(monitor, console, output):
    # Auxiliary buttons and scrolling must not latch a touch or halt the guest.
    for head in (0, 1):
        for button in ("right", "wheel-up"):
            events = [dict(type="btn", data=dict(button=button, down=down)) for down in (True, False)]
            monitor.command("input-send-event", device="madridgpu", head=head, events=events)
    for args, line in guest.sequence():
        monitor.command("input-send-event", **args)
        console.expect(line)
    for head, (width, height) in enumerate(guest.PANELS):
        name = f"panel-{head+1}.ppm"
        monitor.command("screendump", device="madridgpu", head=head, filename=name)
        magic, size, maximum, pixels = (output/name).read_bytes().split(b"\n", 3)
        require(magic == b"P6" and size == f"{width} {height}".encode() and maximum == b"255" and
                len(pixels) == 3*width*height, "incorrect SDL screen size")
        for connector, x, y in guest.points():
            if connector == head+1:
                i = 3*(y*width+x)
                require(pixels[i:i+3] == bytes.fromhex("ff3864"), "missing touch dot")


def live(vm, console):
    print("Madrid 双屏触控诊断。请在两个 QEMU 窗口内按住鼠标左键拖动，红点会跟随指针。")
    print("可调整窗口大小，在任一窗口按键测试。关闭窗口退出。只记录事件数量。")
    while vm.poll() is None:
        try:
            if console.poll():
                print("\r主屏 {DSI1}   副屏 {DSI2}   键盘 {KEY}  ".format(**console.counts), end="", flush=True)
        except (BrokenPipeError, RuntimeError) as exc:
            # Closing a window can close the QMP pipe during a read.
            if not isinstance(exc, BrokenPipeError) and "QMP closed" not in str(exc):
                raise
            break
        time.sleep(.04)
    print()


def run(output, qemu, elf, *, dummy):
    cmd = guest.machine(qemu, elf) + [
        "-name", "Madrid - dual touch", "-display", "sdl,gl=off,show-cursor=on,window-close=on",
        "-chardev", "ringbuf,id=uart,size=65536", "-serial", "chardev:uart"]
    env = os.environ.copy()
    if dummy:
        env.update(SDL_VIDEODRIVER="dummy", SDL_RENDER_DRIVER="software", SDL_AUDIODRIVER="dummy")
    with subprocess.Popen(cmd, cwd=output, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as vm:
        try:
            monitor = Monitor(vm)
            console = Console(monitor)
            monitor.command("cont")
            console.expect(guest.READY)
            gpu = monitor.command("x-query-virtio-status", path="/machine/peripheral/madridgpu")
            require(gpu["started"] and not gpu["broken"], "use the combined scanout and input ELF")
            if dummy:
                smoke(monitor, console, output)
                monitor.command("quit")
            else:
                live(vm, console)
            require(vm.wait(timeout=5) == 0, "SDL backend stopped abnormally")
        finally:
            if vm.poll() is None:
                vm.kill()
    return dict(events=console.counts, sdl_dummy=dummy, hardware_tested=False,
                xnu_executed=False, boot_passed=False, elf_sha256=sha256(elf.read_bytes()).hexdigest())


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--qemu", default="qemu-system-aarch64")
    cli.add_argument("--elf", type=Path, required=True, help="Combined scanout and input ELF")
    cli.add_argument("--output", type=Path, required=True, help="New report directory")
    cli.add_argument("--smoke", action="store_true", help="Use dummy SDL video, test both screens, then quit")
    args = cli.parse_args()
    qemu = shutil.which(args.qemu)
    require(qemu and args.elf.is_file(), "need QEMU and the combined scanout and input ELF")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = run(output, Path(qemu).resolve(), args.elf.resolve(), dummy=args.smoke)
    result["qemu"] = subprocess.check_output([qemu, "--version"], text=True).splitlines()[0]
    (output/"live.json").write_text(json.dumps(result, indent=2, sort_keys=True)+"\n", encoding="utf8")
    print(result["qemu"], "SDL dummy smoke passed" if args.smoke else "SDL session closed")


if __name__ == "__main__":
    main()

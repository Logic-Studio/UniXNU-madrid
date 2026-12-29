"""Bounded QMP client for both the XNU observer and freestanding peripheral probes."""
import json
from queue import Empty, Queue
import re
from threading import Thread
import time


def require(condition, message):
    if not condition:
        raise ValueError(message)


class Monitor:
    """QMP on private pipes. Drain events while the CPU runs, with a deadline per reply."""

    def __init__(self, vm):
        self.input = vm.stdin
        self.messages = Queue()

        def read():
            try:
                for line in iter(vm.stdout.readline, b""):
                    self.messages.put(line)
            finally:
                self.messages.put(None)

        Thread(target=read, name="qemu-qmp", daemon=True).start()
        require("QMP" in self.receive("greeting", time.monotonic()+15), "QMP greeting")
        self.command("qmp_capabilities")

    def receive(self, name, deadline):
        try:
            raw = self.messages.get(timeout=max(0, deadline-time.monotonic()))
        except Empty:
            raise RuntimeError(f"QMP timed out during {name}") from None
        if raw is None:
            raise RuntimeError(f"QMP closed during {name}")
        return json.loads(raw)

    def command(self, name, **args):
        packet = {"execute": name, "id": name, "arguments": args}
        self.input.write(json.dumps(packet).encode("ascii")+b"\n")
        self.input.flush()
        deadline = time.monotonic()+10
        while True:
            reply = self.receive(name, deadline)
            if "event" in reply:
                continue
            require(reply.get("id") == name and "return" in reply,
                    f"QMP rejected {name} {reply.get('error', {})}")
            return reply["return"]

    def stop_pc(self):
        self.command("stop")
        status = self.command("query-status")
        require(status["running"] is False and status["status"] == "paused", "guest still running")
        registers = self.command("human-monitor-command", **{"command-line": "info registers"})
        pc = re.search(r"\bPC=\s*([0-9a-f]+)", registers, re.I)
        require(pc is not None, "missing paused PC")
        return int(pc[1], 16)

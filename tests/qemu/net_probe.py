"""Test ARM64 virtio-net TX/RX against QEMU's isolated user-mode ARP responder."""
from pathlib import Path
import struct
import subprocess
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import virtio_guest


MAC = "52:54:00:24:44:06"
ROUNDS = 10


def devices():
    """One MMIO NIC. No physical NIC, IP forwarding or host port mappings."""
    return ["-netdev", "user,id=mn0,restrict=on,ipv6=off",
            "-device", f"virtio-net-device,id=net,netdev=mn0,mac={MAC}"]


def build(work):
    return virtio_guest.compile_guest(work, "net")


def verify_capture(raw):
    """Require matched requests and replies observed independently on QEMU's backend."""
    endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}.get(bytes(raw[:4]))
    if not endian or len(raw) < 24 or struct.unpack_from(endian+"I", raw, 20)[0] != 1:
        raise ValueError("expected Ethernet pcap")
    offset = 24

    def frame():
        nonlocal offset
        if offset + 16 > len(raw):
            raise ValueError("missing Ethernet packet")
        size, full = struct.unpack_from(endian+"II", raw, offset + 8)
        offset += 16
        if size != full or not 42 <= size <= 1514 or offset + size > len(raw):
            raise ValueError("invalid Ethernet packet length")
        packet = raw[offset:offset + size]
        offset += size
        return packet

    guest = bytes.fromhex(MAC.replace(":", ""))
    gateway = bytes([10, 0, 2, 2])
    header = bytes.fromhex("08 06 00 01 08 00 06 04 00")
    peer = None
    for n in range(ROUNDS):
        local = bytes([10, 0, 2, 15 + n])
        request, reply = frame(), frame()
        expected = b"\xff"*6 + guest + header + b"\x01" + guest + local + bytes(6) + gateway
        if request[:42] != expected:
            raise ValueError(f"ARP request mismatch at exchange {n}")
        if peer is None:
            peer = reply[6:12]
            if peer[0] & 1 or peer in (bytes(6), guest):
                raise ValueError("gateway MAC address is not unique unicast")
        if reply[:42] != guest + peer + header + b"\x02" + peer + gateway + guest + local:
            raise ValueError(f"ARP reply mismatch at exchange {n}")
    if offset != len(raw):
        raise ValueError("unexpected traffic after ARP exchanges")
    return dict(tx_requests=ROUNDS, rx_replies=ROUNDS, gateway_mac=peer.hex(":"))


def run(work, qemu, elf):
    cmd = virtio_guest.command(qemu, elf, devices())
    cmd += ["-object", "filter-dump,id=arp,netdev=mn0,file=net.pcap"]
    result = subprocess.run(cmd, cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            check=True, timeout=20)
    if result.stdout.splitlines() != [b"ARP reply"]*ROUNDS + [b"Madrid VirtIO net PASS"]:
        raise RuntimeError(f"virtio-net guest failed {result.stdout[:512]!r}")
    return verify_capture((work/"net.pcap").read_bytes())


if __name__ == "__main__":
    virtio_guest.main("net", __doc__, devices, build, run, board=False)

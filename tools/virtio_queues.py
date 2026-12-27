"""Read-only QMP counters for the Madrid QEMU VirtIO storage experiment."""
from contextlib import contextmanager
import hashlib
import json
import re
import struct
from pathlib import Path
import socket

from extract import check
from root_media import WINDOWS

READY = {"VIRTIO_CONFIG_S_ACKNOWLEDGE", "VIRTIO_CONFIG_S_DRIVER", "VIRTIO_CONFIG_S_FEATURES_OK",
         "VIRTIO_CONFIG_S_DRIVER_OK"}
QUERIES = {"qmp_capabilities", "query-status", "query-block", "query-blockstats", "x-query-virtio",
           "x-query-virtio-status", "x-query-virtio-queue-status"}


def unique(rows, field):
    result = {row[field]: row for row in rows}
    check(len(result) == len(rows) and all(result), "missing or duplicate " + field)
    return result


def labels(values):
    return {item.split(":", 1)[0] for item in values}


def measure(status, queue, counters, expected_bytes=None):
    """One modern read-only device with a single split queue, sampled at rest."""
    check(status["name"] == "virtio-blk" and status["device-id"] == 2 and status["num-vqs"] == 1 and
          status["started"] and not status["broken"] and not status["disabled"], "block device not ready")
    features = status["guest-features"]
    check(labels(status["status"]["statuses"]) == READY and
          "VIRTIO_BLK_F_RO" in labels(features["dev-features"]) and
          labels(features["transports"]) == {"VIRTIO_F_VERSION_1"}, "wrong guest negotiation")
    check(queue["name"] == "virtio-blk" and queue["queue-index"] == 0 and
          queue["vring-num"] == 8 and queue["inuse"] == 0, "not an idle eight-entry queue")
    reads = counters["rd_operations"]
    check(0 < reads < 65536 and queue["last-avail-idx"] == queue["used-idx"] == reads and
          counters["rd_bytes"] == (reads * 4096 if expected_bytes is None else expected_bytes)
          and counters["rd_merged"] == 0,
          "queue and backend read accounting disagree")
    for op in ("rd", "wr", "unmap", "zone_append"):
        check(counters["failed_" + op + "_operations"] == counters["invalid_" + op + "_operations"] == 0,
              "invalid or failed " + op)
        if op != "rd":
            check(counters[op + "_operations"] == counters[op + "_bytes"] == 0, "unexpected " + op)
    return dict(queue=queue["queue-index"], depth=queue["vring-num"], in_use=queue["inuse"],
                submitted=queue["last-avail-idx"], completed=queue["used-idx"], reads=reads,
                bytes_read=counters["rd_bytes"], writes=counters["wr_operations"],
                discards=counters["unmap_operations"], version_1=True, read_only=True)


def check_container(filename, packed, guest, counts):
    """Tie one whole-file QMP node to XNU's parsed offsets and verified reads."""
    if filename.startswith("json:"):
        props = json.loads(filename[5:])
        if props["driver"] == "raw":
            check(not props.get("offset", 0) and props.get("size", packed[1]["image_bytes"]) ==
                  packed[1]["image_bytes"], "unexpected host slice")
            props = props["file"]
        check(props["driver"] == "file", "unexpected QEMU protocol")
        filename = props["filename"]
    image, report = packed
    check(Path(filename).resolve(strict=True) == image.resolve(strict=True), "wrong backing file")
    check(guest["header_verified"] == 1 and guest["manifest_sha256"] == report["manifest_sha256"] and
          guest["capacity"] == report["image_bytes"], "guest did not read the expected header")
    check([row["name"] for row in report["windows"]] == ["OS", "SystemOS"], "different window order")
    requests, total = 1, 4096  # the header has its own independently pinned digest
    check(len(guest["windows"]) == 2, "wrong guest window count")
    for expected, window in zip(report["windows"], guest["windows"], strict=True):
        check(window["offset"] == expected["offset"] and window["name"] == expected["name"] and
              window["reads"] > 0 and window["reads"] * 4096 <= window["bytes"] <= window["reads"] * 65536 and
              window["bytes"] % 4096 == 0, "inconsistent window statistics")
        requests += window["reads"]
        total += window["bytes"]
    check(requests == counts["native_virtio_read_requests"] and
          total == (counts["native_virtio_verified_blocks"] + 1) * 4096, "unexpected unverified reads")
    return total


def capture(query, order, counts, packed=None, guest=None):
    vm = query("query-status")
    check(not vm["running"] and vm["status"] == "debug", "guest must be stopped by the debugger")
    devices = unique(query("x-query-virtio"), "path")
    disks = unique(query("query-block"), "qdev")
    stats = unique(query("query-blockstats"), "qdev")
    check(set(devices) == set(disks) == set(stats), "different block devices")
    roles = {"d93-" + role.lower(): role for role in order}
    if guest is not None:
        check(packed and tuple(order) == ("OS", "SystemOS"), "missing packed input")
        roles = {"d93-userdata": "userdata"}
    check(len(disks) == len(roles), "different block devices")
    result = {}
    for path, row in disks.items():
        block = row["inserted"]
        node = block["node-name"]
        check(node in roles and node == stats[path]["node-name"] and block["drv"] == "raw" and block["ro"],
              "wrong disk or writable backend")
        role = roles.pop(node)
        size = packed[1]["image_bytes"] if guest is not None else WINDOWS[role]["size"]
        check(block["image"]["virtual-size"] == size and devices[path]["name"] == "virtio-blk",
              "wrong image size or device type")
        status = query("x-query-virtio-status", path=path)
        queue = query("x-query-virtio-queue-status", path=path, queue=0)
        total = check_container(block["file"], packed, guest, counts) if guest is not None else None
        result[role] = measure(status, queue, stats[path]["stats"], total)
        if packed and guest is None:
            result[role]["offset"] = check_slice(block["file"], packed, role)
    check(not roles and sum(row["reads"] for row in result.values()) ==
          counts["native_virtio_read_requests"] and (guest is not None or
          counts["native_virtio_read_requests"] == counts["native_virtio_verified_blocks"]),
          "QEMU and XNU report different totals")
    return result


def read_ranges(trace, info, *, observed=None, transfers=None):
    """Compare QEMU's request offsets to the two guest first-read checkpoints."""
    # hw/block/trace-events gives sector and nsectors in 512-byte units.
    # Keep opaque host object IDs private to this function.
    serial, queues = info["serial"], info["queues"]
    guest = info.get("container")
    check(bool(serial.get("single_device")) == (guest is not None), "wrong window mode")
    count = sum(q["reads"] for q in queues.values())
    check(count and 0 < trace.stat().st_size <= count * 256, "missing or oversized block trace")
    rows = trace.read_text(encoding="ascii").splitlines()
    check(len(rows) == count, "incomplete block trace")
    first = [e for e in serial["events"] if e["event"] == "first_read"]
    check([e["role"] for e in first] == ["SystemOS", "OS"], "need ordered boot")
    groups = {e["role"]: [] for e in first}
    devices = {}
    pattern = re.compile(r"virtio_blk_handle_read vdev ((?:0x)?[a-fA-F0-9]+) req "
                         r"(?:0x)?[a-fA-F0-9]+ sector ([0-9]+) nsectors ([0-9]+)")
    for index, line in enumerate(rows):
        match = pattern.fullmatch(line)
        check(match, "unsupported QEMU trace event")
        device, sector, sectors = match.groups()
        start, length = int(sector) * 512, int(sectors) * 512
        check(start % 4096 == length % 4096 == 0 and 0 < length <= 65536, "unaligned request")
        slot = devices.setdefault(device, len(devices))
        if guest:
            check(slot == 0, "more than one container device")
            if index == 0:
                check((start, length) == (0, 4096), "missing initial header read")
                continue
            windows = [w for w in guest["windows"] if w["offset"] <= start and
                       start + length <= w["offset"] + WINDOWS[w["name"]]["size"]]
            check(len(windows) == 1, "read outside a unique partition window")
            role = windows[0]["name"]
            start -= windows[0]["offset"]
        else:
            check(slot < 2, "unexpected extra block device")
            # Only SystemOS can be read until the second start is permitted.
            role = first[slot]["role"]
        group = groups[role]
        check(start + length <= WINDOWS[role]["size"], "read beyond end of volume")
        if not group:
            checkpoint = first[0 if role == "SystemOS" else 1]
            blocks = sum(n for entries in groups.values() for _, n in entries) // 4096
            check((start, length) == (0, 4096) and blocks + 1 == checkpoint["reads"],
                  "wrong initial read or order")
        if transfers is not None:
            transfers.append((role, start, length))
        group.append((start, length))
    summary = {}
    for role, group in groups.items():
        expected = next(w for w in guest["windows"] if w["name"] == role) if guest else queues[role]
        size = sum(n for _, n in group)
        check(group and len(group) == expected["reads"] and
              size == expected["bytes" if guest else "bytes_read"], "per-volume trace mismatch")
        if observed is not None:
            observed[role] = {block for start, length in group
                              for block in range(start // 4096, (start + length) // 4096)}
        digest = hashlib.sha256()
        for start, length in sorted(group):
            digest.update(struct.pack("<QQ", start, length))
        summary[role] = dict(reads=len(group), byte_count=size, unique_ranges=len(set(group)),
                             ranges_sha256=digest.hexdigest())
    return summary


def check_slice(description, packed, role):
    check(description.startswith("json:"), "no QMP window description")
    fields = json.loads(description[5:])
    window, = [entry for entry in packed[1]["windows"] if entry["name"] == role]
    check(fields["driver"] == "raw" and fields["offset"] == window["offset"]
          and fields["size"] == window["size"] and fields["file"]["driver"] == "file"
          and Path(fields["file"]["filename"]).resolve() == packed[0].resolve(), "wrong active window")
    return fields["offset"]


def session(conn, replies, info, packed=None):
    """Negotiate QMP and issue only the required read-only queries."""
    def receive():
        line = replies.readline(1 << 20)
        check(line.endswith(b"\n"), "short or oversized QMP message")
        return json.loads(line)

    def query(command, **arguments):
        check(command in QUERIES, "unexpected QMP command")
        packet = dict(execute=command, arguments=arguments, id=command)
        conn.sendall(json.dumps(packet).encode() + b"\r\n")
        for _ in range(32):
            row = receive()
            if "event" in row:
                continue
            check(row.get("id") == command and "return" in row and "error" not in row,
                  "missing or invalid QMP reply for " + command)
            return row["return"]
        raise ValueError("QMP event limit reached")

    version = receive()["QMP"]["version"]["qemu"]
    release = ".".join(str(version[k]) for k in ("major", "minor", "micro"))
    check(info["qemu"].startswith("QEMU emulator version " + release + " "), "QMP executable mismatch")
    query("qmp_capabilities")
    single = info.get("serial", {}).get("single_device", False)
    check(single == ("container" in info), "missing or unexpected guest counters")
    return capture(query, info["order"], info["counts"], packed, info.get("container"))


@contextmanager
def observe(cmd, callback, packed=None):
    """QEMU connects out to a temporary loopback listener. No monitor server."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(10)
        args = [*cmd, "-qmp", f"tcp:127.0.0.1:{listener.getsockname()[1]}"]

        def probe(request, info, image, stage5):
            conn, _ = listener.accept()
            with conn, conn.makefile("rb") as replies:
                conn.settimeout(10)
                callback(request, info, image, stage5)
                info["queues"] = session(conn, replies, info, packed)

        yield args, probe

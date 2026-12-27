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


def valid_transfer(reads, size):
    # NativeVirtioBlock verifies every 4 KiB block of one aligned transfer (up to 64 KiB).
    return (type(reads) is int and type(size) is int and reads >= 0 and size % 4096 == 0
            and reads * 4096 <= size <= reads * 65536)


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
          valid_transfer(reads, counters["rd_bytes"]) and
          (expected_bytes is None or counters["rd_bytes"] == expected_bytes) and counters["rd_merged"] == 0,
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
    return window_bytes(report, guest, counts)


def window_bytes(report, guest, counts):
    check(guest["header_verified"] == 1 and guest["manifest_sha256"] == report["manifest_sha256"] and
          guest["capacity"] == report["image_bytes"], "guest did not read the expected header")
    check([row["name"] for row in report["windows"]] == ["OS", "SystemOS"], "different window order")
    requests, total = 1, 4096  # the header has its own independently pinned digest
    check(len(guest["windows"]) == 2, "wrong guest window count")
    for expected, window in zip(report["windows"], guest["windows"], strict=True):
        check(window["offset"] == expected["offset"] and window["name"] == expected["name"] and
              window["reads"] > 0 and valid_transfer(window["reads"], window["bytes"]),
              "inconsistent window statistics")
        requests += window["reads"]
        total += window["bytes"]
    check(requests == counts["native_virtio_read_requests"] and
          total == (counts["native_virtio_verified_blocks"] + 1) * 4096, "unexpected unverified reads")
    return total


def check_windows(info, report):
    """Check the guest container independently at the audit and terminal stops."""
    previous = None
    for sample in [*info.get("root_io", []), info["audit_storage"], info]:
        container = sample["container"]
        window_bytes(report, container, sample["counts"])
        if previous is not None:
            for start, end in zip(previous, container["windows"], strict=True):
                check(valid_transfer(end["reads"] - start["reads"], end["bytes"] - start["bytes"]),
                      "inconsistent container I/O timeline")
        previous = container["windows"]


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
          counts["native_virtio_read_requests"] and sum(row["bytes_read"] for row in result.values()) ==
          (counts["native_virtio_verified_blocks"] + int(guest is not None)) * 4096,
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


IO_COUNTERS = ("native_virtio_read_requests", "native_virtio_verified_blocks",
               "native_virtio_read_failures", "native_virtio_integrity_failures")


class RootIO:
    """Sample driver and QMP counters while the guest is stopped at each existing VFS observation."""
    def __init__(self, packed=None):
        self.packed = packed
        self.query = None

    def snapshot(self, info, event, counters, guest):
        rows = info.setdefault("root_io", [])
        check(self.query and len(rows) < 2 and event == ("ioctl_call", "ioctl_return")[len(rows)],
              "unpaired root I/O stop")
        check(bool(info.get("serial", {}).get("single_device")) == (guest is not None),
              "different root I/O backend")
        queues = capture(self.query, info["order"], counters, self.packed, guest)
        row = dict(event=event, counts=counters, queues=queues)
        if guest is not None:
            row["container"] = guest
        rows.append(row)


def root_activity(info):
    """Report elapsed I/O on each endpoint. Concurrent traffic need not originate in the ioctl."""
    samples = info["root_io"]
    check([row["event"] for row in samples] == ["ioctl_call", "ioctl_return"]
          and [row["event"] for row in info["vfs_root"]["samples"]] == [s["event"] for s in samples],
          "missing paired root I/O observations")
    single = info.get("serial", {}).get("single_device", False)
    check(len(info["order"]) == 2 and set(info["order"]) == set(WINDOWS), "expected both root volumes")
    roles = {"userdata"} if single else set(info["order"])
    last = None
    for row in [*samples, info]:
        queues, counts = row["queues"], row["counts"]
        check(set(queues) == roles and all(type(counts[k]) is int and counts[k] >= 0 for k in IO_COUNTERS)
              and counts["native_virtio_read_failures"] == counts["native_virtio_integrity_failures"] == 0,
              "unexpected root I/O counters")
        reads = size = 0
        for role, current in queues.items():
            submitted, done = current["submitted"], current["completed"]
            check(current["in_use"] == 0 and current["read_only"] is True
                  and current["writes"] == current["discards"] == 0
                  and 0 < submitted == done == current["reads"] < 65536
                  and valid_transfer(done, current["bytes_read"]),
                  "inconsistent root I/O queue")
            if last is not None:
                previous = last[role]
                n = submitted - previous["submitted"]
                change = current["bytes_read"] - previous["bytes_read"]
                check(valid_transfer(n, change), "inconsistent root I/O interval")
            reads += done
            size += current["bytes_read"]
        check(reads == counts["native_virtio_read_requests"] and
              size == (counts["native_virtio_verified_blocks"] + int(single)) * 4096,
              "root I/O driver and QMP disagree")
        last = queues
    if "audit_storage" in info:
        previous, audit = samples[-1]["counts"], info["audit_storage"]["counts"]
        for key in IO_COUNTERS:
            check(previous[key] <= audit[key] <= info["counts"][key], "inconsistent audit I/O counters")
    before, after = (s["queues"] for s in samples)
    fields = ("submitted", "completed", "bytes_read")
    return {role: {key: after[role][key] - row[key] for key in fields} for role, row in before.items()}


def session(conn, replies, info, packed=None, probe=None):
    """Negotiate QMP and issue only the required read-only queries."""
    def receive():
        line = replies.readline(1 << 20)
        check(line.endswith(b"\n"), "short or oversized QMP message")
        return json.loads(line)

    def query(command, **arguments):
        check(command in QUERIES, "unexpected QMP command")
        packet = dict(execute=command, arguments=arguments, id=command)
        conn.sendall(json.dumps(packet).encode() + b"\r\n")
        # A completed init trace can contain more than 16 debug stop/resume pairs.
        limit = 96 if probe is not None and command == "query-status" else 32
        for _ in range(limit):
            row = receive()
            if "event" in row:
                continue
            check(row.get("id") == command and "return" in row and "error" not in row,
                  "missing or invalid QMP reply for " + command)
            return row["return"]
        raise ValueError("QMP event limit reached")

    connected = False

    def active(command, **kwargs):
        # Negotiate only at the first actual sample. Earlier buffer tracing
        # can produce hundreds of STOP/RESUME pairs before the first ioctl.
        nonlocal connected
        if not connected:
            version = receive()["QMP"]["version"]["qemu"]
            release = ".".join(str(version[k]) for k in ("major", "minor", "micro"))
            check(info["qemu"].startswith("QEMU emulator version " + release + " "), "QMP executable mismatch")
            query("qmp_capabilities")
            connected = True
        return query(command, **kwargs)

    if probe is not None:
        probe(active)
    single = info.get("serial", {}).get("single_device", False)
    check(single == ("container" in info), "missing or unexpected guest counters")
    if single and "audit_storage" in info:
        check(packed, "missing userdata report")
        check_windows(info, packed[1])
    return capture(active, info["order"], info["counts"], packed, info.get("container"))


@contextmanager
def observe(cmd, callback, packed=None, *, root_io=None):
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
                if root_io is None:
                    callback(request, info, image, stage5)
                    info["queues"] = session(conn, replies, info, packed)
                    return

                def watch(query):
                    root_io.query = query
                    try:
                        callback(request, info, image, stage5)
                    finally:
                        root_io.query = None

                info["queues"] = session(conn, replies, info, packed, watch)

        yield args, probe

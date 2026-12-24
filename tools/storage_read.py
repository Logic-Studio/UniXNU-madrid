"""Check the QEMU-only NativeVirtioBlock first read against an independent blank disk."""
import hashlib
import tomllib

from official_boot import require
from storage_link import START, INITIALIZERS, PUBLISH, DRIVER_START, READ

CONFIG = "EFI/UniXNU/unixnu.toml"
ARGUMENT = "madrid-qemu-block"
ROOT = "_IOFindBSDRoot"
QUEUE = "__ZN17NativeVirtioBlock14configureQueueEv"
SECTOR = "__ZN17NativeVirtioBlock11readSectorsEyj"
ASYNC = "__ZN17NativeVirtioBlock16doAsyncReadWriteEP18IOMemoryDescriptoryyP19IOStorageAttributesP19IOStorageCompletion"
STAGES = (START, *INITIALIZERS, PUBLISH, DRIVER_START, QUEUE, SECTOR, READ, ASYNC)
SLOT = "/device-tree/arm-io/virtio-mmio-31"
SECTORS = (16 << 20) // 512
PHASE = "_madrid_qemu_storage_phase"
ERROR = "_madrid_qemu_storage_error"
REQUESTS = "_native_virtio_read_requests"
FAILURES = "_native_virtio_read_failures"
READY = "_native_virtio_ready"
CAPACITY = "_native_virtio_sectors"
ADDRESS = "_native_virtio_mmio_physical"
DIGEST = "_native_virtio_first_sector_sha256"
FIELDS = {PHASE: 4, ERROR: 4, REQUESTS: 4, FAILURES: 4, READY: 4, CAPACITY: 8, ADDRESS: 8, DIGEST: 32}


def configure(esp, original, enabled):
    """Change only the copied menu's boot argument, never the input ESP."""
    path = esp / CONFIG
    data = path.read_bytes()
    entry, = tomllib.loads(data.decode("utf8"))["entry"]
    require(entry["args"] == original and data.count(original.encode()) == 1 and ARGUMENT not in original,
            "unexpected initial QEMU arguments")
    command = original + (" " + ARGUMENT + "=1" if enabled else "")
    if enabled:
        path.write_bytes(data.replace(original.encode(), command.encode()))
    return command


def observe(packet, symbols, row):
    raw = row["driver_memory"] = {}
    for name, size in FIELDS.items():
        addr = symbols[name]
        reply = packet(f"m{addr:x},{size:x}")
        require(len(reply) == 2 * size, "short driver observation")
        raw[f"{addr:x}:{size:x}"] = reply
    state = row["driver"] = {}
    for name, size in FIELDS.items():
        value = raw[f"{symbols[name]:x}:{size:x}"]
        state[name] = value if name == DIGEST else int.from_bytes(bytes.fromhex(value), "little")


def qualify(raw, counters, command):
    """Keep asynchronous root lookup independent of the order of driver checkpoints."""
    enabled = command.endswith(" " + ARGUMENT + "=1")
    order = list(raw)
    expected = STAGES if enabled else (START,)
    require(order[:3] == ["prelaunch", "entry", "_arm_init"] and order[-1] == "_panic" and ROOT in raw
            and tuple(key for key in order[3:-1] if key != ROOT) == expected, "unexpected storage checkpoints")
    require(raw["entry"]["args"] == command, "wrong live arguments")
    lookup = raw[ROOT]["catalogue"]
    final = raw["_panic"]["catalogue"]
    matched = final["providers"]["IOPlatformDevice"].count("NativeVirtioBlock")
    require(matched == int(enabled), "unexpected driver personality")
    nub = lookup["platform_nubs"]["slot_31_nub"]
    io = counters["offline-block"]

    def reads(stop):
        pos = order.index(stop)
        return tuple(io[key][pos] - io[key][1] for key in ("rd_operations", "rd_bytes"))

    for key in order[1:]:
        disk = raw[key]["mmio"][SLOT]
        require(disk["device_id"] == disk["version"] == 2 and int(disk["address"], 16) == 0x0a003e00
                and disk["sectors"] == SECTORS, "unexpected VirtIO disk")
        if key in ("entry", START) or not enabled:
            require(disk["status"] == 0 and reads(key) == (0, 0), "unexpected early or disabled activity")
        if key in ("entry", "_arm_init"):
            continue
        state = raw[key]["driver"]
        require(state[FAILURES] == state[ERROR] == 0, "storage failure")
        if key == START or not enabled:
            require(state.keys() == FIELDS.keys() and all(not (int(v, 16) if name == DIGEST else v)
                    for name, v in state.items()), "driver active before registration")
    operations, total = reads("_panic")
    result = dict(enabled=enabled, slot_31_nub=nub, guest_reads=operations, guest_bytes=total,
                  final_instances=final["instance_counts"], first_read=False)
    if not enabled:
        require(not any(value for label, value in final["instance_counts"].items() if label != "IOService"),
                "unexpected disabled storage instances")
        return result

    device = raw[DRIVER_START]["x0"]
    require(int(device, 16) != 0 and raw[DRIVER_START]["x1"] == nub and
            all(raw[key]["x0"] == device for key in (QUEUE, SECTOR, READ, ASYNC)), "wrong provider or driver")
    require(int(raw[SECTOR]["x1"], 16) == 0 and int(raw[SECTOR]["x2"], 16) & 0xffffffff == 512,
            "expected a sector zero request")
    require(reads(SECTOR) == (0, 0) and reads(READ) == (1, 512), "first QMP read does not match driver")
    for key in (READ, "_panic"):
        state = raw[key]["driver"]
        require(raw[key]["mmio"][SLOT]["status"] == 15 and state[READY] == 1 and state[PHASE] in (5, 6)
                and state[CAPACITY] == SECTORS and state[ADDRESS] == 0x0a003e00, "disk not ready")
        require(state[DIGEST] == hashlib.sha256(bytes(512)).hexdigest(), "wrong first sector digest")
        require(state[REQUESTS] == reads(key)[0], "driver and QMP request counts differ")
    require(raw["_panic"]["driver"][PHASE] == 6, "catalogue did not accept driver")
    return dict(result, device=device, first_read=True, sector_sha256=raw[READ]["driver"][DIGEST])

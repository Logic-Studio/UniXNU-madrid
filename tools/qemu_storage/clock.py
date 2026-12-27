"""QEMU virt calendar. Read the guest's own PL031 and sample the first XNU calendar."""
import struct
import time

from extract import check

VIRT = b"linux,dummy-virt\0"
DEVICE = b"arm,pl031\0arm,primecell\0"
BASE = 0x09010000
SIZE = 0x1000
PAGE = 0x4000
PROPERTY = "madrid,qemu-pl031"
FIELDS = ("madrid_rtc_registered", "madrid_rtc_reads", "madrid_rtc_error", "madrid_rtc_first")


def validate(compatible, nodes, other):
    """Validate the only supported device, including the unused part of its mapping page."""
    check(compatible == VIRT and len(nodes) == 1, "expected one PL031 on QEMU virt")
    name, kind, status, regions = nodes[0]
    check(name == "pl031@9010000" and kind == DEVICE and status in (None, b"okay\0", b"ok\0")
          and regions == [(BASE, SIZE)], "unexpected QEMU PL031 descriptor")
    for start, n in other:
        check(0 <= start < start + n <= 1 << 64 and (start + n <= BASE or start >= BASE + PAGE),
              "unexpected overlap with PL031 mapping")
    return struct.pack("<QQ", BASE, SIZE)


def resource(blob):
    # The upstream parser checks property duplication and reg cell widths.
    from unixnu.devicetree import read_fdt, registers
    root = read_fdt(blob)
    check(root.cells("#address-cells") == [2] and root.cells("#size-cells") == [2],
          "unexpected QEMU address format")
    nodes, other = [], []

    def walk(bus, translated=False):
        for child in bus.children:
            props = child.properties
            kind = props.get("compatible", b"")
            if child.name.startswith("pl031@") or b"arm,pl031" in kind.split(b"\0"):
                check(bus is root, "PL031 must be a direct resource of QEMU virt")
                nodes.append((child.name, kind, props.get("status"), registers(child)))
            elif not translated and "reg" in props:
                other.extend(registers(child))
            # Nonempty ranges are parent-bus windows. CPU identifiers do
            # not describe MMIO. The GIC uses an empty identity translation.
            ranges = props.get("ranges", b"")
            if ranges and not translated:
                check(bus is root, "unexpected nested QEMU address translation")
                (count,) = child.cells("#address-cells")
                (width,) = child.cells("#size-cells")
                stride = 4 * (count + 2 + width)
                check(count in (1, 2, 3) and width in (1, 2) and len(ranges) % stride == 0,
                      "bad QEMU bus ranges")
                for offset in range(0, len(ranges), stride):
                    addr, = struct.unpack_from(">Q", ranges, offset + count * 4)
                    n = int.from_bytes(ranges[offset + (count + 2) * 4:offset + stride], "big")
                    other.append((addr, n))
            walk(child, translated or bool(ranges) or child.name == "cpus")

    walk(root)
    return validate(root.properties.get("compatible"), nodes, other)


def calendar(read, names, start, now, enabled):
    """At IOFindBSDRoot, before processing the root, sample the normal clock callback."""
    def get(name, width=8):
        blob = read(names[name], width)
        check(len(blob) == width, "short clock read")
        return int.from_bytes(blob, "little")

    floor = get("armdt_platform_clock_floor")
    boot = get("clock_boottime")
    result = dict(host_begin=start, host_end=now, platform_floor=floor, boot_seconds=boot,
                  boot_usec=get("clock_boottime_usec", 4), ticks_per_sec=get("ticks_per_sec"),
                  sleep_clock=get("has_monotonic_clock", 1), read_callback=bool(get("_ZL10gClockRead")),
                  write_callback=bool(get("_ZL9gClockSet")))
    check(0 < floor <= boot and not result["write_callback"] and not result["boot_usec"] and
          result["ticks_per_sec"] == 62500000 and result["sleep_clock"] in (0, 1),
          "unexpected virt calendar or timer")
    if enabled:
        registered, reads, error, first = (get(key, 8 if key == FIELDS[-1] else 4) for key in FIELDS)
        check(registered == 1 and reads >= 1 and not error and result["read_callback"],
              "PL031 callback not active")
        check(start <= now and start - 2 <= first <= now + 2, "RTC outside the observed host UTC interval")
        check(boot == max(first, floor), "unexpected platform calendar selection")
        result.update(reads=reads, first=first, error=error, registered=registered,
                      source="pl031" if first >= floor else "platform_floor")
    else:
        check(not result["read_callback"] and boot == floor, "unexpected baseline clock")
        result["source"] = "platform_floor"
    return result


def observe(probe, enabled):
    from xnu_chain import memory_reader
    start = int(time.time())

    def wrapped(request, info, image, stage5):
        names = stage5.symbols(image)
        check(all((k in names) == enabled for k in FIELDS), "calendar symbols do not match the archive")
        info["calendar"] = calendar(memory_reader(request), names, start, int(time.time()), enabled)
        return probe(request, info, image, stage5)
    return wrapped

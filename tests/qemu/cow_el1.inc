// SPDX-License-Identifier: BSD-2-Clause-Patent
// Execute twice on private qcow2 disks. First write, then reopen and restore.
static void testWritable() {
    unsigned seen = 0;
    unsigned transfers = 0;
    for (unsigned i = 0; i < 32; ++i) {
        NativeVirtioBlock disk{};
        disk.registers = 0x0a000000 + 512*i;
        if (!disk.read32(8)) continue;
        CHECK(disk.read32(0) == 0x74726976 && disk.read32(4) == 2 && disk.read32(8) == 2);
        disk.ownsDevice = true;
        CHECK(disk.configureQueue());
        CHECK(!disk.readOnly);
        const unsigned unit = disk.capacity == Sectors[0] ? 0 : 1;
        CHECK(disk.capacity == Sectors[unit] && !(seen & (1u << unit)));
        seen |= 1u << unit;
        CHECK(disk.writeSectors(disk.capacity, 512) == kIOReturnBadArgument);
        CHECK(disk.writeSectors(disk.capacity-1, 1024) == kIOReturnBadArgument);
        CHECK(disk.writeSectors(0, 513) == kIOReturnBadArgument);
        CHECK(disk.writeSectors(0, 0) == kIOReturnBadArgument);
        CHECK(disk.writeSectors(0, 66048) == kIOReturnBadArgument);
        for (const Sample &s : Samples) {
            if (unit != s.unit) continue;
            CHECK(disk.readSectors(s.sector, s.bytes) == kIOReturnSuccess);
            CHECK(crc32(payload, s.bytes) == (Restore ? s.changed : s.original));
            for (uint32_t j = 0; j < s.bytes; ++j) payload[j] ^= s.mask;
            CHECK(disk.writeSectors(s.sector, s.bytes) == kIOReturnSuccess);
            memset(payload, 0x55, s.bytes);
            CHECK(disk.readSectors(s.sector, s.bytes) == kIOReturnSuccess);
            CHECK(crc32(payload, s.bytes) == (Restore ? s.original : s.changed));
            ++transfers;
        }
        CHECK(disk.reset());
    }
    CHECK(seen == 3 && transfers == sizeof(Samples)/sizeof(Sample));
    CHECK(!native_virtio_read_failures && !madrid_qemu_write_failures);
    CHECK(native_virtio_read_requests == 2*transfers && madrid_qemu_write_requests == transfers);
    print(Restore ? "Madrid reopened and restored PASS\n" : "Madrid wrote and reread PASS\n");
}

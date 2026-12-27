#include "MadridAdreno.h"
#include "MadridFirmware.h"
#include "MadridWiring.inc"

#define CHECK(expr) do { if (!(expr)) return __LINE__; } while (0)

namespace {
constexpr unsigned chip = 0x44051401;
constexpr MadridFile files[] = MADRID_GPU_FILES;

#ifndef MADRID_QEMU
// Host-only synthetic file. Unaligned base, real header geometry, zero bodies.
// No large file buffer in the kernel or the 1 MiB guest.
static uint8_t storage[149280];

void put(uint8_t *p, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) p[i] = (uint8_t)(value >> (8*i));
}

int test_headers() {
    constexpr uint32_t versions[] = MADRID_GPU_VERSIONS;
    constexpr uint32_t spans[][2] = MADRID_GPU_SPANS;
    const size_t bytes = sizeof(storage)-1;
    uint8_t *base = storage+1;
    size_t headers[23], at = 0;
    for (unsigned i = 0; i < 23; ++i) {
        headers[i] = at;
        CHECK(at+16 <= bytes);
        uint8_t *p = base+at;
        unsigned n = 0;
        if (i < 5) {
            put(p+8, 2+i);
            put(p+12, versions[i]);
        } else if (i < 7) {
            n = i-4;
            put(p+8, i-3);
        } else {
            put(p, spans[i-7][0]);
            if (i < 19) {
                put(p+8, i < 16 ? 1 : 7);
                put(p+12, spans[i-7][1]);
            } else {
                n = spans[i-7][1];
                put(p+8, 0xefbeaddeu);
                put(p+12, 0xefbeaddeu);
            }
        }
        put(p+4, n);
        at += n+16;
    }
    MadridGmuIndex info{};
    CHECK(at == bytes && madrid_gmu_index(chip, base, bytes, &info));
    CHECK(info.versions[4] == 0x20070001 && info.data_bytes == 148908 && info.uncovered_mask == 4);
    CHECK(info.data[0].offset == 323 && info.data[1].offset == 867 &&
          info.data[2].offset == 149199 && info.data[2].address == 0x10007f98 &&
          info.data[3].offset + info.data[3].bytes == bytes);
    CHECK(!madrid_gmu_index(chip, nullptr, bytes, &info));
    CHECK(!madrid_gmu_index(chip, base, bytes, nullptr));
    CHECK(!madrid_gmu_index(chip, base, bytes-1, &info));
    CHECK(!madrid_gmu_index(chip, base, SIZE_MAX, &info));
    CHECK(!madrid_gmu_index(chip-1, base, bytes, &info));
    info.data_bytes = 42;
    for (auto offset : headers) {
        for (unsigned bit = 0; bit < 128; ++bit) {
            uint8_t &b = base[offset+bit/8];
            b ^= (uint8_t)(1u << (bit%8));
            CHECK(!madrid_gmu_index(chip, base, bytes, &info) && info.data_bytes == 42);
            b ^= (uint8_t)(1u << (bit%8));
        }
    }
    return 0;
}
#endif
}

int madrid_adreno_test() {
    for (unsigned i = 0; i < 4; ++i) {
        const auto &f = files[i];
        CHECK(madrid_gen8_firmware_identity(chip, i+1, f.bytes, f.digest));
        CHECK(!madrid_gen8_firmware_identity(chip, i+1, f.bytes-1, f.digest));
        CHECK(!madrid_gen8_firmware_identity(chip-1, i+1, f.bytes, f.digest));
        CHECK(!madrid_gen8_firmware_identity(chip, i+1, f.bytes, files[(i+1)%4].digest));
        CHECK(!madrid_gen8_firmware_identity(chip, i+1, f.bytes, nullptr));
        CHECK(!madrid_gen8_firmware_identity(chip, 0, f.bytes, f.digest));
        CHECK(!madrid_gen8_firmware_identity(chip, UINT32_MAX, f.bytes, f.digest));
    }
    constexpr unsigned keys[][4] = {
        {1, 216, 20, 1025}, {1, 284, 24, 1350}, {2, 3, 26, 1450}, {2, 29, 26, 1450}, {2, 0, 28, 1500},
    };
    MadridGpuLevel out{};
    for (const auto &k : keys) {
        for (unsigned memory = 1; memory <= 2; ++memory) {
            unsigned last = UINT32_MAX, last_level = UINT32_MAX;
            for (unsigned j = 0; j < k[2]; ++j) {
                CHECK(madrid_gen8_level(chip, k[0], k[1], memory, j, &out));
                CHECK(out.count == k[2] && out.initial == k[2]-4 && out.frequency_hz < last && out.level < last_level);
                CHECK(out.has_acd == (j+1 < k[2]) && (out.acd_word != 0) == out.has_acd);
                CHECK(out.bus_min && out.bus_min <= out.bus_target && out.bus_target <= out.bus_max);
                if (!j) CHECK(out.frequency_hz == 1000000*k[3]);
                if (j == out.initial) CHECK(out.frequency_hz == 222000000);
                if (out.frequency_hz == 1025000000) {
                    CHECK(out.bus_target == (k[2] == 20 ? 20832031u : memory == 1 ? 16500000u : 18597656u));
                }
                last = out.frequency_hz;
                last_level = out.level;
            }
            CHECK(last == 125000000 && !madrid_gen8_level(chip, k[0], k[1], memory, k[2], &out));
            CHECK(out.frequency_hz == last);
        }
        CHECK(!madrid_gen8_level(chip, 3-k[0], k[1], 1, 0, &out));
    }
    CHECK(!madrid_gen8_level(chip, 0, 0, 1, 0, &out));
    CHECK(!madrid_gen8_level(chip, 2, 0, 0, 0, &out));
    CHECK(!madrid_gen8_level(chip, 2, 0, 3, 0, &out));
    CHECK(!madrid_gen8_level(chip, 2, 0, 1, UINT32_MAX, &out));
    CHECK(!madrid_gen8_level(chip, 2, 0, 1, 0, nullptr));
    CHECK(!madrid_gen8_level(0x43050a01, 2, 0, 1, 0, &out));
#ifndef MADRID_QEMU
    return test_headers();
#else
    return 0;
#endif
}

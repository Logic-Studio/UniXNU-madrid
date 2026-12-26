// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// SHNGROOT v1 in a partition image, without GPT. Match UniXNU userdata.py
// and the window checks in ShengUfs RootLayout.h, restricted to this profile.
namespace MadridLayout {
struct Window {
    uint64_t offset;
    uint64_t bytes;
};

struct Expected {
    char name[32];
    uint64_t size;
    char uuid[37];
    uint8_t sha256[32];
};

struct Profile {
    uint8_t manifest[32];
    Expected entries[2];
};

inline uint64_t readLE(const uint8_t *data, unsigned size)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < size; ++i) value |= uint64_t(data[i]) << (8 * i);
    return value;
}

inline bool zero(const uint8_t *data, unsigned size)
{
    for (unsigned i = 0; i < size; ++i) if (data[i]) return false;
    return true;
}

inline bool parse(const uint8_t *header, size_t length, uint64_t capacity,
                  const Profile &expected, const uint8_t digest[32], const uint8_t prefix[32],
                  Window (&result)[2])
{
    constexpr uint64_t align = 1ULL << 20;
    if (!header || length != 4096 || !digest || !prefix ||
        memcmp(header, "SHNGROOT", 8) || readLE(header + 8, 4) != 1 ||
        readLE(header + 12, 4) != 2 || readLE(header + 16, 8) != capacity ||
        !zero(header + 280, 4064 - 280) || memcmp(prefix, header + 4064, 32) ||
        memcmp(digest, expected.manifest, 32)) return false;
    Window windows[2] = {};
    uint64_t cursor = align;
    for (unsigned i = 0; i < 2; ++i) {
        const uint8_t *row = header + 24 + 128 * i;
        const auto &pin = expected.entries[i];
        uint64_t offset = readLE(row + 32, 8);
        uint64_t size = readLE(row + 40, 8);
        if (memcmp(row, pin.name, 32) || offset != cursor || offset >= capacity ||
            !size || (size & 4095) || size != pin.size || size > capacity - offset ||
            readLE(row + 48, 4) != 512 || readLE(row + 52, 4) != 1 ||
            memcmp(row + 56, pin.sha256, 32) || !zero(row + 88, 40)) return false;
        uint64_t padding = (align - (size & (align - 1))) & (align - 1);
        if (padding > capacity - offset - size) return false;
        cursor = offset + size + padding;
        windows[i] = {offset, size};
    }
    if (cursor != capacity) return false;
    result[0] = windows[0];
    result[1] = windows[1];
    return true;
}

// Return the physical sector only for a complete aligned read of one window.
// The existing block verifier always receives a window-relative block number.
inline bool translate(const Window &window, uint64_t capacity, uint64_t sector,
                      uint32_t bytes, uint64_t &physical)
{
    if (!window.bytes || (window.offset & 4095) || (window.bytes & 4095) ||
        window.offset < 4096 || window.offset > capacity || window.bytes > capacity - window.offset ||
        !bytes || (bytes & 4095) || bytes > 65536 || (sector & 7) ||
        sector >= window.bytes / 512 || bytes / 512 > window.bytes / 512 - sector) return false;
    physical = window.offset / 512 + sector;
    return true;
}
}

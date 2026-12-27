// SPDX-License-Identifier: BSD-2-Clause-Patent
// QEMU hw/rtc/pl031.c. Only identification and data registers are read.
#pragma once
#include <stdint.h>

namespace madrid_rtc {
constexpr uint64_t address = 0x09010000;
constexpr uint64_t length = 0x1000;

template <class Read>
bool sample(Read read, uint64_t *seconds)
{
    constexpr uint32_t ids[] = {0x31, 0x10, 0x14, 0, 0x0d, 0xf0, 0x05, 0xb1};
    for (unsigned i = 0; i < 8; ++i) {
        if (read(0xfe0 + i * 4) != ids[i]) return false;
    }
    *seconds = read(0);  // RTC_DR, unsigned seconds since 1970
    return true;
}
} // namespace madrid_rtc

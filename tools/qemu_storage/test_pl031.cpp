// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "MadridPL031.h"

int main()
{
    constexpr uint32_t ids[] = {0x31, 0x10, 0x14, 0, 0x0d, 0xf0, 0x05, 0xb1};
    static_assert(madrid_rtc::address % 16384 == 0 && madrid_rtc::length == 4096);
    for (unsigned fault = 0; fault <= 8; ++fault) {
        unsigned count = 0;
        bool invalid = false;
        uint64_t value = 0;
        bool accepted = madrid_rtc::sample([&](unsigned offset) -> uint32_t {
            unsigned i = count++;
            if (i == 8 && offset == 0) return 0xfedcba98;
            if (i >= 8 || offset != 0xfe0 + 4 * i || offset + 4 > madrid_rtc::length) {
                invalid = true;
                return 0;
            }
            return ids[i] ^ (i == fault);
        }, &value);
        if (invalid || count != fault + 1 || accepted != (fault == 8) ||
            value != (accepted ? 0xfedcba98ULL : 0)) return 1;
    }
    return 0;
}

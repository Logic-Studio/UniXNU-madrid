// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include "MadridRootLayout.h"
#include "MadridRootPins.h"

int main(int argc, char **argv)
{
    using namespace MadridLayout;
    if (argc != 2) return 2;
    FILE *input = fopen(argv[1], "rb");
    if (!input) return 3;
    uint8_t block[4096], whole[32], prefix[32];
    unsigned trials = 0;
    for (;;) {
        int expected = fgetc(input);
        if (expected == EOF) break;
        uint64_t bytes;
        if (fread(&bytes, 1, 8, input) != 8 || fread(block, 1, 4096, input) != 4096 ||
            fread(whole, 1, 32, input) != 32 || fread(prefix, 1, 32, input) != 32) return 4;
        Window windows[2] = {};
        bool ok = parse(block, sizeof(block), bytes, madridProfile, whole, prefix, windows);
        if (ok != (expected == 1)) return 5;
        // Also exercise all field checks independently of the pinned header.
        Profile layout = madridProfile;
        memcpy(layout.manifest, whole, 32);
        bool shape = parse(block, sizeof(block), bytes, layout, whole, prefix, windows);
        if (shape != (expected == 1)) return 6;
        ++trials;
        if (!ok) {
            if (windows[0].bytes || windows[1].bytes) return 7;
            continue;
        }
        if (parse(block, sizeof(block) - 1, bytes, madridProfile, whole, prefix, windows)) return 8;
        whole[0] ^= 1;
        if (parse(block, sizeof(block), bytes, madridProfile, whole, prefix, windows)) return 9;
        for (auto &window : windows) {
            uint64_t start = 0;
            uint64_t end = window.bytes / 512;
            if (!translate(window, bytes, 0, 65536, start) || start != window.offset / 512) return 10;
            if (!translate(window, bytes, end - 8, 4096, start) ||
                start + 8 != (window.offset + window.bytes) / 512) return 11;
            if (translate(window, bytes, end - 8, 8192, start) || translate(window, bytes, 1, 4096, start) ||
                translate(window, bytes, UINT64_MAX, 4096, start) || translate(window, bytes, 0, 0, start) ||
                translate(window, bytes, 0, 512, start) || translate(window, bytes, 0, 65537, start) ||
                translate(window, bytes, 0, 69632, start) || translate(window, window.offset, 0, 4096, start)) return 12;
        }
    }
    fclose(input);
    printf("Checked %u SHNGROOT headers and both read boundaries\n", trials);
    return trials > 25 ? 0 : 13;
}

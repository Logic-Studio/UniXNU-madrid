#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif
bool madrid_board_matches(const void *compatible, size_t bytes);
typedef bool (*MadridProperty)(void *context, const char *key, uint32_t value);
bool madrid_board_properties(MadridProperty publish, void *context);
struct MadridBootVideo {
    uint64_t base, display, stride, width, height, depth, rotation, offset, length;
};
// A geometry match does not identify the physical panel or grant ownership.
unsigned madrid_console_geometry(const struct MadridBootVideo *video);

// Borrowed, CPU-visible BGRX8888 scanout. Only a provider that has verified
// ownership, format and coherent access may supply this mapping. Never turn
// a boot_args physical address into a pointer. Keep both views pinned and
// physically disjoint while the display lock protects this generation.
enum { MADRID_BGRX8888 = 1 };
struct MadridFramebuffer {
    struct MadridBootVideo video;
    volatile uint32_t *pixels;
    uint64_t physical, bytes, generation;
    unsigned connector, format;
};
struct MadridBlit {
    const uint32_t *pixels;
    size_t bytes, stride;
    uint32_t x, y, width, height;
};
// Reject out-of-bounds rectangles in full before the first write.
bool madrid_fb_blit(const struct MadridFramebuffer *dst, uint64_t generation,
                    const struct MadridBlit *src);
#ifdef __cplusplus
}
#endif

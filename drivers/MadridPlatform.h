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
#ifdef __cplusplus
}
#endif

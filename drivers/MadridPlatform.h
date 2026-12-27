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
#ifdef __cplusplus
}
#endif

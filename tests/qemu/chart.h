#pragma once
#include <stdint.h>

// A single native-size BGRX row, only for test guests and the host oracle.
int madrid_chart_row(uint32_t *line, unsigned width, unsigned height, unsigned y);

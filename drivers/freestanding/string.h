#pragma once
#include <stddef.h>
// The pinned NativeMetal command validator needs only this declaration.
// XNU or the freestanding test guest supplies the implementation.
#ifdef __cplusplus
extern "C"
#endif
void *memcpy(void *dst, const void *src, size_t length);

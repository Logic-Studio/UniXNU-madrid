// SPDX-License-Identifier: BSD-2-Clause-Patent
// Freestanding QEMU virt probes using a private stack in the guest's 256 MiB of RAM.
#ifndef MADRID_QEMU_VIRTIO_GUEST_H
#define MADRID_QEMU_VIRTIO_GUEST_H

#include <stddef.h>
#include "virtio_mmio.h"

void *memcpy(void *dest, const void *src, size_t n) {
    for (size_t i = 0; i < n; ++i) ((uint8_t *)dest)[i] = ((const uint8_t *)src)[i];
    return dest;
}

void *memset(void *dest, int value, size_t n) {
    for (size_t i = 0; i < n; ++i) ((uint8_t *)dest)[i] = (uint8_t)value;
    return dest;
}

static void print(const char *s) {
    volatile uint32_t *uart = (volatile uint32_t *)0x09000000;
    while (*s) {
        while (uart[6] & 32) {}
        uart[0] = *s++;
    }
}

#define CHECK(expr) do { if (!(expr)) { print("FAIL " #expr "\n"); return; } } while (0)

static void probe(void);

__attribute__((used, noreturn)) void entry(void) {
    uint64_t el;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(el));
    if (el == 4) probe();
    else print("FAIL expected EL1\n");
    // PSCI SYSTEM_OFF via HVC.
    __asm__ volatile("dsb sy\nmov w0, #8\nmovk w0, #0x8400, lsl #16\nhvc #0" ::: "x0", "memory");
    for (;;) __asm__ volatile("wfi");
}

__attribute__((naked, noreturn)) void _start(void) {
    __asm__ volatile("msr daifset, #15\nmov x0, #0x4f000000\nmov sp, x0\nb entry");
}

#endif

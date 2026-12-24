/* QEMU virt only. Copy one read-only virtio-blk image into guest RAM before
 * the existing boot_args trampoline. No device command other than BLK_T_IN. */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
#define REG(off) mmio[(off)/4]
#define BARRIER() __asm__ volatile("dmb sy" ::: "memory")
#define QSIZE 8

/* Below the Madrid guest base and outside its memory window. */
__asm__(".section .text.entry,\"ax\"\n"
        ".global _start\n"
        "_start:\n"
        "mov x0, #0x41800000\n"
        "mov sp, x0\n"
        "bl load_disk\n"
        "cbnz w0, 1f\n"
        "mov x0, #0x41000000\n"
        "br x0\n"
        "1: wfe\n"
        "b 1b\n"
        ".text\n");

struct descriptor { u64 addr; u32 size; u16 flags, next; };
struct request { u32 type, reserved; u64 sector; };
struct used { u16 flags, idx; struct { u32 id, size; } elem[QSIZE]; };
struct available { u16 flags, idx, ring[QSIZE]; };

static void address(volatile u32 *mmio, u32 offset, const volatile void *ptr)
{
    REG(offset) = (u64)ptr;
    REG(offset+4) = (u64)ptr >> 32;
}

int load_disk(void)
{
    volatile u32 *mmio = 0;
    for (u64 base = 0xa000000; base < 0xa004000; base += 0x200) {
        volatile u32 *candidate = (volatile u32 *)base;
        if (candidate[0] == 0x74726976 && candidate[1] == 2 && candidate[2] == 2) {
            if (mmio) return 1;
            mmio = candidate;
        }
    }
    if (!mmio) return 2;
    REG(0x70) = 0;
    BARRIER();
    if (REG(0x70)) return 3;
    REG(0x70) = 3;
    REG(0x14) = 0;
    if (!(REG(0x10) & 32)) return 4;  /* VIRTIO_BLK_F_RO */
    REG(0x24) = 0;
    REG(0x20) = 32;
    REG(0x14) = 1;
    if (!(REG(0x10) & 1)) return 5;   /* VIRTIO_F_VERSION_1 */
    REG(0x24) = 1;
    REG(0x20) = 1;
    REG(0x70) = 11;
    BARRIER();
    if (REG(0x70) != 11) return 6;
    REG(0x30) = 0;
    if (REG(0x44) || REG(0x34) < QSIZE) return 7;
    u64 count = REG(0x100) | ((u64)REG(0x104) << 32);
    if (count != DISK_BYTES / 512) return 8;
    volatile struct descriptor table[QSIZE] __attribute__((aligned(16)));
    volatile struct used used;
    volatile struct available avail;
    volatile struct request req = {0, 0, 0};
    volatile u8 status;
    used.idx = used.flags = avail.idx = 0;
    avail.flags = 1;
    REG(0x38) = QSIZE;
    address(mmio, 0x80, table);
    address(mmio, 0x90, &avail);
    address(mmio, 0xa0, &used);
    BARRIER();
    REG(0x44) = 1;
    REG(0x70) = 15;
    const u32 chunk = 1U << 20;
    u16 i = 0;
    for (u64 offset = 0; offset < DISK_BYTES; offset += chunk, ++i) {
        u32 len = DISK_BYTES-offset < chunk ? DISK_BYTES-offset : chunk;
        req.sector = offset / 512;
        status = 255;
        table[0] = (struct descriptor){(u64)&req, sizeof(req), 1, 1};
        table[1] = (struct descriptor){DISK_BASE+offset, len, 3, 2};
        table[2] = (struct descriptor){(u64)&status, 1, 2, 0};
        avail.ring[i % QSIZE] = 0;
        BARRIER();
        avail.idx = i+1;
        BARRIER();
        REG(0x50) = 0;
        while (used.idx == i) { __asm__ volatile("yield"); }
        BARRIER();
        if (status || used.idx != i+1 || used.elem[i % QSIZE].id ||
            used.elem[i % QSIZE].size != len+1) return 9;
    }
    REG(0x70) = 0;
    BARRIER();
    return REG(0x70) ? 10 : 0;
}

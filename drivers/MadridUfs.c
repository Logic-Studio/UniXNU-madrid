// UFSHCI legacy request list. UTRDs and PRDs are little endian, UPIUs are big endian.
#include "MadridUfs.h"

enum { PAGE_BYTES = MADRID_STORAGE_PAGE, RESPONSE_BYTES = 64 };
_Static_assert(MADRID_UFS_PRDT + 16 <= PAGE_BYTES, "UFS command page");

static bool separate(uint64_t a, uint64_t n, uint64_t b, uint64_t m)
{
    return a && b && n <= UINT64_MAX-a && m <= UINT64_MAX-b && (a+n <= b || b+m <= a);
}

static void clear(uint8_t *p, uint32_t n)
{
    volatile uint8_t *out = p;
    while (n--) *out++ = 0;
}

static void put32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(value >> (8*i));
}

static void put64(uint8_t *p, uint64_t value)
{
    put32(p, (uint32_t)value);
    put32(p+4, (uint32_t)(value >> 32));
}

static bool read_command(const uint8_t cdb[16], uint32_t size)
{
    if (!size || size > PAGE_BYTES || cdb[14] || cdb[15]) return false;
    if (cdb[0] == 0x9e && cdb[1] == 0x10) {
        for (unsigned i = 2; i < 13; i++) if (cdb[i]) return false;
        return size == 32 && cdb[13] == 32;
    }
    if (cdb[0] != 0x88 || cdb[1] || cdb[10] || cdb[11] || cdb[12] ||
        size != MADRID_UFS_LBA * (uint32_t)cdb[13]) return false;
    uint64_t first = 0;
    for (unsigned i = 2; i < 10; i++) first = (first << 8) | cdb[i];
    return first <= UINT64_MAX - (cdb[13]-1u);
}

static bool isolated(const struct MadridUfsQueue *q, const void *p, uint32_t size)
{
    return separate((uintptr_t)q->descriptors, PAGE_BYTES, (uintptr_t)p, size) &&
           separate((uintptr_t)q->data, PAGE_BYTES, (uintptr_t)p, size);
}

static bool valid_response(const uint8_t *r, unsigned lun, unsigned tag)
{
    // Only a successful RESPONSE with the matching task, no exception,
    // overflow, underflow, residual count, sense bytes or extended header.
    if (r[0] != 0x21 || r[1] || r[2] != lun || r[3] != tag) return false;
    for (unsigned i = 4; i < 11; i++) if (r[i]) return false;
    if (r[11] != 0 && r[11] != 2) return false;
    for (unsigned i = 12; i < 16; i++) if (r[i]) return false;
    return !r[32] && !r[33];
}

bool madrid_ufs_receive(void *context, uint64_t generation, unsigned lun, const uint8_t cdb[16],
                        void *buffer, uint32_t bytes, struct MadridScsiResult *result)
{
    struct MadridUfsQueue *q = context;
    if (!q || !generation || q->generation != generation || q->busy || q->failed ||
        !q->submit || q->tag >= 32 || (lun != 0 && lun != 4) || !cdb || !buffer || !result ||
        !read_command(cdb, bytes)) return false;

    uint8_t *list = q->descriptors, *data = q->data;
    uint64_t list_base = q->descriptors_iova, data_base = q->data_iova;
    MadridUfsSubmit submit = q->submit;
    void *provider = q->context;
    unsigned tag = q->tag;
    if (((list_base | data_base | (uintptr_t)list | (uintptr_t)data) & (PAGE_BYTES-1)) ||
        !separate(list_base, PAGE_BYTES, data_base, PAGE_BYTES) ||
        !separate((uintptr_t)list, PAGE_BYTES, (uintptr_t)data, PAGE_BYTES) ||
        !isolated(q, q, sizeof(*q)) || !isolated(q, cdb, 16) || !isolated(q, buffer, bytes) ||
        !isolated(q, result, sizeof(*result)) ||
        !separate((uintptr_t)cdb, 16, (uintptr_t)q, sizeof(*q)) ||
        !separate((uintptr_t)cdb, 16, (uintptr_t)buffer, bytes) ||
        !separate((uintptr_t)cdb, 16, (uintptr_t)result, sizeof(*result)) ||
        !separate((uintptr_t)buffer, bytes, (uintptr_t)result, sizeof(*result)) ||
        !separate((uintptr_t)q, sizeof(*q), (uintptr_t)buffer, bytes) ||
        !separate((uintptr_t)q, sizeof(*q), (uintptr_t)result, sizeof(*result))) return false;

    q->busy = true;
    uint8_t *tr = list + tag*MADRID_UTRD_BYTES, *cmd = list + MADRID_UFS_COMMAND;
    uint8_t *rsp = list + MADRID_UFS_RESPONSE, *prd = list + MADRID_UFS_PRDT;
    clear(tr, MADRID_UTRD_BYTES);
    clear(cmd, 1024+16);
    clear(data, bytes);
    put32(tr, 0x15000000u);   // UFS storage, device-to-host, completion interrupt
    tr[8] = 15;               // OCS invalid until hardware completes this slot
    put64(tr+16, list_base+MADRID_UFS_COMMAND);
    put32(tr+24, (128u << 16) | (RESPONSE_BYTES/4));
    put32(tr+28, (256u << 16) | 1u);
    cmd[0] = 1;
    cmd[1] = 0x40;
    cmd[2] = (uint8_t)lun;
    cmd[3] = (uint8_t)tag;
    cmd[14] = (uint8_t)(bytes >> 8);
    cmd[15] = (uint8_t)bytes;
    for (unsigned i = 0; i < 16; ++i) cmd[16+i] = cdb[i];
    put64(prd, data_base);
    put32(prd+12, bytes-1);

    if (!submit(provider, generation, tag, bytes)) {
        // The provider may still own these two pages. Do not touch them.
        q->failed = true;
        q->busy = false;
        return false;
    }
    bool ok = q->busy && !q->failed && generation == q->generation && tag == q->tag &&
              q->submit == submit && q->context == provider &&
              list == q->descriptors && data == q->data && list_base == q->descriptors_iova &&
              data_base == q->data_iova && !tr[8] && valid_response(rsp, lun, tag);
    if (ok) {
        for (uint32_t i = 0; i < bytes; i++) ((uint8_t *)buffer)[i] = data[i];
        *result = (struct MadridScsiResult){generation, bytes, lun, 0, 0, 0};
    }
    clear(data, bytes);
    clear(tr, MADRID_UTRD_BYTES);
    clear(cmd, 1024+16);
    q->failed = !ok;
    q->busy = false;
    return ok;
}

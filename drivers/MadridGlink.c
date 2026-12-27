// Read-only GLINK native v1 data path. Wire definitions follow the Qualcomm
// SMEM transport and native framing. No shared-memory writes or allocations.
#include "MadridGlink.h"
#include "MadridWiring.inc"

static const struct MadridGlinkPool pools[] = MADRID_GLINK;
enum {
    DESCRIPTOR = 478, RX_FIFO = 480, DESCRIPTOR_BYTES = 32,
    DATA = 9, CONTINUATION = 12, HEADER = 16, ALIGNMENT = 8
};

static bool equals(const char *name, size_t length, const char *expected, size_t bytes)
{
    if (!name || length != bytes) return false;
    for (size_t i = 0; i < bytes; ++i) if (name[i] != expected[i]) return false;
    return true;
}

const struct MadridGlinkPool *madrid_glink_pool(unsigned peer, unsigned client, unsigned signal,
                                               const char *name, size_t length, size_t capacity)
{
    unsigned service;
    if (equals(name, length, "IPCRTR", sizeof("IPCRTR"))) service = MADRID_IPCRTR;
    else if (equals(name, length, "adsp_apps", sizeof("adsp_apps"))) service = MADRID_ADSP_APPS;
    else return NULL;
    for (size_t i = 0; i < sizeof(pools)/sizeof(pools[0]); ++i) {
        const struct MadridGlinkPool *p = &pools[i];
        if (p->peer == peer && p->client == client && p->signal == signal &&
            p->service == service && p->bytes == capacity) return p;
    }
    return NULL;
}

static bool separate(const void *one, size_t n, const void *two, size_t m)
{
    const uintptr_t a = (uintptr_t)one, b = (uintptr_t)two;
    return a && b && n <= UINTPTR_MAX-a && m <= UINTPTR_MAX-b && (a+n <= b || b+m <= a);
}

static bool valid(const struct MadridGlinkGrant *g, size_t capacity)
{
    if (!g || !g->link_epoch || !g->client_epoch || !g->first_sequence ||
        !g->remote_channel || !g->local_intent) return false;
    for (size_t i = 0; i < sizeof(pools)/sizeof(pools[0]); ++i)
        if (&pools[i] == g->pool) return capacity == pools[i].bytes;
    return false;
}

bool madrid_glink_arm(struct MadridGlinkRx *rx, const struct MadridGlinkGrant *g,
                       uint8_t *buffer, size_t capacity)
{
    if (!rx || rx->grant.pool || !valid(g, capacity) || !separate(rx, sizeof(*rx), g, sizeof(*g)) ||
        !separate(rx, sizeof(*rx), buffer, capacity) ||
        !separate(g, sizeof(*g), buffer, capacity)) return false;
    *rx = (struct MadridGlinkRx){
        .grant = {g->pool, g->link_epoch, g->client_epoch, g->first_sequence,
                  g->local_intent, g->remote_channel},
        .buffer = buffer, .capacity = capacity
    };
    return true;
}

static uint16_t little16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (uint16_t)p[1] << 8);
}

static uint32_t little32(const uint8_t *p)
{
    return little16(p) | (uint32_t)little16(p+2) << 16;
}

// Called only for lengths strictly smaller than the FIFO. Avoid overflowing
// a 32-bit offset when the record is split across the end of a long ring.
static uint32_t advance(uint32_t offset, uint32_t count, uint32_t bytes)
{
    const uint32_t end = bytes - offset;
    return count < end ? offset + count : count - end;
}

static void copy_ring(const uint8_t *fifo, uint32_t bytes, uint32_t at, uint8_t *dest, uint32_t n)
{
    const uint32_t first = n < bytes-at ? n : bytes-at;
    for (uint32_t i = 0; i < first; ++i) dest[i] = fifo[at+i];
    for (uint32_t i = first; i < n; ++i) dest[i] = fifo[i-first];
}

static bool isolated(const struct MadridGlinkRx *rx, const void *ptr, size_t bytes)
{
    return separate(rx, sizeof(*rx), ptr, bytes) && separate(rx->buffer, rx->capacity, ptr, bytes);
}

enum MadridGlinkResult madrid_glink_receive(struct MadridGlinkRx *rx,
                                             const struct MadridGlinkSnapshot *s)
{
    if (!rx || !s || !valid(&rx->grant, rx->capacity) || rx->consumed ||
        (rx->copied && !rx->left) || rx->copied > rx->capacity ||
        rx->left > rx->capacity-rx->copied || s->link_epoch != rx->grant.link_epoch ||
        s->sequence < rx->grant.first_sequence || s->sequence <= rx->sequence)
        return MADRID_GLINK_REJECT;
    const struct MadridGlinkPool *p = rx->grant.pool;
    if (s->peer != p->peer || s->client != p->client || s->signal != p->signal ||
        s->descriptor_item != DESCRIPTOR || s->fifo_item != RX_FIFO ||
        s->descriptor_bytes != DESCRIPTOR_BYTES || s->fifo_bytes < HEADER+2*ALIGNMENT ||
        s->fifo_bytes > UINT32_MAX || s->fifo_bytes % ALIGNMENT ||
        !isolated(rx, s, sizeof(*s)) || !isolated(rx, s->descriptor, s->descriptor_bytes) ||
        !isolated(rx, s->fifo, s->fifo_bytes) ||
        !separate(s->descriptor, s->descriptor_bytes, s->fifo, s->fifo_bytes))
        return MADRID_GLINK_REJECT;

    const uint32_t size = (uint32_t)s->fifo_bytes;
    const uint32_t tail = little32(s->descriptor+8), head = little32(s->descriptor+12);
    if (tail >= size || head >= size || (tail|head) % ALIGNMENT) return MADRID_GLINK_REJECT;
    const uint32_t available = head >= tail ? head-tail : size-tail+head;
    if (!available) return MADRID_GLINK_WAIT;
    uint8_t header[HEADER];
    copy_ring(s->fifo, size, tail, header, available < HEADER ? ALIGNMENT : HEADER);
    const uint16_t cmd = little16(header);
    if ((cmd != DATA && cmd != CONTINUATION) || little16(header+2) != rx->grant.remote_channel ||
        little32(header+4) != rx->grant.local_intent) return MADRID_GLINK_OTHER;
    if (available < HEADER) return MADRID_GLINK_WAIT;
    const uint32_t part = little32(header+8), left = little32(header+12);
    if (!part || part > rx->capacity-rx->copied || left > rx->capacity-rx->copied-part ||
        ((cmd == DATA) != (rx->copied == 0)) ||
        (cmd == CONTINUATION && part+left != rx->left)) return MADRID_GLINK_REJECT;
    const uint32_t span = (HEADER+part+ALIGNMENT-1) & ~(ALIGNMENT-1u);
    if (span > size-ALIGNMENT) return MADRID_GLINK_REJECT;
    if (span > available) return MADRID_GLINK_WAIT;

    copy_ring(s->fifo, size, advance(tail, HEADER, size), rx->buffer+rx->copied, part);
    rx->copied += part;
    rx->left = left;
    rx->next_tail = advance(tail, span, size);
    rx->sequence = s->sequence;
    return left ? MADRID_GLINK_FRAGMENT : MADRID_GLINK_COMPLETE;
}

const uint8_t *madrid_glink_take(struct MadridGlinkRx *rx, uint64_t link_epoch,
                                 uint64_t client_epoch, unsigned peer, unsigned service)
{
    if (!rx || !valid(&rx->grant, rx->capacity) || rx->consumed || !rx->copied ||
        rx->copied > rx->capacity || rx->left || !rx->buffer ||
        rx->grant.pool->peer != peer || rx->grant.pool->service != service ||
        rx->grant.link_epoch != link_epoch || rx->grant.client_epoch != client_epoch) return NULL;
    rx->consumed = true;
    return rx->buffer;
}

#include "MadridPcm.h"
#include "MadridGlink.h"
#include "MadridWiring.inc"

_Static_assert(MADRID_AUDIO_CHANNELS == MADRID_PCM_CHANNELS, "ODM speaker count");
_Static_assert(MADRID_AUDIO_RATE == NATIVE_IOA2_RATE, "NativeIOA2 sample rate");
_Static_assert(MADRID_PCM_TRANSFER <= MADRID_PCM_PAGE, "one page per period");
_Static_assert((NATIVE_IOA2_RING_FRAMES & (NATIVE_IOA2_RING_FRAMES-1)) == 0, "ring geometry");
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "S32_LE output");

#define READ(field) __atomic_load_n(&(field), __ATOMIC_ACQUIRE)
#define RING_BYTES (2 * NATIVE_IOA2_RING_FRAMES * sizeof(int16_t))

// GPR v0, six-word header, no timestamp or metadata extension.
// Linux v6.18 include/linux/soc/qcom/apr.h and sound/soc/qcom/qdsp6/audioreach.h.
enum { APPS = 3, ADSP = 2, WRITE_V2 = 0x0400100a, DONE_V2 = 0x05001004 };

static void put32(uint8_t *to, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i) to[i] = (uint8_t)(value >> (8*i));
}

static uint32_t get32(const uint8_t *from)
{
    uint32_t v = 0;
    for (unsigned i = 0; i < 4; ++i) v |= (uint32_t)from[i] << (8*i);
    return v;
}

static bool separate(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x && y && an <= UINTPTR_MAX-x && bn <= UINTPTR_MAX-y &&
           (x+an <= y || y+bn <= x);
}

static bool current(const struct MadridPcm *s, uint64_t generation)
{
    if (!s || !generation || generation != s->graph.generation || s->failed || !s->io) return false;
    const struct NativeIOA2SharedState *io = s->io;
    return READ(io->published) == 1 && READ(io->output_epoch) == s->epoch &&
           READ(io->speaker_anchor_host) == s->anchor && READ(io->speaker_running) == 1 &&
           !READ(io->receiver_running) && READ(io->wanted_route) == NATIVE_IOA2_ROUTE_SPEAKER &&
           READ(io->active_route) == NATIVE_IOA2_ROUTE_SPEAKER && READ(io->speaker_ring) == s->ring;
}

bool madrid_pcm_glink(struct MadridPcm *s, uint64_t generation, struct MadridGlinkRx *rx,
                      uint64_t link_epoch)
{
    if (!current(s, generation)) return false;
    const uint8_t *reply = madrid_glink_take(rx, link_epoch, generation, MADRID_ADSP, MADRID_ADSP_APPS);
    return reply && madrid_pcm_complete(s, generation, reply, rx->copied);
}

static bool format(const struct MadridPcmGraph *g)
{
    if (!g || !g->generation || !g->app_port || !g->writer_iid || !g->map_handle ||
        g->rx != MADRID_AUDIO_RX || g->rate != MADRID_AUDIO_RATE || g->bits != 32 ||
        g->channels != MADRID_PCM_CHANNELS || !g->order_confirmed ||
        !g->calibrated || !g->protection_active || !madrid_tfa_ready(g->amps, 3) ||
        g->amps[0].profile != 0) return false;
    unsigned slots = 0;
    for (unsigned i = 0; i < MADRID_PCM_CHANNELS; ++i) {
        const struct MadridPcmChannel *c = &g->matrix[i];
        const struct MadridTfaRoute *amp = madrid_tfa_route(g->amps[0].i2c, c->address);
        if (!amp || amp->slot >= 3) return false;
        int64_t a = c->left, b = c->right;
        const int64_t sum = (a < 0 ? -a : a) + (b < 0 ? -b : b);
        if (!sum || sum > 32768) return false;
        slots |= 1u << amp->slot;
    }
    // Support only an explicitly mapped, low 32-bit, nonsecure audio IOVA.
    const uint64_t limit = UINT64_C(1) << 32;
    return slots == 7 && g->pool && !((uintptr_t)g->pool % MADRID_PCM_PAGE) &&
           g->pool_bytes && g->pool_bytes <= MADRID_PCM_PAGE * MADRID_PCM_MAX_PAGES &&
           !(g->pool_bytes % MADRID_PCM_PAGE) && !(g->iova % MADRID_PCM_PAGE) &&
           g->iova >= MADRID_AUDIO_IOVA_MIN && g->iova < limit && g->pool_bytes <= limit-g->iova;
}

bool madrid_pcm_open(struct MadridPcm *s, const struct NativeIOA2SharedState *io,
                     const struct MadridPcmGraph *g, uint64_t initial)
{
    if (!s || s->graph.generation || !io || !format(g) || initial > UINT64_MAX-MADRID_PCM_FRAMES)
        return false;
    const int16_t *ring = READ(io->speaker_ring);
    if ((uintptr_t)ring % NATIVE_IOA2_RING_PAGE_BYTES ||
        !separate(g->pool, g->pool_bytes, ring, RING_BYTES) ||
        !separate(g->pool, g->pool_bytes, s, sizeof(*s)) ||
        !separate(g->pool, g->pool_bytes, io, sizeof(*io)) ||
        !separate(g->pool, g->pool_bytes, g, sizeof(*g)) ||
        !separate(s, sizeof(*s), ring, RING_BYTES) || !separate(s, sizeof(*s), io, sizeof(*io))) return false;
    struct MadridPcm start = {
        .graph = *g, .io = io, .ring = ring, .epoch = READ(io->output_epoch),
        .anchor = READ(io->speaker_anchor_host), .cursor = initial, .last_client = initial
    };
    if (!start.epoch || !start.anchor || !current(&start, g->generation)) return false;
    *s = start;
    return true;
}

// S16 stereo -> S32_LE, Q15 calibration matrix and Q15 IOA2 gain.
// The row norm bound leaves just one positive edge to saturate (+2^31).
static int32_t mix(int16_t left, int16_t right, const struct MadridPcmChannel *row, uint32_t gain)
{
    int64_t sample = (int64_t)left * row->left + (int64_t)right * row->right;
    sample = sample * gain / 16384;
    if (sample > INT32_MAX) return INT32_MAX;
    if (sample < INT32_MIN) return INT32_MIN;
    return (int32_t)sample;
}

bool madrid_pcm_prepare(struct MadridPcm *s, uint64_t generation, void *packet, size_t bytes)
{
    if (!current(s, generation) || s->staged || bytes != MADRID_GPR_WRITE_BYTES ||
        s->sequence == UINT32_MAX || s->cursor > UINT64_MAX-MADRID_PCM_FRAMES) return false;
    const struct MadridPcmGraph *g = &s->graph;
    if (!separate(packet, bytes, g->pool, g->pool_bytes) || !separate(packet, bytes, s, sizeof(*s)) ||
        !separate(packet, bytes, s->io, sizeof(*s->io)) || !separate(packet, bytes, s->ring, RING_BYTES))
        return false;
    const unsigned pages = (unsigned)(g->pool_bytes / MADRID_PCM_PAGE);
    unsigned slot = 0;
    while (slot < pages && s->pending[slot]) ++slot;
    if (slot == pages) return false;
    const uint32_t volume = READ(s->io->speaker_volume);
    const uint64_t writer = native_ioa2_client_output_pos(NATIVE_IOA2_ROUTE_SPEAKER);
    if (volume > 100 || writer < s->last_client || writer < s->cursor ||
        writer - s->cursor < MADRID_PCM_FRAMES || writer - s->cursor > NATIVE_IOA2_RING_FRAMES) return false;
    const uint32_t gain = native_ioa2_volume_q15(volume);
    const unsigned offset = slot * MADRID_PCM_PAGE;
    int32_t *page = g->pool + offset / 4;
    for (unsigned i = 0; i < MADRID_PCM_FRAMES; ++i) {
        const unsigned at = ((s->cursor+i) & (NATIVE_IOA2_RING_FRAMES-1)) * 2;
        int16_t left = READ(s->ring[at]), right = READ(s->ring[at+1]);
        for (unsigned c = 0; c < MADRID_PCM_CHANNELS; ++c)
            page[MADRID_PCM_CHANNELS*i+c] = mix(left, right, g->matrix+c, gain);
    }
    for (unsigned i = MADRID_PCM_TRANSFER/4; i < MADRID_PCM_PAGE/4; ++i) page[i] = 0;
    const uint64_t after = native_ioa2_client_output_pos(NATIVE_IOA2_ROUTE_SPEAKER);
    if (after < writer || after-s->cursor > NATIVE_IOA2_RING_FRAMES ||
        !current(s, generation) || READ(s->io->speaker_volume) != volume) {
        for (unsigned i = 0; i < MADRID_PCM_TRANSFER/4; ++i) page[i] = 0;
        return false;
    }
    uint8_t *p = packet;
    const uint32_t token = ++s->sequence;
    put32(p, (MADRID_GPR_WRITE_BYTES << 8) | 0x60);
    put32(p+4, ADSP | (APPS << 8));
    put32(p+8, g->app_port);
    put32(p+12, g->writer_iid);
    put32(p+16, token);
    put32(p+20, WRITE_V2);
    put32(p+24, (uint32_t)g->iova + offset);
    put32(p+28, 0);
    put32(p+32, g->map_handle);
    put32(p+36, MADRID_PCM_TRANSFER);
    for (size_t i = 40; i < bytes; ++i) p[i] = 0;
    s->pending[slot] = token;
    s->staged = token;
    s->staged_volume = volume;
    s->cursor += MADRID_PCM_FRAMES;
    s->last_client = after;
    return true;
}

// The ring may already have wrapped by a retry. The copied page is pinned,
// but a stop, route switch or gain change invalidates its contents. Never
// let a later change back to the original value resume a rejected request.
bool madrid_pcm_ready(struct MadridPcm *s, uint64_t generation, uint32_t token)
{
    if (!s || !generation || s->graph.generation != generation || !token || s->staged != token)
        return false;
    if (!current(s, generation) || READ(s->io->speaker_volume) != s->staged_volume) {
        s->failed = true;
        return false;
    }
    return true;
}

bool madrid_pcm_sent(struct MadridPcm *s, uint64_t generation, uint32_t token)
{
    if (!madrid_pcm_ready(s, generation, token)) return false;
    s->submitted += MADRID_PCM_FRAMES;
    s->staged = s->staged_volume = 0;
    return true;
}

bool madrid_pcm_complete(struct MadridPcm *s, uint64_t generation, const void *packet, size_t bytes)
{
    if (!current(s, generation) || !packet || bytes != MADRID_GPR_DONE_BYTES) return false;
    const uint8_t *p = packet;
    const struct MadridPcmGraph *g = &s->graph;
    if (get32(p) != ((MADRID_GPR_DONE_BYTES << 8) | 0x60) || get32(p+4) != (APPS | (ADSP << 8)) ||
        get32(p+8) != g->writer_iid || get32(p+12) != g->app_port || get32(p+20) != DONE_V2 ||
        get32(p+28) || get32(p+32) != g->map_handle || get32(p+40) || get32(p+44) || get32(p+48))
        return false;
    const uint32_t address = get32(p+24), token = get32(p+16);
    if (!token || address % MADRID_PCM_PAGE || address < g->iova || address-g->iova >= g->pool_bytes)
        return false;
    const unsigned slot = (unsigned)((address-g->iova)/MADRID_PCM_PAGE);
    if (s->pending[slot] != token || s->staged == token) return false;
    if (get32(p+36) || get32(p+52)) {
        s->failed = true;
        return false;
    }
    s->pending[slot] = 0;
    return true;
}

bool madrid_pcm_progress(struct MadridPcm *s, uint64_t generation, uint64_t frames, uint64_t host)
{
    if (!current(s, generation) || host <= s->anchor || host <= s->last_tick ||
        frames <= s->played || frames > s->submitted) return false;
    s->played = frames;
    s->last_tick = host;
    native_ioa2_on_output_dma(NATIVE_IOA2_ROUTE_SPEAKER, frames, host);
    return true;
}

bool madrid_pcm_close(struct MadridPcm *s, uint64_t generation, bool quiesced)
{
    if (!s || !generation || s->graph.generation != generation || !quiesced) return false;
    // Pool ownership returns only after DMA and all callbacks have drained.
    volatile int32_t *page = s->graph.pool;
    for (size_t i = 0; i < s->graph.pool_bytes / sizeof(*page); ++i) page[i] = 0;
    *s = (struct MadridPcm){0};
    return true;
}

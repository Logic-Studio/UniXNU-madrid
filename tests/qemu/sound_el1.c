// SPDX-License-Identifier: BSD-2-Clause-Patent
// Bare EL1 Madrid PCM -> virtio-sound playback. Test graph only, no ADSP or microphones.
#include "MadridPcm.h"
#include "virtio_guest.h"

enum {
    SOUND = 25, CONTROL = 0, TX = 2, S_OK = 0x8000,
    INFO = 0x100, SET_PARAMS, PREPARE, RELEASE, START, STOP,
    S16 = 5, RATE_48000 = 7, PERIOD = MADRID_PCM_FRAMES * 4,
    GENERATION = 1, PERIODS = 10
};

static volatile struct vq_small queues[4];
static struct { uint32_t stream; int16_t samples[2 * MADRID_PCM_FRAMES]; } tx;
static _Alignas(MADRID_PCM_PAGE) int32_t pool[MADRID_PCM_PAGE / 4];
static _Alignas(MADRID_PCM_PAGE) int16_t ring[2 * NATIVE_IOA2_RING_FRAMES];
static uint64_t produced;

// No physical APPS IOVA, graph or amplifier state is changed. The synthetic
// provider mirrors the three-channel fixture in tests/pcm.cpp.
static const struct MadridPcmGraph graph = {
    GENERATION, 1, 2, 3, 4, 48000, 3, 32, true, true, true,
    {{0xa8c000, 0x34, 0, 0, true}, {0xa8c000, 0x35, 2, 0, true}, {0xa8c000, 0x36, 1, 0, true}},
    {{0x34, 32768, 0}, {0x36, 0, 32768}, {0x35, 16384, 16384}},
    0x18000000, pool, sizeof(pool)
};
static const struct NativeIOA2SharedState io = {
    .speaker_ring = ring, .speaker_anchor_host = 100, .speaker_running = 1, .published = 1,
    .wanted_route = NATIVE_IOA2_ROUTE_SPEAKER, .active_route = NATIVE_IOA2_ROUTE_SPEAKER,
    .output_epoch = 1, .speaker_volume = 100
};
static struct MadridPcm pcm;

uint64_t native_ioa2_client_output_pos(uint32_t route) {
    return route == NATIVE_IOA2_ROUTE_SPEAKER ? produced : 0;
}

static int exchange(uintptr_t dev, unsigned kind, const void *data, unsigned bytes,
                    volatile uint32_t *reply, unsigned reply_bytes) {
    volatile struct vq_small *q = &queues[kind];
    for (unsigned i = 0; i < reply_bytes/4; ++i) reply[i] = 0;
    q->desc[0].address = (uintptr_t)data;
    q->desc[0].length = bytes;
    q->desc[0].flags = 1; // NEXT
    q->desc[0].next = 1;
    q->desc[1].address = (uintptr_t)reply;
    q->desc[1].length = reply_bytes;
    q->desc[1].flags = 2; // WRITE
    vq_post(dev, kind, q, 0);
    // QEMU 8.2 reports only the four-byte status for PCM_INFO even when it
    // writes the full payload. Require the capability fields below either way.
    unsigned minimum = kind == CONTROL ? 4 : reply_bytes;
    if (!vq_complete(q, minimum, reply_bytes)) return 0;
    unsigned reported = q->used.ring[(q->avail.index - 1) % VQ_DEPTH].length;
    if (reported != minimum && reported != reply_bytes) return 0;
    vq_write(dev, 0x64, vq_read(dev, 0x60));
    return reply[0] == S_OK;
}

static int control(uintptr_t dev, uint32_t code) {
    uint32_t req[] = {code, 0};
    volatile uint32_t reply;
    return exchange(dev, CONTROL, req, sizeof(req), &reply, sizeof(reply));
}

static int period(uintptr_t dev, unsigned n) {
    for (int i = 0; i < MADRID_PCM_FRAMES; ++i) {
        unsigned slot = (produced + i) % NATIVE_IOA2_RING_FRAMES;
        ring[2*slot] = (i % 48 - 24)*128 + (int)n*8;
        ring[2*slot + 1] = (i % 32 - 16)*128 - (int)n*8;
    }
    produced += MADRID_PCM_FRAMES;
    uint32_t cmd[MADRID_GPR_WRITE_BYTES/4];
    if (!madrid_pcm_prepare(&pcm, GENERATION, cmd, sizeof(cmd))) return 0;
    // The virtual output is stereo. Fold Madrid's third fixture channel into both sides.
    for (unsigned i = 0; i < MADRID_PCM_FRAMES; ++i) {
        int64_t center = pool[3*i + 2];
        tx.samples[2*i] = (int16_t)((pool[3*i] + center) / 131072);
        tx.samples[2*i + 1] = (int16_t)((pool[3*i + 1] + center) / 131072);
    }
    volatile uint32_t status[2];
    if (!madrid_pcm_sent(&pcm, GENERATION, cmd[4]) ||
        !exchange(dev, TX, &tx, sizeof(tx), status, sizeof(status))) return 0;
    // Release the test provider's GPR page only after the actual MMIO completion.
    // An acknowledgement does not advance an IOA2 physical playback clock.
    uint32_t done[MADRID_GPR_DONE_BYTES/4] = {
        (MADRID_GPR_DONE_BYTES << 8) | 0x60, 0x203, cmd[3], cmd[2], cmd[4], 0x05001004,
        cmd[6], cmd[7], cmd[8]
    };
    return madrid_pcm_complete(&pcm, GENERATION, done, sizeof(done));
}

static void probe(void) {
    uintptr_t dev = vq_find(SOUND, 0);
    CHECK(dev && !vq_find(SOUND, 1));
    CHECK(vq_negotiate(dev, 0, 0) && vq_read(dev, 0x104) >= 1);
    for (unsigned i = 0; i < 4; ++i) {
        volatile struct vq_small *q = &queues[i];
        CHECK(vq_setup(dev, i, VQ_DEPTH, q->desc, &q->avail, &q->used));
    }
    CHECK(vq_ready(dev));
    uint32_t query[] = {INFO, 0, 1, 32};
    volatile uint32_t reply[9];
    CHECK(exchange(dev, CONTROL, query, sizeof(query), reply, sizeof(reply)));
    CHECK((reply[3] & (1u << S16)) && (reply[5] & (1u << RATE_48000)));
    CHECK(!(reply[7] & 255) && ((reply[7] >> 8) & 255) <= 2 && ((reply[7] >> 16) & 255) >= 2);
    uint32_t params[] = {SET_PARAMS, 0, 4*PERIOD, PERIOD, 0, 2 | (S16 << 8) | (RATE_48000 << 16)};
    CHECK(exchange(dev, CONTROL, params, sizeof(params), reply, 4));
    CHECK(control(dev, PREPARE));
    CHECK(madrid_pcm_open(&pcm, &io, &graph, 0));
    CHECK(control(dev, START));
    for (unsigned n = 0; n < PERIODS; ++n) {
        CHECK(period(dev, n));
        print("PCM period\n");
    }
    // The WAV sink drains asynchronously after the final TX completion.
    uint64_t until = vq_ticks() + vq_hz()/10;
    while (vq_ticks() < until) {}
    CHECK(control(dev, STOP));
    CHECK(control(dev, RELEASE));
    CHECK(pcm.submitted == PERIODS*MADRID_PCM_FRAMES && !pcm.pending[0]);
    CHECK(madrid_pcm_close(&pcm, GENERATION, true));
    vq_write(dev, 0x70, 0);
    print("Madrid VirtIO sound PASS\n");
}

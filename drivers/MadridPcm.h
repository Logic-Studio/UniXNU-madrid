#pragma once
#include "Madrid.h"

#ifdef __cplusplus
extern "C" {
#endif

enum {
    MADRID_PCM_FRAMES = 480,         // 10 ms at 48 kHz
    MADRID_PCM_CHANNELS = 3,
    MADRID_PCM_TRANSFER = MADRID_PCM_FRAMES * MADRID_PCM_CHANNELS * 4,
    MADRID_PCM_PAGE = 16384, MADRID_PCM_MAX_PAGES = 4,
    MADRID_GPR_WRITE_BYTES = 68, MADRID_GPR_DONE_BYTES = 56,
};

// Matrix rows in provider-confirmed stream order, not I2C or PM3 order.
// Each row scales the two signed NativeIOA2 inputs by a signed Q15 pair.
struct MadridPcmChannel {
    uint8_t address;
    int32_t left, right;
};

// Only for an already running, speaker-protected AudioReach graph accepting
// this interleaved format. The provider owns a coherent APPS SMMU mapping
// for the complete, private page pool and verifies its physical isolation.
struct MadridPcmGraph {
    uint64_t generation;
    uint32_t app_port, writer_iid, map_handle;
    uint32_t rx, rate, channels, bits;
    bool calibrated, protection_active, order_confirmed;
    struct MadridTfaStatus amps[3];
    struct MadridPcmChannel matrix[3];
    uint64_t iova;
    int32_t *pool;
    size_t pool_bytes;
};

struct MadridPcm {
    struct MadridPcmGraph graph;
    const struct NativeIOA2SharedState *io;
    const int16_t *ring;
    uint64_t anchor, cursor, submitted, played, last_tick, last_client;
    uint32_t epoch, sequence, pending[MADRID_PCM_MAX_PAGES];
    uint32_t staged, staged_volume;
    bool failed;
};

// One serialized owner. Pin the IOA2 stream, ring, map and calibrated graph
// until the transport is quiescent. Start from zeroed state and change the
// graph generation on every rebind. The initial frame is an absolute cursor.
bool madrid_pcm_open(struct MadridPcm *stream, const struct NativeIOA2SharedState *io,
                     const struct MadridPcmGraph *graph, uint64_t initial_frame);
// Prepare leases a single page without advancing the DMA limit. Recheck
// its token before each transmission, then report the full GPR publication
// exactly once. The GLINK adapter owns these calls when bound to a stream.
// Failed streams need a quiescent close and a new graph generation.
bool madrid_pcm_prepare(struct MadridPcm *stream, uint64_t generation, void *packet, size_t bytes);
bool madrid_pcm_ready(struct MadridPcm *stream, uint64_t generation, uint32_t token);
bool madrid_pcm_sent(struct MadridPcm *stream, uint64_t generation, uint32_t token);
bool madrid_pcm_complete(struct MadridPcm *stream, uint64_t generation, const void *packet, size_t bytes);
struct MadridGlinkRx;
bool madrid_pcm_glink(struct MadridPcm *stream, uint64_t generation, struct MadridGlinkRx *rx,
                      uint64_t link_epoch);
// A write acknowledgement releases a buffer. Only an independently measured
// hardware frame counter can advance the IOA2 clock.
bool madrid_pcm_progress(struct MadridPcm *stream, uint64_t generation, uint64_t frames, uint64_t host);
bool madrid_pcm_close(struct MadridPcm *stream, uint64_t generation, bool quiesced);

#ifdef __cplusplus
}
#endif

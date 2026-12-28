#pragma once
#include "MadridGlink.h"

#ifdef __cplusplus
extern "C" {
#endif
struct MadridPcm;
struct MadridSensors;
struct MadridQshRoute;

// One serialized provider per negotiated ADSP channel. Use fresh zeroed,
// off-stack storage on each link/client restart. Discard the object only
// after the provider, graph, DMA and all callbacks have quiesced.
struct MadridGlinkChannel {
    const struct MadridGlinkPool *pool;
    uint64_t link_epoch, client_epoch, first_sequence;
    uint16_t local, remote;
    bool reuse;
};

// Host resource limits, independent of locally advertised RX slots.
enum { MADRID_TX_INTENTS = 32, MADRID_TX_PACKET = 2048 };
struct MadridGlinkIntent {
    uint32_t id, bytes;
    bool busy;
};
struct MadridGlinkTx {
    struct MadridGlinkChannel channel;
    struct MadridGlinkIntent intents[MADRID_TX_INTENTS];
    uint64_t sequence;
    uint32_t count, next_tail, active, length, sent;
    bool publishing;
    uint8_t storage[16 + MADRID_TX_PACKET];
    struct MadridPcm *pcm;
    uint32_t pcm_token;
    bool aborted;
};

struct MadridGlinkWrite {
    uint32_t head, next_head, size, first;
    // Contiguous, already padded record. Write first bytes at head and
    // the remainder at offset zero. Valid only for this synchronous call.
    const uint8_t *record;
};

// The provider holds its transport lock, validates its live head/epoch,
// orders the copied data before publishing next_head and notifies the peer.
// False means no publication. A partial or uncertain commit requires a
// quiescent restart. No shared memory is mapped by this driver.
typedef bool (*MadridGlinkCommit)(void *context, const struct MadridGlinkSnapshot *snapshot,
                                  const struct MadridGlinkWrite *write);

bool madrid_glink_tx_open(struct MadridGlinkTx *tx, const struct MadridGlinkChannel *channel);
// All snapshots for this channel share one increasing sequence. Only a
// COMPLETE control command authorizes committing next_tail on the RX FIFO.
enum MadridGlinkResult madrid_glink_tx_control(struct MadridGlinkTx *tx, uint64_t client_epoch,
                                               const struct MadridGlinkSnapshot *snapshot);
// Acquire one remote intent for the entire typed request before touching
// PCM state. Pin the stream until COMPLETE or a quiescent shutdown.
// A GLINK RX_DONE never releases the AudioReach data page.
bool madrid_glink_tx_pcm(struct MadridGlinkTx *tx, uint64_t generation, struct MadridPcm *pcm);
bool madrid_glink_tx_qsh(struct MadridGlinkTx *tx, uint32_t generation, const struct MadridSensors *hub,
                         const struct MadridQshRoute *route, unsigned conn,
                         const uint8_t *request, uint32_t bytes, bool confirm);
// WAIT preserves the unsent portion. FRAGMENT commits one prefix. COMPLETE
// leaves the intent busy until the matching remote RX_DONE[_W_REUSE].
// ABORT means the PCM page was invalidated. Even the last fragment may
// have reached the peer. Quiesce graph, link and callbacks before close.
enum MadridGlinkResult madrid_glink_tx_pump(struct MadridGlinkTx *tx, uint64_t client_epoch,
                                            const struct MadridGlinkSnapshot *snapshot,
                                            MadridGlinkCommit commit, void *context);

#ifdef __cplusplus
}
#endif

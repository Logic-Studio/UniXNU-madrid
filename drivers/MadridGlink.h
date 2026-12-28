#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { MADRID_IPCRTR = 1, MADRID_ADSP_APPS = 2 };
struct MadridGlinkPool {
    uint16_t peer, client, signal, service, bytes, slots;
};

// Provider-owned GLINK v1 channel with receive intents. The channel name
// includes the final NUL. Slots are counts, never intent or channel IDs.
const struct MadridGlinkPool *madrid_glink_pool(unsigned peer, unsigned client, unsigned signal,
                                               const char *name, size_t length, size_t capacity);

struct MadridGlinkGrant {
    const struct MadridGlinkPool *pool;
    uint64_t link_epoch, client_epoch, first_sequence;
    uint32_t local_intent;
    uint16_t remote_channel;
};

// One immutable, coherent copy per command. The provider supplies the actual
// FIFO length from SMEM, orders head against data and serializes all readers.
// This code never dereferences a physical address or modifies either SMEM item.
struct MadridGlinkSnapshot {
    uint64_t link_epoch, sequence;
    uint16_t peer, client, signal, descriptor_item, fifo_item;
    const uint8_t *descriptor, *fifo;
    size_t descriptor_bytes, fifo_bytes;
};

struct MadridGlinkRx {
    struct MadridGlinkGrant grant;
    uint8_t *buffer;
    size_t capacity;
    uint64_t sequence;
    uint32_t copied, left, next_tail;
    bool consumed;
};

enum MadridGlinkResult {
    MADRID_GLINK_REJECT, MADRID_GLINK_WAIT, MADRID_GLINK_OTHER,
    MADRID_GLINK_FRAGMENT, MADRID_GLINK_COMPLETE, MADRID_GLINK_ABORT
};

// Use one zeroed state and one private, pinned buffer per advertised intent.
// On shutdown or restart quiesce callbacks, discard partial messages and
// issue fresh grants with a new link epoch. A reused intent also requires a
// new sequence floor. The owner controls SMEM tail publication and RX_DONE.
bool madrid_glink_arm(struct MadridGlinkRx *rx, const struct MadridGlinkGrant *grant,
                       uint8_t *buffer, size_t capacity);
// Only FRAGMENT and COMPLETE authorize next_tail. OTHER leaves unrelated
// channels, intent IDs and control commands for the provider's dispatcher.
enum MadridGlinkResult madrid_glink_receive(struct MadridGlinkRx *rx,
                                             const struct MadridGlinkSnapshot *snapshot);
// A complete message may be passed to its service exactly once, even if
// the inner packet is malformed. The view expires with the grant.
const uint8_t *madrid_glink_take(struct MadridGlinkRx *rx, uint64_t link_epoch,
                                 uint64_t client_epoch, unsigned peer, unsigned service);

#ifdef __cplusplus
}
#endif

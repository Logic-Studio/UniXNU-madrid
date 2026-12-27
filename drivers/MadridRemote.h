#pragma once
#include "Madrid.h"

#ifdef __cplusplus
extern "C" {
#endif

// The provider serializes snapshots, starts with zero state for each peer and
// clears it after a link reset. Sequence is a local capture counter, not SMEM.
struct MadridSmp2pState {
    uint64_t sequence;
    uint32_t levels, rising, falling;
    uint16_t processor, entries, index;
    bool ssr_feature, ssr_level, baseline;
};

// Accept only a stable private copy of the inbound v1 SMEM item. Both the first
// observation and a restart toggle establish levels without synthesizing IRQs.
// Invalid snapshots leave the previous valid state unchanged. No SMEM write,
// restart acknowledgement, PAS command or RF operation is performed.
bool madrid_smp2p_observe(struct MadridSmp2pState *state, unsigned processor,
                          unsigned client, unsigned signal, unsigned item, uint64_t sequence,
                          const uint8_t *bytes, size_t length);

#ifdef __cplusplus
}
#endif

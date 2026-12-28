#pragma once
#include "MadridScanout.h"
#include "native_metal/fence_contract.h"

// Per-connector, serialized provider-owned state. No mapping or GPU commands.
// Open zero-initialized storage for one display and one producer timeline.
// Preserve independent resource ownership through release, including after a
// failed copy. No command bytes are trusted as evidence of actual completion.
struct MadridMetalChannel {
    unsigned connector, hz;
    uint64_t panel_id, address_generation;
    NmFenceToken completed;
    uint64_t batch, producer;
    NmResourceDescriptor texture;
    bool occupied, acquired;
};

extern "C" {
bool madrid_metal_open(MadridMetalChannel *channel, uint32_t chip, unsigned connector, uint64_t panel_id,
                       unsigned hz, uint64_t address_generation, const NmFenceToken *current);
// The trusted resource registry supplies batch_id, resource and producer.
// The batch must be a kernel-readable copy. Never pass a user-space pointer.
bool madrid_metal_queue(MadridMetalChannel *channel, uint64_t batch_id, const NmResourceDescriptor *resource,
                        const NmFenceToken *producer, const void *batch, size_t bytes);
bool madrid_metal_complete(MadridMetalChannel *channel, const NmFenceToken *completed);
// The returned texture is borrowed through retire. Discard the view before
// releasing its storage. Only the provider may signal display retirement.
bool madrid_metal_acquire(MadridMetalChannel *channel, MadridScanout *out);
bool madrid_metal_retire(MadridMetalChannel *channel, const NmRetireRecord *released);
bool madrid_metal_close(MadridMetalChannel *channel);
}

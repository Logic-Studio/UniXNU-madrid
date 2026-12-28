#include "MadridMetal.h"
#include "MadridAdreno.h"
#include "native_metal/command_batch.h"

namespace {
// Canonical PresentDrawable with one explicit production fence. Reject
// rendering, arbitrary payloads, event BO references and implicit waits.
struct Batch {
    NmCommandBatchHeader header;
    NmCommandRecord wait, present;
    NmResourceDescriptor texture;
    NmRelocEntry relocation;
    NmFenceDependency dependency;
};
static_assert(sizeof(Batch) == 384 && offsetof(Batch, texture) == 240 &&
              offsetof(Batch, relocation) == 320 && offsetof(Batch, dependency) == 352, "NativeMetal v1.2");

bool sameTimeline(const NmFenceToken &a, const NmFenceToken &b)
{
    return a.backend_kind == NM_BACKEND_XNU_ADRENO && b.backend_kind == a.backend_kind &&
           a.ctx_id && a.ctx_id == b.ctx_id && a.generation && a.generation == b.generation;
}

// Both frozen ABI records are fully initialized and have no padding.
template <class T> bool sameRecord(const T &a, const T &b)
{
    const auto *left = reinterpret_cast<const uint8_t *>(&a);
    const auto *right = reinterpret_cast<const uint8_t *>(&b);
    for (size_t i = 0; i < sizeof(T); ++i)
        if (left[i] != right[i]) return false;
    return true;
}

bool command(const NmCommandRecord &r, unsigned op, unsigned resources)
{
    return r.opcode == op && r.flags == NM_CMD_FLAG_SAFE_SPLIT_POINT && !r.pass_id &&
           !r.resource_start && r.resource_count == resources && !r.payload_offset && !r.payload_bytes;
}

bool accepted(const Batch &b, uint64_t addressGeneration, uint64_t batch, const NmResourceDescriptor &texture,
              const NmFenceToken &producer)
{
    const auto &h = b.header;
    if (h.backend_kind != NM_BACKEND_XNU_ADRENO || h.abi_minor != NM_COMMAND_BATCH_ABI_MINOR ||
        h.feature_bits || h.flags != NM_BATCH_FLAG_RELEASE_NO_SAMPLING || h.reserved || h.batch_id != batch ||
        h.command_count != 2 || h.resource_count != 1 || h.reloc_count != 1 || h.fence_count != 1 ||
        h.commands_offset != offsetof(Batch, wait) || h.resources_offset != offsetof(Batch, texture) ||
        h.relocs_offset != offsetof(Batch, relocation) || h.fences_offset != offsetof(Batch, dependency) ||
        h.payload_offset != sizeof(Batch) || h.payload_bytes ||
        nm_command_batch_validate(reinterpret_cast<const uint8_t *>(&b), sizeof(b), addressGeneration) != NM_EMIT_OK)
        return false;

    const auto &w = b.wait.inline_args;
    const auto &p = b.present.inline_args;
    const auto &r = b.relocation;
    return command(b.wait, NM_CMD_WAIT_FENCE, 0) && command(b.present, NM_CMD_PRESENT_SCANOUT, 1) &&
           b.dependency.op_kind == NM_FENCE_OP_WAIT && b.dependency.stage_mask == NM_STAGE_ALL_COMMANDS &&
           sameRecord(b.dependency.token, producer) &&
           !w[0] && w[1] == producer.value && !w[2] && !w[3] && w[4] == NM_STAGE_ALL_COMMANDS &&
           sameRecord(b.texture, texture) && p[0] == texture.gpu_addr.va && p[1] == texture.width &&
           p[2] == texture.height && p[3] == texture.stride_bytes && p[4] == texture.pixel_format &&
           r.command_index == 1 && !r.resource_index && !r.offset_in_resource &&
           r.expected_va == texture.gpu_addr.va && r.access_flags == 1 && !r.reserved;
}
}

extern "C" bool madrid_metal_open(MadridMetalChannel *c, uint32_t chip, unsigned connector, uint64_t panel,
                                   unsigned hz, uint64_t generation, const NmFenceToken *current)
{
    if (!c || c->connector || !current || chip != MADRID_ADRENO_850_V2 || !generation ||
        !sameTimeline(*current, *current) || !madrid_dsi_timing(connector, panel, hz)) return false;
    *c = {connector, hz, panel, generation, *current, 0, 0, {}, false, false};
    return true;
}

extern "C" bool madrid_metal_queue(MadridMetalChannel *c, uint64_t id, const NmResourceDescriptor *resource,
                                    const NmFenceToken *producer, const void *bytes, size_t length)
{
    if (!c || !c->connector || c->occupied || !id || id <= c->batch || !resource || !producer ||
        !sameTimeline(c->completed, *producer) || producer->value <= c->producer ||
        !bytes || length != sizeof(Batch)) return false;
    Batch b;
    memcpy(&b, bytes, sizeof(b)); // no alignment requirement on the wire copy
    if (!accepted(b, c->address_generation, id, *resource, *producer)) return false;
    const auto &t = b.texture;
    NGPMode mode{};
    if (t.visibility.cpu_access_mask != 3 || t.visibility.gpu_access_mask != 3 ||
        t.gpu_addr.align_bytes < 16384 || t.stride_bytes % 256 ||
        !madrid_metal_scanout(c->connector, c->panel_id, c->hz, MADRID_ADRENO_850_V2,
                              c->address_generation, &t, &mode) ||
        mode.bytes != ((mode.stride * mode.height + 16383) & ~UINT64_C(16383))) return false;
    c->batch = id;
    c->producer = b.dependency.token.value;
    c->texture = t;
    c->occupied = true;
    return true;
}

extern "C" bool madrid_metal_complete(MadridMetalChannel *c, const NmFenceToken *completed)
{
    if (!c || !c->connector || !completed || !sameTimeline(c->completed, *completed) ||
        completed->value <= c->completed.value) return false;
    c->completed.value = completed->value;
    return true;
}

extern "C" bool madrid_metal_acquire(MadridMetalChannel *c, MadridScanout *out)
{
    if (!c || !c->occupied || c->acquired || !out || c->completed.value < c->producer) return false;
    *out = {c->connector, c->hz, c->panel_id, c->producer, c->completed.value, &c->texture};
    c->acquired = true;
    return true;
}

extern "C" bool madrid_metal_retire(MadridMetalChannel *c, const NmRetireRecord *released)
{
    if (!c || !c->occupied || !c->acquired || !released || !sameTimeline(c->completed, released->fence) ||
        released->fence.value != c->producer || !sameRecord(released->resource_token, c->texture.token))
        return false;
    c->acquired = c->occupied = false;
    c->texture = {};
    return true;
}

extern "C" bool madrid_metal_close(MadridMetalChannel *c)
{
    if (!c || !c->connector || c->occupied) return false;
    *c = {};
    return true;
}

#include "MadridRemote.h"
#include "MadridWiring.inc"

struct MadridRoute { uint16_t peer, client, signal, inbound; };
static const struct MadridRoute routes[] = MADRID_SMP2P;

static const struct MadridRoute *route(unsigned processor, unsigned client, unsigned signal)
{
    for (size_t i = 0; i < sizeof(routes)/sizeof(routes[0]); ++i)
        if (routes[i].peer == processor && routes[i].client == client && routes[i].signal == signal)
            return &routes[i];
    return NULL;
}

/* The IPCC client identifies the remote. Only decode a kernel SMP2P input bit,
 * never treat the separate watchdog IRQ as a bit or acknowledge a signal here. */
enum MadridRemoteEvent madrid_smp2p_event(unsigned processor, unsigned client, unsigned signal, unsigned bit)
{
    if (!route(processor, client, signal))
        return MADRID_REMOTE_UNKNOWN;
    switch (bit) {
    case 0: return MADRID_REMOTE_FATAL;
    case 1: return MADRID_REMOTE_READY;
    case 2: return MADRID_REMOTE_HANDOVER;
    case 3: return MADRID_REMOTE_STOP_ACK;
    case 7: return MADRID_REMOTE_SHUTDOWN_ACK;
    default: return MADRID_REMOTE_UNKNOWN;
    }
}

static uint16_t little16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (uint16_t)p[1] << 8);
}

static uint32_t little32(const uint8_t *p)
{
    return (uint32_t)little16(p) | (uint32_t)little16(p + 2) << 16;
}

static bool kernel_name(const uint8_t *field)
{
    static const char expected[] = "slave-kernel";
    for (size_t i = 0; i < sizeof(expected); ++i)
        if (field[i] != (uint8_t)expected[i]) return false;
    return true;
}

bool madrid_smp2p_observe(struct MadridSmp2pState *state, unsigned processor,
                          unsigned client, unsigned signal, unsigned item, uint64_t sequence,
                          const uint8_t *bytes, size_t length)
{
    // v1 SMEM wire format, see Linux drivers/soc/qcom/smp2p.c. Each slot is
    // 16 bytes of name and a little-endian 32-bit level. No aligned casts.
    enum { header = 20, slot = 20, slots = 16, wire = header + slot * slots };
    const struct MadridRoute *link = route(processor, client, signal);
    if (!state || !link || item != link->inbound || !bytes || (length != wire && length != wire+4) ||
        sequence <= state->sequence || (state->sequence && state->processor != processor)) return false;
    if (little32(bytes) != 0x504d5324 || bytes[4] != 1 || little16(bytes+8) != processor ||
        little16(bytes+10) != 0 || little16(bytes+12) != slots) return false;
    const uint32_t features = little32(bytes+4) >> 8, flags = little32(bytes+16);
    const uint16_t count = little16(bytes+14);
    if (!count || count > slots || (features & ~1u) || (flags & ~3u) || (!features && flags)) return false;
    unsigned found = slots;
    for (unsigned i = 0; i < count; ++i) {
        if (!kernel_name(bytes + header + i*slot)) continue;
        if (found != slots) return false;
        found = i;
    }
    if (found == slots) return false;
    const bool ssr = (flags & 1u) != 0;
    const bool baseline = !state->sequence || ssr != state->ssr_level;
    if (state->sequence && state->ssr_feature != (bool)features) return false;
    if (!baseline && (found != state->index || count < state->entries)) return false;
    const uint32_t levels = little32(bytes + header + found*slot + 16) & 0x8fu;
    const uint32_t changed = baseline ? 0 : levels ^ state->levels;
    *state = (struct MadridSmp2pState){
        .sequence = sequence, .levels = levels, .rising = changed & levels, .falling = changed & ~levels,
        .processor = link->peer, .entries = count, .index = (uint16_t)found,
        .ssr_feature = features != 0, .ssr_level = ssr, .baseline = baseline
    };
    return true;
}

#include "Madrid.h"
#include "MadridFirmware.h"
#include "MadridWiring.inc"

static const struct MadridTfaRoute routes[] = MADRID_TFA_ROUTES;
static const struct MadridFile files[] = MADRID_AUDIO_FILES;
_Static_assert(sizeof(routes) / sizeof(*routes) == 3, "three PM3 devices required");
_Static_assert(sizeof(files) / sizeof(*files) == 3, "PM3 and both RAM candidates required");

const struct MadridTfaRoute *madrid_tfa_route(uint32_t i2c, unsigned address)
{
    if (i2c != madrid_audio_node(0)->i2c) return NULL;
    for (size_t i = 0; i < 3; ++i)
        if (routes[i].address == address) return &routes[i];
    return NULL;
}

/* Before publishing a speaker, require the provider to confirm calibration,
 * firmware loading and playback readiness on each physical address. The
 * diagnostic and standby profiles must never be selected as a stereo group. */
bool madrid_tfa_ready(const struct MadridTfaStatus *amps, size_t count)
{
    if (!amps || count != 3) return false;
    unsigned mask = 0;
    for (size_t i = 0; i < count; ++i) {
        const struct MadridTfaStatus *amp = amps + i;
        const struct MadridTfaRoute *route = madrid_tfa_route(amp->i2c, amp->address);
        if (!route || !amp->ready || route->slot != amp->slot || amp->slot >= 3 ||
            (amp->profile != 0 && amp->profile != 8) || amp->profile != amps[0].profile) return false;
        mask |= 1u << amp->slot;
    }
    return mask == 7;
}

bool madrid_audio_identity(unsigned type, size_t bytes, const uint8_t digest[32])
{
    return type < sizeof(files) / sizeof(*files) && madrid_file_identity(&files[type], bytes, digest);
}

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] << 8 | p[1]);
}

/* Awinic uses one-based waveform numbers and inclusive end addresses.
 * Check the entire directory before returning even a single result. This
 * parser identifies spans only. It cannot select firmware or program RAM. */
bool madrid_aw_waveform(const void *data, size_t bytes, unsigned wave, struct MadridWaveform *out)
{
    if (!data || !out || !wave || bytes < 9 || bytes > UINT16_MAX) return false;
    const uint8_t *p = (const uint8_t *)data;
    unsigned base = be16(p + 2), next = be16(p + 5), limit = base + (unsigned)bytes - 4;
    if (base != 0x800 || limit > 0x10000 || next <= base + 1 || next >= limit ||
        (next - base - 1) % 4) return false;
    unsigned count = (next - base - 1) / 4;
    if (count > 127 || wave > count) return false;
    uint32_t sum = 0;
    for (size_t i = 2; i < bytes; ++i) sum += p[i];
    if ((uint16_t)sum != be16(p)) return false;
    struct MadridWaveform selected = {0};
    for (unsigned i = 1; i <= count; ++i) {
        unsigned start = be16(p + 4*i + 1), end = be16(p + 4*i + 3);
        if (start != next || end < start || end >= limit) return false;
        if (i == wave) {
            selected.ram_address = (uint16_t)start;
            selected.file_offset = (uint16_t)(4 + start - base);
            selected.length = (uint16_t)(end - start + 1);
        }
        next = end + 1;
    }
    if (next != limit) return false;
    *out = selected;
    return true;
}

#ifdef MADRID_KERNEL
bool madrid_audio_check(unsigned type, const void *data, size_t bytes)
{
    if (type >= sizeof(files) / sizeof(*files) || !madrid_file_check(&files[type], data, bytes)) return false;
    struct MadridWaveform first;
    return type == MADRID_TFA_PM3 || madrid_aw_waveform(data, bytes, 1, &first);
}
#endif

#include "Madrid.h"
#include "MadridPlatform.h"
#include "MadridAdreno.h"

static bool token(const char *text, size_t length, const char *expected)
{
    size_t i = 0;
    while (i < length && expected[i] && text[i] == expected[i]) ++i;
    return i == length && !expected[i];
}

bool madrid_board_matches(const void *compatible, size_t bytes)
{
    const char *text = compatible;
    if (!text || !bytes || bytes > 512 || text[bytes-1]) return false;
    unsigned seen = 0;
    for (size_t start = 0, i = 0; i < bytes; ++i) {
        if (text[i]) continue;
        const size_t size = i - start;
        if (!size) return false;
        const char *value = text + start;
        unsigned bit = 0;
        if (token(value, size, "V57AP")) bit = 1;
        if (token(value, size, "iPhone18,3")) bit = 2;
        if (token(value, size, "xiaomi,madrid")) bit = 4;
        if (token(value, size, "qcom,art")) bit = 8;
        if (token(value, size, "qcom,sm8975")) bit = 16;
        if (token(value, size, "AppleARM")) bit = 32;
        if (!bit || (seen & bit) || (start == 0 && bit != 1)) return false;
        seen |= bit;
        start = i+1;
    }
    return seen == 63;
}

unsigned madrid_console_geometry(const struct MadridBootVideo *video)
{
    if (!video || !video->base || video->base % 4 || video->display != 1 ||
        video->depth != 32 || video->rotation || video->offset ||
        video->stride % 4 || video->stride > UINT32_MAX)
        return 0;
    for (unsigned connector = MADRID_DSI1; connector <= MADRID_DSI2; ++connector) {
        const struct MadridPanel *p = madrid_panel(connector);
        if (p && video->width == p->width && video->height == p->height &&
            video->stride >= 4u * p->width &&
            (!video->length || (video->length >= video->stride * p->height &&
                                video->base <= UINT64_MAX - video->length)) &&
            video->base <= UINT64_MAX - video->stride * p->height)
            return connector;
    }
    return 0;
}

/* Only immutable board facts are advertised. Keep ownership of regulator,
 * MMIO and bus setup with the providers that can check a live handoff. */
bool madrid_board_properties(MadridProperty publish, void *context)
{
    const struct MadridPanel *front = madrid_panel(MADRID_DSI1);
    const struct MadridPanel *rear = madrid_panel(MADRID_DSI2);
    const struct MadridAudioNode *amp = madrid_audio_node(0);
    const struct MadridAudioNode *motor = madrid_audio_node(3);
    const struct MadridGpuTopology *gpu = madrid_gen8_topology(MADRID_ADRENO_850_V2);
    if (!publish || !front || !rear || !amp || !motor || !gpu) return false;
    return publish(context, "CPUPageBytes", 16384) && publish(context, "GPUPageBytes", 4096) &&
           publish(context, "GPUChipID", gpu->chip) &&
           publish(context, "GPUTBUAddressBits", gpu->tbu_bits) &&
           publish(context, "GPUTBUPorts", gpu->tbu_ports) &&
           publish(context, "GPUPageTableLevels", gpu->levels) &&
           publish(context, "GPUUserStreamID", gpu->user_sid) &&
           publish(context, "GPULPACStreamID", gpu->lpac_sid) &&
           publish(context, "GMUStreamID", gpu->gmu_sid) &&
           publish(context, "DSI1Width", front->width) && publish(context, "DSI1Height", front->height) &&
           publish(context, "DSI1TouchChip", front->chip) && publish(context, "DSI1TouchSPI", front->spi) &&
           publish(context, "DSI2Width", rear->width) && publish(context, "DSI2Height", rear->height) &&
           publish(context, "DSI2TouchChip", rear->chip) && publish(context, "DSI2TouchSPI", rear->spi) &&
           publish(context, "AmplifierBus", amp->i2c) && publish(context, "ActuatorBus", motor->i2c);
}

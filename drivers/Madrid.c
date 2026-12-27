#include "Madrid.h"
#include "MadridAdreno.h"
#include "MadridWiring.inc"

static const struct MadridPanel panels[] = MADRID_PANELS;
static const struct MadridDsiTiming timings[] = MADRID_TIMINGS;
static const struct MadridDsiMode modes[] = MADRID_DSI_MODES;
static const uint8_t phy_timing[][14] = MADRID_DSI_PHY;
static const struct MadridAudioNode audio[] = MADRID_AUDIO;
static const struct MadridCamera cameras[] = MADRID_CAMERAS;
static const struct MadridCameraModule modules[] = MADRID_CAMERA_MODULES;
static const struct MadridVideoContext video[] = MADRID_VIDEO;

const struct MadridPanel *madrid_panel(unsigned connector)
{
    if (connector != MADRID_DSI1 && connector != MADRID_DSI2) return NULL;
    return &panels[connector - 1];
}

const struct MadridDsiMode *madrid_dsi_mode(unsigned connector, unsigned hz)
{
    for (size_t i = 0; i < sizeof(modes) / sizeof(*modes); ++i)
        if (modes[i].connector == connector && modes[i].hz == hz) return &modes[i];
    return NULL;
}

static const struct MadridDsiTiming *link_timing(const struct MadridDsiMode *mode, uint64_t panel_id)
{
    if (!mode) return NULL;
    unsigned connector = mode->connector;
    const struct MadridPanel *p = madrid_panel(connector);
    if (!p || !mode->hz) return NULL;
    const struct MadridDsiTiming *t = &timings[connector - 1];
    if ((panel_id >> 32) != t->id_hi || (uint32_t)panel_id != t->id_lo ||
        (unsigned)t->slice_w * t->slices != p->width || !t->slice_h ||
        !t->row_alignment || t->row_alignment % t->slice_h || p->height % t->row_alignment ||
        t->phy != connector-1 || t->component_bits * 3 != t->source_bpp ||
        t->transfer_us > 1000000u / mode->hz) return NULL;
    return t;
}

const struct MadridDsiTiming *madrid_dsi_timing(unsigned connector, uint64_t panel_id, unsigned hz)
{
    return link_timing(madrid_dsi_mode(connector, hz), panel_id);
}

bool madrid_dsi_transfer(unsigned connector, uint64_t panel_id, unsigned hz,
                         unsigned x, unsigned y, unsigned width, unsigned height,
                         struct MadridDsiTransfer *out)
{
    if (!out) return false;
    *out = (struct MadridDsiTransfer){0};
    const struct MadridDsiMode *mode = madrid_dsi_mode(connector, hz);
    const struct MadridDsiTiming *t = link_timing(mode, panel_id);
    const struct MadridPanel *p = madrid_panel(connector);
    if (!t || !width || !height || x >= p->width || y >= p->height ||
        width > p->width-x || height > p->height-y) return false;
    // Only the primary accepts a single ROI, in full-width bands. The rear
    // uses one full-frame region even for a single pixel of damage.
    unsigned unit = t->row_alignment;
    unsigned top = y - y % unit;
    unsigned rows = (y + height + unit - 1) / unit * unit - top;
    unsigned chunk = ((unsigned)t->slice_w * t->compressed_bpp + 7) / 8;
    if (!chunk || chunk > UINT16_MAX / t->slices) return false;
    out->first_row = (uint16_t)top;
    out->rows = (uint16_t)rows;
    out->chunk_bytes = (uint16_t)chunk;
    out->line_bytes = (uint16_t)(chunk * t->slices);
    out->payload_bytes = rows * out->line_bytes;
    out->hz = mode->hz;
    out->mode_index = mode->cell;
    for (size_t i = 0; i < sizeof(out->phy_timing); ++i)
        out->phy_timing[i] = phy_timing[t->phy][i];
    return true;
}

/* The side of rotation must be supplied by calibration. Never silently mirror a panel. */
bool madrid_touch(unsigned connector, unsigned chip, unsigned rotation,
                  unsigned x, unsigned y, struct MadridPoint *point)
{
    const struct MadridPanel *p = madrid_panel(connector);
    if (!point || !p || p->chip != chip || x >= p->x_count || y >= p->y_count) return false;
    if (connector == MADRID_DSI1 && rotation == MADRID_NATIVE) {
        *point = (struct MadridPoint){ x, y };
    } else if (connector == MADRID_DSI2 && rotation == MADRID_CW) {
        *point = (struct MadridPoint){ p->width - 1 - y, x };
    } else if (connector == MADRID_DSI2 && rotation == MADRID_CCW) {
        *point = (struct MadridPoint){ y, p->height - 1 - x };
    } else {
        return false;
    }
    return true;
}

int madrid_spi_probe(unsigned connector, uint32_t controller, bool clocks_running, struct geni_spi *spi)
{
    const struct MadridPanel *p = madrid_panel(connector);
    if (!p || !spi || controller != p->spi || !clocks_running) return GENI_ERR_NODEV;
    int error = geni_spi_read_info(spi);
    if (error) return error;
    if (spi->info.protocol != GENI_PROTO_SPI) return GENI_ERR_PROTO;
    if (spi->info.fifo_disabled || !spi->info.tx_fifo_depth) return GENI_ERR_NOTSUP;
    return 0;
}

const struct MadridCamera *madrid_camera(unsigned index)
{
    return index < sizeof(cameras) / sizeof(*cameras) ? &cameras[index] : NULL;
}

const struct MadridCameraModule *madrid_camera_match(const struct MadridCameraIdentity *identity)
{
    if (!identity) return NULL;
    for (size_t i = 0; i < sizeof(modules) / sizeof(*modules); ++i) {
        const struct MadridCameraModule *module = &modules[i];
        const struct MadridCamera *cam = madrid_camera(module->slot);
        if (cam && cam->i2c == identity->i2c && cam->address == identity->address &&
            cam->csiphy == identity->csiphy && module->variant == identity->variant &&
            module->id_register == identity->id_register && module->sensor_id == identity->sensor_id)
            return module;
    }
    return NULL;
}

bool madrid_flash_matches(unsigned index, unsigned flash)
{
    const struct MadridCamera *cam = madrid_camera(index);
    return cam && flash && cam->flash == flash;
}

/* All rear cameras share a single PMH0101 emitter. A lease protects its owner,
 * including against a delayed release after the same sensor starts a new request.
 * Thermal approval, hardware timeout and final power-off remain provider duties. */
static uint64_t flash_lease;
uint64_t madrid_flash_claim(const struct MadridCameraIdentity *identity, unsigned flash,
                            unsigned microamp, unsigned timeout_us)
{
    const struct MadridCameraModule *module = madrid_camera_match(identity);
    if (!module || flash != module->flash || !madrid_flash_matches(module->slot, flash) ||
        !microamp || microamp > 500000 ||
        !timeout_us || timeout_us > 300000) return 0;
    uint64_t old = __atomic_load_n(&flash_lease, __ATOMIC_ACQUIRE);
    if ((old & 7) || old > UINT64_MAX - 15) return 0;
    uint64_t lease = (old + 8) | (module->slot + 1);
    return __atomic_compare_exchange_n(&flash_lease, &old, lease, false,
                                       __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) ? lease : 0;
}

bool madrid_flash_release(uint64_t token)
{
    if (!(token & 7)) return false;
    uint64_t idle = token & ~UINT64_C(7);
    return __atomic_compare_exchange_n(&flash_lease, &token, idle, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
}

/* Reject out-of-window or cross-context VIDC buffers before any provider may submit them. */
bool madrid_video_buffer(unsigned type, unsigned sid, uint64_t iova, uint64_t length)
{
    if (type >= sizeof(video) / sizeof(*video) || !length || (iova | length) % 4096) return false;
    const struct MadridVideoContext *c = &video[type];
    return (sid == c->first_sid || sid == c->alternate_sid) && iova >= c->begin &&
           iova < c->end && length <= c->end - iova;
}

struct MadridVideoLimit {
    uint16_t min_w, min_h, max_w, max_h, alignment;
    uint32_t min_blocks, max_blocks, min_bps, max_bps, min_rate, max_rate, min_fps, max_fps;
};
static const struct MadridVideoLimit limits[] = MADRID_VIDEO_LIMITS;
_Static_assert(sizeof(limits) / sizeof(*limits) == MADRID_VIDEO_MODE_COUNT, "VIDC modes");

/* Only ordinary nonsecure modes shared by all four Art v2 XML variants.
 * This is an admission check, not a performance estimate or codec provider. */
bool madrid_video_format(const struct MadridVideoFormat *format)
{
    if (!format || format->mode >= MADRID_VIDEO_MODE_COUNT || !format->fps_denominator) return false;
    const struct MadridVideoLimit *l = &limits[format->mode];
    const uint32_t w = format->width, h = format->height;
    const bool normal = w >= l->min_w && w <= l->max_w && h >= l->min_h && h <= l->max_h;
    const bool swapped = h >= l->min_w && h <= l->max_w && w >= l->min_h && w <= l->max_h;
    if ((!normal && !swapped) || w % l->alignment || h % l->alignment ||
        format->bitrate < l->min_rate || format->bitrate > l->max_rate) return false;
    // Bound the dimensions before rounding. Preserve fractional frame rates.
    const uint64_t blocks = ((w+15)/16) * ((h+15)/16);
    const uint64_t n = format->fps_numerator, d = format->fps_denominator;
    return blocks >= l->min_blocks && blocks <= l->max_blocks &&
           n >= d*l->min_fps && n <= d*l->max_fps &&
           n*blocks >= d*l->min_bps && n*blocks <= d*l->max_bps;
}

/* A single non-empty job needs control, bitstream and pixel mappings in
 * that order. Their address spaces are independent. The provider still
 * checks the pixel layout, buffer ownership and firmware session. */
bool madrid_video_request(const struct MadridVideoFormat *format,
                          const struct MadridVideoMapping *maps, size_t count)
{
    if (!maps || count != sizeof(video)/sizeof(*video) || !madrid_video_format(format)) return false;
    for (size_t i = 0; i < count; ++i) {
        const struct MadridVideoMapping *m = &maps[i];
        if (!madrid_video_buffer((unsigned)i, m->sid, m->iova, m->mapped) ||
            !m->bytes || m->offset > m->mapped || m->bytes > m->mapped - m->offset) return false;
    }
    return true;
}

const struct MadridAudioNode *madrid_audio_node(unsigned index)
{
    return index < sizeof(audio) / sizeof(*audio) ? &audio[index] : NULL;
}

bool madrid_audio_config(struct NativeIOA2Config *cfg, const struct MadridTfaStatus *amps, size_t count,
                         const struct NativeIOA2ActuatorOps *motor)
{
    if (!cfg || !madrid_tfa_ready(amps, count)) return false;
    if (motor && (!motor->start || !motor->enqueue_sample || !motor->cancel)) return false;
    native_ioa2_config_init_defaults(cfg);
    cfg->manufacturer = "Xiaomi";
    cfg->endpoint_mask = NATIVE_IOA2_EP_SPEAKER;
    cfg->enable_actuator = motor != NULL;
    cfg->actuator_ops = motor;
    /* Do not advertise firmware readiness before an Awinic backend confirms it. */
    cfg->publish_ahs_ready = false;
    return true;
}

/* The PCM backend owns both the long-lived state and actuator operations. No auto-start. */
int madrid_audio_publish(struct NativeIOA2SharedState *state, const struct MadridTfaStatus *amps, size_t count,
                         const struct NativeIOA2ActuatorOps *motor,
                         void (*route)(void *, uint32_t, bool), void *context)
{
    struct NativeIOA2Config cfg;
    if (!state || !route || !madrid_audio_config(&cfg, amps, count, motor)) return -1;
    cfg.on_endpoint_active = route;
    cfg.on_endpoint_active_ctx = context;
    return native_ioa2_audio_publish_into(&cfg, state);
}

/* Message IDs overlap between QSH services. Bind each stream to a discovered SUID. */
bool madrid_qsh_event(const SscSuid *expected, const SscSuid *sender, const SscEvent *event,
                      bool proximity, struct MadridSample *last)
{
    if (!expected || !sender || (!expected->low && !expected->high) ||
        ssc_suid_equal(expected, &ssc_suid_lookup) || !ssc_suid_equal(expected, sender) ||
        !event || !event->payload || !event->length || !last || event->timestamp <= last->ticks)
        return false;
    struct MadridSample next = { .ticks = event->timestamp };
    if (proximity) {
        SscProximityEvent e;
        if ((event->msg_id != SSC_MSG_PROXIMITY_EVENT && event->msg_id != SSC_MSG_PROXIMITY_RECURRENT) ||
            ssc_parse_proximity_event(event->payload, event->length, &e) ||
            (e.type != SSC_PROXIMITY_NEAR && e.type != SSC_PROXIMITY_FAR) ||
            e.status < 1 || e.status > 3) return false;
        next.values[0] = (uint32_t)e.type;
    } else {
        SscSensorEvent e;
        if (event->msg_id != SSC_MSG_SENSOR_EVENT ||
            ssc_parse_sensor_event(event->payload, event->length, &e) ||
            e.status < 1 || e.status > 3 || e.count != 3 || e.more) return false;
        for (unsigned i = 0; i < 3; ++i) {
            if ((e.data[i] & 0x7f800000u) == 0x7f800000u) return false;
            next.values[i] = e.data[i];
        }
    }
    *last = next;
    return true;
}

/* Allocate nothing and never install a context. Map only complete CPU-owned pages. */
ArmSmmu4KStatus madrid_gpu_tables(uint32_t chip, const ArmSmmu4KConfig *cfg,
                                  const ArmSmmu4KRange *ranges, size_t count,
                                  uint64_t *tables, size_t capacity, ArmSmmu4KResult *result)
{
    if (!result) return ArmSmmu4KArgument;
    *result = (ArmSmmu4KResult){0};
    const struct MadridGpuTopology *topology = madrid_gen8_topology(chip);
    if (!topology || topology->levels != 3) return ArmSmmu4KUnsupported;
    if (!ranges || !count || !cfg || !tables || count > cfg->leaf_budget / 4)
        return ArmSmmu4KArgument;
    /* The Art v2 GPU FDT explicitly requires three levels of 4 KiB translation. */
    if (cfg->input_bits < 32 || cfg->input_bits > 12u + 9u * topology->levels ||
        cfg->input_bits > topology->tbu_bits) return ArmSmmu4KUnsupported;
    for (size_t i = 0; i < count; ++i) {
        const ArmSmmu4KRange *r = &ranges[i];
        if (!r->bytes || (r->physical | r->bytes) % 16384 || r->iova % 4096 ||
            (r->permissions & (ArmSmmu4KExecute | ArmSmmu4KPrivileged)))
            return ArmSmmu4KBadRange;
    }
    return ArmSmmu4KBuild(cfg, ranges, count, tables, capacity, result);
}

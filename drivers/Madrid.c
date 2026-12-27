#include "Madrid.h"
#include "MadridWiring.inc"

static const struct MadridPanel panels[] = MADRID_PANELS;
static const struct MadridAudioNode audio[] = MADRID_AUDIO;
static const struct MadridCamera cameras[] = MADRID_CAMERAS;

const struct MadridPanel *madrid_panel(unsigned connector)
{
    if (connector != MADRID_DSI1 && connector != MADRID_DSI2) return NULL;
    return &panels[connector - 1];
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

bool madrid_flash_matches(unsigned index, unsigned flash)
{
    const struct MadridCamera *cam = madrid_camera(index);
    return cam && flash && cam->flash == flash;
}

const struct MadridAudioNode *madrid_audio_node(unsigned index)
{
    return index < sizeof(audio) / sizeof(*audio) ? &audio[index] : NULL;
}

bool madrid_audio_config(struct NativeIOA2Config *cfg, unsigned ready_amplifiers,
                         const struct NativeIOA2ActuatorOps *motor)
{
    if (!cfg || ready_amplifiers != 0x7) return false;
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
int madrid_audio_publish(struct NativeIOA2SharedState *state, unsigned ready_amplifiers,
                         const struct NativeIOA2ActuatorOps *motor,
                         void (*route)(void *, uint32_t, bool), void *context)
{
    struct NativeIOA2Config cfg;
    if (!state || !route || !madrid_audio_config(&cfg, ready_amplifiers, motor)) return -1;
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
        if (event->msg_id != SSC_MSG_PROXIMITY_EVENT ||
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
    if (chip != 0x44051401) return ArmSmmu4KUnsupported;
    if (!ranges || !count || !cfg || !tables || count > cfg->leaf_budget / 4)
        return ArmSmmu4KArgument;
    for (size_t i = 0; i < count; ++i) {
        const ArmSmmu4KRange *r = &ranges[i];
        if (!r->bytes || (r->physical | r->bytes) % 16384 || r->iova % 4096 ||
            (r->permissions & (ArmSmmu4KExecute | ArmSmmu4KPrivileged)))
            return ArmSmmu4KBadRange;
    }
    return ArmSmmu4KBuild(cfg, ranges, count, tables, capacity, result);
}

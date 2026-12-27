#include <stddef.h>
#include "MadridSensorHid.h"
#include "MadridWiring.inc"

static const struct MadridSscSource sources[] = MADRID_SSC_SOURCES;
enum { SOURCE_COUNT = sizeof(sources) / sizeof(sources[0]) };
_Static_assert(SOURCE_COUNT == PaganiSensorProximity + 1, "SSC source ordering");

static const SnsSensor *bound(const struct MadridSensorHid *binding)
{
    if (!binding || !binding->hub || binding->kind >= SOURCE_COUNT || !binding->generation)
        return NULL;
    const SnsCore *core = &binding->hub->core;
    if (core->ops != &binding->hub->ops || !core->up || core->cfg.mode != 3 ||
        core->generation != binding->generation) return NULL;
    const SnsSensor *s = &core->sensor[binding->kind];
    if (!s->found || s->suids != 1 || s->failed || s->attr_state != 2 ||
        !ssc_suid_equal(&binding->suid, &s->suid)) return NULL;
    if (binding->kind <= PaganiSensorMag) {
        if (s->attrs.hw_id != 0) return NULL;
    } else if (s->attrs.stream_type != SSC_STREAM_ON_CHANGE) return NULL;
    return s;
}

bool madrid_sensor_hid_bind(struct MadridSensorHid *out, struct MadridSensors *hub,
                            uint32_t generation, unsigned kind, const SscSuid *id,
                            const struct MadridSscSource *verified)
{
    if (!out || !verified || !id || kind >= SOURCE_COUNT) return false;
    const struct MadridSscSource *s = &sources[kind];
    if (s->bus != verified->bus || s->type != verified->type || s->address != verified->address ||
        s->i3c != verified->i3c || s->irq != verified->irq) return false;
    struct MadridSensorHid candidate = {.hub = hub, .suid = *id, .generation = generation, .kind = kind};
    const SnsSensor *sensor = bound(&candidate);
    if (!sensor) return false;
    // Never reuse a pre-binding sample, including a cached proximity state.
    candidate.last_ticks = sensor->last.timestamp;
    *out = candidate;
    return true;
}

const uint8_t *madrid_sensor_hid_descriptor(const struct MadridSensorHid *binding, uint32_t *length)
{
    if (!length) return NULL;
    *length = 0;
    if (!bound(binding)) return NULL;
    return sns_hid_descriptor(binding->kind, length);
}

bool madrid_sensor_hid_demand(struct MadridSensorHid *binding, unsigned key, uint64_t value)
{
    uint32_t demand = 0;
    if (!bound(binding) || value > UINT32_MAX ||
        !sns_hid_demand(binding->kind, key, value, &demand)) return false;
    return madrid_sensors_demand(binding->hub, binding->kind, demand);
}

bool madrid_sensor_hid_event(struct MadridSensorHid *binding, SnsHidEvent *out)
{
    const SnsSensor *s = bound(binding);
    if (!s || !out || !s->active || !s->session_events || s->last.kind != binding->kind ||
        s->last.timestamp <= binding->last_ticks ||
        (binding->kind != PaganiSensorLight && !s->demand_us)) return false;
    uint32_t next = binding->sequence + 1;
    if (!next) next = 1;
    SnsHidEvent event;
    if (sns_hid_event(&s->last, next, &event)) return false;
    *out = event;
    binding->last_ticks = s->last.timestamp;
    binding->sequence = next;
    return true;
}

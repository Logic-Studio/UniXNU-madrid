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

static uint16_t axis_milli(int32_t value, unsigned axis, uint8_t *clipped)
{
    // 16.16 to signed HID fields with decimal exponent -3. Round ties
    // away from zero. -32768 lies outside the pinned descriptor's range.
    int64_t product = (int64_t)value * 1000;
    int64_t result = (product + (product < 0 ? -32768 : 32768)) / 65536;
    if (result > 32767 || result < -32767) {
        *clipped |= (uint8_t)(1u << axis);
        result = result < 0 ? -32767 : 32767;
    }
    return (uint16_t)result;
}

static void le32(uint8_t *out, uint32_t v)
{
    for (unsigned i = 0; i < 4; ++i) out[i] = (uint8_t)(v >> (8*i));
}

static void encode(struct MadridSensorPacket *out)
{
    const SnsHidEvent *e = &out->event;
    out->data[0] = 2;
    if (e->type == SNS_HID_EVENT_PROXIMITY) {
        // The downstream Consumer presence byte and the iOS receiver
        // detection mask in SnsHidEvent are different representations.
        out->bytes = 2;
        out->data[1] = e->mask & SNS_HID_PROXIMITY_NEAR ? 0xff : 0;
    } else if (e->type == SNS_HID_EVENT_AMBIENT_LIGHT) {
        out->bytes = 5;
        le32(out->data + 1, e->level);
    } else {
        out->bytes = 7;
        const int32_t axes[] = { e->x, e->y, e->z };
        for (unsigned i = 0; i < 3; ++i) {
            uint16_t v = axis_milli(axes[i], i, &out->clipped_axes);
            out->data[1 + 2*i] = (uint8_t)v;
            out->data[2 + 2*i] = (uint8_t)(v >> 8);
        }
    }
}

static bool live(const struct MadridSensorQueue *q)
{
    const SnsSensor *s = bound(&q->binding);
    if (!s || !s->active || (q->binding.kind != PaganiSensorLight && !s->demand_us)) return false;
    return !q->count || q->subscription == q->binding.hub->subscription[q->binding.kind];
}

enum MadridSensorResult madrid_sensor_offer(struct MadridSensorQueue *q, uint32_t generation,
                                            const SnsSample *sample, uint64_t absolute)
{
    if (!q || q->busy || !sample || !generation || q->binding.generation != generation ||
        q->first >= MADRID_SENSOR_DEPTH || q->count > MADRID_SENSOR_DEPTH ||
        absolute <= q->last_absolute || sample->kind != q->binding.kind) return MADRID_SENSOR_REJECTED;
    if (!live(q)) return MADRID_SENSOR_STALE;
    // Use only the hub's previously checked sample. A callback argument
    // identifies it by time and kind but never supplies the HID payload.
    const SnsSensor *s = &q->binding.hub->core.sensor[q->binding.kind];
    if (sample->timestamp != s->last.timestamp || sample->timestamp <= q->binding.last_ticks)
        return MADRID_SENSOR_REJECTED;
    if (q->count == MADRID_SENSOR_DEPTH) return MADRID_SENSOR_FULL;
    struct MadridSensorPacket packet = { .source_ticks = s->last.timestamp, .absolute = absolute };
    if (!madrid_sensor_hid_event(&q->binding, &packet.event)) return MADRID_SENSOR_REJECTED;
    encode(&packet);
    q->last_absolute = absolute;
    q->subscription = q->binding.hub->subscription[q->binding.kind];
    q->packets[(q->first + q->count) % MADRID_SENSOR_DEPTH] = packet;
    ++q->count;
    return MADRID_SENSOR_QUEUED;
}

enum MadridSensorResult madrid_sensor_drain(struct MadridSensorQueue *q, uint32_t generation,
                                            MadridSensorSink sink, void *context)
{
    if (!q || q->busy || !generation || q->binding.generation != generation || !sink || !q->count ||
        q->first >= MADRID_SENSOR_DEPTH || q->count > MADRID_SENSOR_DEPTH) return MADRID_SENSOR_REJECTED;
    if (!live(q)) return MADRID_SENSOR_STALE;
    q->busy = true;
    bool accepted = sink(context, &q->packets[q->first]);
    q->busy = false;
    if (!accepted) return MADRID_SENSOR_RETRY;
    q->packets[q->first] = (struct MadridSensorPacket){0};
    q->first = (q->first + 1) % MADRID_SENSOR_DEPTH;
    --q->count;
    return MADRID_SENSOR_DELIVERED;
}

bool madrid_sensor_interval(unsigned kind, const uint8_t *data, uint32_t bytes, uint32_t *interval)
{
    if (kind > PaganiSensorMag || !interval || !data || bytes != MADRID_SENSOR_FEATURE_BYTES ||
        data[0] != 1 || data[4] & 0x80 || data[5] || data[6] || data[7] || data[8]) return false;
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i) value |= (uint32_t)data[i+1] << (8*i);
    *interval = value;
    return true;
}

bool madrid_sensor_feature(unsigned kind, uint32_t interval, uint8_t *data, uint32_t bytes)
{
    if (kind >= SOURCE_COUNT || !data || bytes < MADRID_SENSOR_FEATURE_BYTES || interval > INT32_MAX ||
        (kind > PaganiSensorMag && interval)) return false;
    data[0] = 1;
    le32(data + 1, interval);
    le32(data + 5, 0);
    return true;
}

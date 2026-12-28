#include "MadridHid.h"

// One latched interrupt per independently masked source. The provider pins
// this storage from publication until the interrupt has been synchronized.
// Only the IRQ routine writes a timestamp. No worker ever races that write.
enum GatePhase { GATE_UNBOUND, GATE_ARMED, GATE_WRITING, GATE_PENDING, GATE_WORKING, GATE_BLOCKED, GATE_FAULTED, GATE_STOPPED };
_Static_assert(__atomic_always_lock_free(sizeof(uint32_t), 0), "interrupt state must be lock-free");

static bool gate_claim(struct MadridIrqGate *g, uint32_t expected, uint32_t next)
{
    return __atomic_compare_exchange_n(&g->state, &expected, next, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

bool madrid_irq_arm(struct MadridIrqGate *g, uint64_t generation, uint32_t source)
{
    // Initialize before publishing the context. A stopped gate cannot be reused.
    if (!g || !source || !generation || g->state != GATE_UNBOUND) return false;
    g->generation = generation;
    g->source = source;
    g->ticks = 0;
    __atomic_store_n(&g->state, GATE_ARMED, __ATOMIC_RELEASE);
    return true;
}

bool madrid_irq_capture(struct MadridIrqGate *g, uint64_t generation, uint32_t source, uint64_t ticks)
{
    if (!g || !ticks || ticks == UINT64_MAX || !generation || g->generation != generation || g->source != source ||
        !gate_claim(g, GATE_ARMED, GATE_WRITING)) return false;
    bool newer = ticks > g->ticks;
    if (newer) g->ticks = ticks;
    __atomic_store_n(&g->state, newer ? GATE_PENDING : GATE_ARMED, __ATOMIC_RELEASE);
    return newer;
}

enum MadridIrqResult madrid_irq_drain(struct MadridIrqGate *g, uint64_t generation, bool retry,
                                     MadridIrqWorker worker, void *context)
{
    if (!g || !worker || !generation || g->generation != generation ||
        !gate_claim(g, retry ? GATE_BLOCKED : GATE_PENDING, GATE_WORKING)) return MADRID_IRQ_REJECTED;
    enum MadridIrqResult result = worker(context, generation, g->ticks, retry);
    uint32_t next = result == MADRID_IRQ_HANDLED ? GATE_ARMED :
                    result == MADRID_IRQ_BACKPRESSURE ? GATE_BLOCKED : GATE_FAULTED;
    __atomic_store_n(&g->state, next, __ATOMIC_RELEASE);
    return result;
}

bool madrid_irq_stop(struct MadridIrqGate *g, uint64_t generation, uint64_t after)
{
    if (!g || !generation || g->generation != generation || !after) return false;
    uint32_t phase = __atomic_load_n(&g->state, __ATOMIC_ACQUIRE);
    if (phase == GATE_STOPPED) return after > g->ticks;
    if ((phase != GATE_ARMED && phase != GATE_PENDING && phase != GATE_BLOCKED && phase != GATE_FAULTED) ||
        !gate_claim(g, phase, GATE_WORKING)) return false;
    // Closing the client will release already delivered fingers. Discard a
    // queued edge only if the teardown time is strictly newer than the edge.
    bool valid = after > g->ticks;
    __atomic_store_n(&g->state, valid ? GATE_STOPPED : phase, __ATOMIC_RELEASE);
    return valid;
}

/* Digitizers / Touch Screen, input 1, one parallel packet per sample.
 * HID 1.11 globals are preserved across collections. Limit the centimetre
 * unit and its -2 exponent to X and Y with a global push and pop. */
static const uint8_t application[] = {
    0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01, 0x85, MADRID_HID_INPUT_ID,
    0x15, 0, 0x95, 1
};
static const uint8_t finger[] = {
    0x09, 0x22, 0xa1, 0x02,                         /* Finger */
    0x09, 0x42, 0x25, 1, 0x75, 1, 0x81, 2,         /* Tip switch */
    0x75, 7, 0x81, 3,                               /* Padding */
    0x09, 0x51, 0x25, MADRID_FINGERS-1, 0x75, 8, 0x81, 2,
    0xa4, 0x05, 1, 0x75, 16, 0x35, 0, 0x65, 0x11, 0x55, 0x0e
};
static const uint8_t count[] = {
    0x09, 0x54, 0x25, MADRID_FINGERS, 0x81, 2,
    0x85, MADRID_HID_MAX_ID, 0x09, 0x55, 0xb1, 2, 0xc0
};
enum { AXIS_BYTES = 10, DESC_BYTES = sizeof(application) + sizeof(count) +
             MADRID_FINGERS * (sizeof(finger) + 2 * AXIS_BYTES + 2) };
_Static_assert(DESC_BYTES <= MADRID_HID_DESCRIPTOR_CAPACITY, "descriptor exceeds provider buffer");

static void put16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
}

static uint8_t *append(uint8_t *p, const uint8_t *bytes, size_t length)
{
    for (size_t i = 0; i < length; ++i) p[i] = bytes[i];
    return p + length;
}

static uint8_t *axis(uint8_t *p, uint8_t usage, uint16_t pixels, uint16_t physical)
{
    p[0] = 0x09;
    p[1] = usage;
    p[2] = 0x26;
    put16(p+3, (uint16_t)(pixels-1));
    p[5] = 0x46;
    put16(p+6, physical);
    p[8] = 0x81;
    p[9] = 2;
    return p + AXIS_BYTES;
}

bool madrid_hid_open(struct MadridHid *stream, const struct MadridGoodix *link,
                     unsigned width_100um, unsigned height_100um, MadridHidSink sink, void *context)
{
    if (!stream || stream->sink || stream->busy || !sink || !link || !link->address ||
        !link->width || !link->height || link->active || link->last_timestamp) return false;
    const struct MadridPanel *p = madrid_panel(link->connector);
    struct MadridPoint origin;
    if (!p || width_100um != p->physical_width || height_100um != p->physical_height ||
        !madrid_touch(link->connector, p->chip, link->rotation, 0, 0, &origin)) return false;
    *stream = (struct MadridHid){ .link = *link, .sink = sink, .context = context };
    return true;
}

size_t madrid_hid_descriptor(const struct MadridHid *stream, uint8_t *out, size_t capacity)
{
    if (!stream || !stream->sink || !out || capacity < DESC_BYTES) return 0;
    const struct MadridPanel *p = madrid_panel(stream->link.connector);
    if (!p) return 0;
    uint8_t *at = append(out, application, sizeof(application));
    for (unsigned i = 0; i < MADRID_FINGERS; ++i) {
        at = append(at, finger, sizeof(finger));
        at = axis(at, 0x30, p->width, p->physical_width);
        at = axis(at, 0x31, p->height, p->physical_height);
        *at++ = 0xb4;
        *at++ = 0xc0;
    }
    return (size_t)(append(at, count, sizeof(count)) - out);
}

size_t madrid_hid_feature(const struct MadridHid *stream, unsigned id, uint8_t *out, size_t capacity)
{
    if (!stream || !stream->sink || id != MADRID_HID_MAX_ID || !out || capacity < 2) return 0;
    out[0] = MADRID_HID_MAX_ID;
    out[1] = MADRID_FINGERS;
    return 2;
}

static bool deliver(struct MadridHid *stream, const struct MadridContacts *contacts)
{
    if (!stream || !stream->sink || stream->busy || !contacts) return false;
    const struct MadridPanel *p = madrid_panel(stream->link.connector);
    const unsigned active = contacts->active, old = stream->link.active;
    if (!p || contacts->connector != stream->link.connector || !contacts->timestamp ||
        contacts->timestamp <= stream->link.last_timestamp || (contacts->palm && active) ||
        (active | old) >> MADRID_FINGERS || contacts->pressed != (active & ~old) ||
        contacts->released != (old & ~active)) return false;

    uint8_t packet[MADRID_HID_INPUT_BYTES] = { MADRID_HID_INPUT_ID };
    unsigned n = 0;
    for (unsigned id = 0; id < MADRID_FINGERS; ++id) {
        if (!((active | old) & (1u << id))) continue;
        bool down = (active & (1u << id)) != 0;
        struct MadridPoint xy = down ? contacts->points[id].position : stream->last[id];
        if (xy.x >= p->width || xy.y >= p->height) return false;
        uint8_t *item = packet + 1 + n * MADRID_HID_CONTACT_BYTES;
        item[0] = down;
        item[1] = (uint8_t)id;
        put16(item+2, xy.x);
        put16(item+4, xy.y);
        ++n;
    }
    packet[sizeof(packet)-1] = (uint8_t)n;
    const uint64_t time = contacts->timestamp;
    if (n) {
        stream->busy = true;
        bool ok = stream->sink(stream->context, stream->link.connector, time, packet, sizeof(packet));
        stream->busy = false;
        if (!ok) return false;
    }
    /* Commit the coordinates that actually reached the sink. A rejected
     * up event remains outstanding even when fingers have left the panel. */
    for (unsigned i = 0; i < n; ++i) {
        const uint8_t *item = packet + 1 + i * MADRID_HID_CONTACT_BYTES;
        if (item[0]) stream->last[item[1]] = (struct MadridPoint){
            (uint16_t)(item[2] | (item[3] << 8)), (uint16_t)(item[4] | (item[5] << 8)) };
    }
    stream->link.active = (uint16_t)active;
    stream->link.last_timestamp = time;
    return true;
}

bool madrid_hid_send(struct MadridHid *stream, const struct MadridContacts *contacts)
{
    return stream && !stream->spi && deliver(stream, contacts);
}

bool madrid_hid_poll(struct MadridHid *stream, uint32_t controller, struct geni_spi *spi, uint64_t timestamp)
{
    if (!stream || !stream->sink || stream->busy || stream->spi) return false;
    struct MadridGoodix candidate = stream->link;
    struct MadridContacts contacts;
    stream->busy = true;
    int rc = madrid_goodix_sample_fifo(&candidate, controller, spi, timestamp, &contacts);
    stream->busy = false;
    return !rc && deliver(stream, &contacts);
}

bool madrid_hid_irq_open(struct MadridHid *s, const struct MadridIrqProfile *g,
                         struct geni_spi *spi, MadridHidSink sink, void *context)
{
    if (!s || s->sink || s->busy || !g || !sink || !g->generation || !g->firmware_verified ||
        !g->sync_confirmed || !g->exclusive || !g->mailbox ||
        g->mailbox > UINT32_MAX - (MADRID_GOODIX_REPLY-1)) return false;
    const struct MadridPanel *p = madrid_panel(g->connector);
    struct MadridPoint origin;
    if (!p || p->chip != g->chip || p->spi != g->controller || p->irq != g->irq ||
        g->width_100um != p->physical_width || g->height_100um != p->physical_height ||
        !madrid_touch(g->connector, g->chip, g->rotation, 0, 0, &origin)) return false;
    const struct MadridIrqProfile copy = *g;
    g = &copy;
    struct MadridGoodix link;
    s->busy = true;
    int rc = madrid_goodix_probe_fifo(&link, g->connector, g->rotation, g->raw_width, g->raw_height,
                                     g->controller, spi);
    s->busy = false;
    if (rc || link.sensor != g->sensor || link.address != g->mailbox ||
        !madrid_hid_open(s, &link, g->width_100um, g->height_100um, sink, context)) return false;
    s->spi = spi;
    s->irq = *g;
    return true;
}

static bool session(const struct MadridHid *s, uint64_t generation)
{
    return s && s->spi && s->sink && !s->busy && generation && generation == s->irq.generation;
}

enum MadridIrqResult madrid_hid_retry(struct MadridHid *s, uint64_t generation)
{
    if (!session(s, generation)) return MADRID_IRQ_REJECTED;
    if (s->fault) return MADRID_IRQ_REPROBE;
    if (!s->pending.timestamp) return MADRID_IRQ_REJECTED;
    if (!deliver(s, &s->pending)) return MADRID_IRQ_BACKPRESSURE;
    s->pending = (struct MadridContacts){0};
    return MADRID_IRQ_HANDLED;
}

static bool configured(const struct MadridHid *s)
{
    const struct MadridIrqProfile *g = &s->irq;
    const struct MadridPanel *p = madrid_panel(g->connector);
    return p && p->chip == g->chip && p->irq == g->irq && g->mailbox && g->mailbox == s->link.address &&
           s->link.connector == g->connector && s->link.sensor == g->sensor && g->sync_confirmed &&
           g->exclusive && g->firmware_verified && !madrid_goodix_fifo_ready(g->connector, g->controller, s->spi);
}

// Berlin SPI sync writes exactly one zero to the verified touch mailbox.
// A failed write may already have reached the controller. Never repeat it.
static bool acknowledge(const struct MadridHid *s)
{
    const struct MadridIrqProfile *g = &s->irq;
    uint32_t a = g->mailbox;
    if (!configured(s)) return false;
    const uint8_t tx[] = {0xf0, (uint8_t)(a>>24), (uint8_t)(a>>16), (uint8_t)(a>>8), (uint8_t)a, 0};
    return geni_spi_transfer(s->spi, tx, NULL, sizeof(tx), 0) == 0;
}

enum MadridIrqResult madrid_hid_irq(struct MadridHid *s, uint64_t generation, uint64_t timestamp)
{
    if (!session(s, generation)) return MADRID_IRQ_REJECTED;
    if (s->fault) return MADRID_IRQ_REPROBE;
    if (s->pending.timestamp) return MADRID_IRQ_BACKPRESSURE;
    if (timestamp <= s->link.last_timestamp) return MADRID_IRQ_REJECTED;
    struct MadridGoodix candidate = s->link;
    s->busy = true;
    if (!configured(s) ||
        madrid_goodix_sample_fifo(&candidate, s->irq.controller, s->spi, timestamp, &s->pending) ||
        !acknowledge(s)) {
        s->pending = (struct MadridContacts){0};
        s->fault = true;
    }
    s->busy = false;
    return madrid_hid_retry(s, generation);
}

bool madrid_hid_close(struct MadridHid *stream, uint64_t timestamp)
{
    if (!stream || !stream->sink || stream->busy || timestamp <= stream->link.last_timestamp ||
        timestamp <= stream->pending.timestamp) return false;
    // Release only contacts previously accepted by the HID consumer.
    // No new IRQ can be delivered after beginning shutdown, even on refusal.
    if (stream->spi) stream->fault = true;
    struct MadridContacts end = { .timestamp = timestamp, .released = stream->link.active,
                                   .connector = stream->link.connector };
    if (!deliver(stream, &end)) return false;
    *stream = (struct MadridHid){0};
    return true;
}

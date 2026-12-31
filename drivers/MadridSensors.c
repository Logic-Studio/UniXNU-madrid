#include "Madrid.h"
#include "MadridSensors.h"
#include "MadridWiring.inc"

static const char types[][SSC_TYPE_MAX] = MADRID_SSC_TYPES;
enum { TYPE_COUNT = sizeof(types) / sizeof(types[0]) };
_Static_assert(PaganiSensorAccel == 0 && PaganiSensorGyro == 1 && PaganiSensorMag == 2 &&
               PaganiSensorLight == 3 && PaganiSensorProximity == 4 && TYPE_COUNT == 5, "QSH type order");

static bool initialized(const struct MadridSensors *hub)
{
    return hub && hub->core.ops == &hub->ops;
}

bool madrid_sensors_init(struct MadridSensors *hub, const SnsOps *ops, const SfxAxes maps[3])
{
    if (!hub || !ops || !ops->now_ms || !ops->send || (maps && !ops->sample)) return false;
    SnsConfig config = {0};
    config.mode = maps ? 3 : 2;
    for (unsigned i = 0; i < 3 && maps; ++i) {
        if (!sfx_axes_valid(&maps[i])) return false;
        config.axes[i] = maps[i];
    }
    for (unsigned kind = 0; kind < TYPE_COUNT; ++kind)
        for (unsigned j = 0; j < SSC_TYPE_MAX; ++j) config.type[kind][j] = types[kind][j];
    hub->ops = *ops;
    for (unsigned i = 0; i < TYPE_COUNT; ++i) hub->subscription[i] = 0;
#if DEVELOPMENT || DEBUG
    config.log = ops->trace != NULL;
#else
    hub->ops.trace = NULL;
#endif
    /* Leave enumeration of unrelated data types, automatic proximity, fusion and GPS off. */
    sns_core_init(&hub->core, &hub->ops, &config);
    return true;
}

bool madrid_sensors_server(struct MadridSensors *hub, uint32_t service, bool up, uint32_t node,
                           uint32_t port, uint32_t instance, uint32_t generation)
{
    if (!initialized(hub) || service != SSC_QMI_SERVICE || !port || !generation) return false;
    SnsCore *core = &hub->core;
    if (up && core->generation) {
        const uint32_t delta = generation - core->generation;
        if (delta >= UINT32_C(0x80000000)) return false;
        if (!delta) return core->up && core->node == node && core->port == port && core->instance == instance;
    }
    if (!up && (!core->up || core->node != node || core->port != port ||
                core->instance != instance || core->generation != generation)) return false;
    // The upstream restart path normally carries demand across a new SSC
    // session. Madrid authenticates the SUID and wiring per generation.
    // Drop demand locally without sending disables to a replacement server.
    for (unsigned i = 0; i < TYPE_COUNT; ++i) core->sensor[i].demand_us = 0;
    sns_core_server(core, up, node, port, instance, generation);
    return true;
}

bool madrid_sensors_demand(struct MadridSensors *hub, unsigned kind, uint32_t interval_us)
{
    if (!initialized(hub) || !hub->core.up || hub->core.cfg.mode != 3 || kind >= TYPE_COUNT ||
        kind == PaganiSensorLight || !hub->core.sensor[kind].found ||
        hub->core.sensor[kind].attr_state != 2 || hub->core.sensor[kind].failed)
        return false;
    if (hub->core.sensor[kind].demand_us == interval_us) return true;
    if (!interval_us || !hub->core.sensor[kind].demand_us) ++hub->subscription[kind];
    sns_core_demand(&hub->core, kind, interval_us);
    return true;
}

// The core records discoveries only after the entire report passes validation.
struct LookupBatch {
    unsigned seen;
    SscSuid ids[TYPE_COUNT];
};

static bool lookup(const SnsCore *core, const SscEvent *event, struct LookupBatch *batch)
{
    if (event->msg_id == SSC_MSG_SUID_DONE_EVENT || event->msg_id == SSC_MSG_ERROR_EVENT) return true;
    SscSuidEvent found;
    if (event->msg_id != SSC_MSG_SUID_EVENT ||
        ssc_parse_suid_event(event->payload, event->length, &found) || found.more || found.count > 1)
        return false;
    for (unsigned i = 0; i < TYPE_COUNT; ++i) {
        unsigned j = 0;
        while (types[i][j] && types[i][j] == found.data_type[j]) ++j;
        if (types[i][j] || found.data_type[j]) continue;
        if (batch->seen & (1u << i)) return false;
        batch->seen |= 1u << i;
        if (!found.count) return !core->sensor[i].found;
        const SscSuid *id = &found.suid[0];
        if ((!id->low && !id->high) || ssc_suid_equal(id, &ssc_suid_lookup) ||
            (core->sensor[i].found && !ssc_suid_equal(id, &core->sensor[i].suid))) return false;
        for (unsigned k = 0; k < TYPE_COUNT; ++k) {
            const SscSuid *other = core->sensor[k].found ? &core->sensor[k].suid : &batch->ids[k];
            if (k != i && ssc_suid_equal(other, id)) return false;
        }
        batch->ids[i] = *id;
        return true;
    }
    return false;
}

static bool light(const SscEvent *event, struct MadridSample *last)
{
    SscSensorEvent sample;
    if (event->msg_id != SSC_MSG_SENSOR_EVENT || event->timestamp <= last->ticks ||
        ssc_parse_sensor_event(event->payload, event->length, &sample) ||
        sample.status < 1 || sample.status > 3 || !sample.count || sample.more) return false;
    for (unsigned i = 0; i < sample.count; ++i)
        if ((sample.data[i] & 0x7f800000u) == 0x7f800000u) return false;
    last->ticks = event->timestamp;
    return true;
}

/* Validate every event before handing the batch to the upstream manager. This
 * keeps a corrupt trailing event from partially updating an iOS-facing stream. */
static bool report(const SnsCore *core, unsigned conn, const SscQmi *packet)
{
    const SnsConn *peer = &core->conn[conn];
    const SnsSensor *sensor = conn ? &core->sensor[conn-1] : NULL;
    const uint8_t *body;
    uint32_t length;
    int present;
    uint64_t client;
    SscEvents events;
    if (ssc_qmi_report(packet, &present, &client, &body, &length) ||
        (peer->has_client && (!present || client != peer->client_id)) ||
        ssc_events_open(&events, body, length) || !events.has_suid ||
        (sensor && !sensor->found) ||
        !ssc_suid_equal(&events.suid, sensor ? &sensor->suid : &ssc_suid_lookup)) return false;
    struct MadridSample last = { .ticks = sensor ? sensor->last.timestamp : 0 };
    SscEvent event;
    struct LookupBatch batch = {0};
    unsigned count = 0;
    int more;
    while ((more = ssc_events_next(&events, &event)) > 0) {
        ++count;
        if (!sensor) {
            if (!lookup(core, &event, &batch)) return false;
        } else if (event.msg_id == SSC_MSG_ATTR_EVENT) {
            SscAttrs attrs;
            ssc_attrs_clear(&attrs);
            if (ssc_parse_attr_event(event.payload, event.length, &attrs) || !attrs.seen) return false;
            if (conn > 1 + PaganiSensorMag && attrs.stream_type != SSC_STREAM_ON_CHANGE) return false;
            if (conn <= 1 + PaganiSensorMag && attrs.hw_id != 0) return false;
        } else if (event.msg_id == SSC_MSG_SENSOR_EVENT || event.msg_id == SSC_MSG_PROXIMITY_EVENT ||
                   event.msg_id == SSC_MSG_PROXIMITY_RECURRENT) {
            if (core->cfg.mode != 3 || !sensor->active || sensor->attr_state != 2 || sensor->failed) return false;
            if (conn == 1 + PaganiSensorLight) {
                if (!light(&event, &last)) return false;
            } else if (!sensor->demand_us ||
                       !madrid_qsh_event(&sensor->suid, &events.suid, &event,
                                         conn == 1 + PaganiSensorProximity, &last)) return false;
        }
    }
    return more == 0 && count;
}

/* ssc_qmi_tlv returns the first matching field. Validate all TLV boundaries
 * and reject ambiguous duplicates before asking it for a client or body. */
static bool envelope(const SscQmi *packet)
{
    unsigned seen = 0;
    for (uint32_t at = 0; at < packet->length;) {
        if (packet->length - at < 3) return false;
        const uint8_t *field = packet->tlvs + at;
        const unsigned type = field[0], size = field[1] | ((unsigned)field[2] << 8);
        at += 3;
        if (size > packet->length - at || type > 17 || (seen & (1u << type))) return false;
        if (packet->type == SSC_QMI_RESPONSE) {
            if ((type != 2 && type != 16 && type != 17) || size != (type == 16 ? 8u : 4u)) return false;
        } else if (type == 1) {
            if (size != 8) return false;
        } else if (type != 2 || size < 2 || (field[3] | ((unsigned)field[4] << 8)) != size - 2) return false;
        seen |= 1u << type;
        at += size;
    }
    return seen & (1u << 2);
}

bool madrid_sensors_receive(struct MadridSensors *hub, unsigned conn, uint32_t node, uint32_t port,
                            uint32_t generation, const uint8_t *data, uint32_t length)
{
    if (!initialized(hub) || conn > TYPE_COUNT || length > SSC_QMI_MAX_PAYLOAD + 32) return false;
    SnsCore *core = &hub->core;
    SscQmi packet;
    if (!core->up || core->generation != generation || core->node != node || core->port != port ||
        ssc_qmi_parse(data, length, &packet) || length != SSC_QMI_HEADER + packet.length ||
        !envelope(&packet)) return false;
    if (packet.type == SSC_QMI_RESPONSE && packet.message == SSC_QMI_REQ) {
        SscResponse response;
        const SnsConn *peer = &core->conn[conn];
        if (!peer->pending || packet.transaction != peer->pending_txn || ssc_qmi_response(&packet, &response) ||
            (peer->has_client && response.has_client && response.client_id != peer->client_id)) return false;
    } else if (packet.type != SSC_QMI_INDICATION || packet.message != SSC_QMI_REPORT ||
               !report(core, conn, &packet)) return false;
    sns_core_receive(core, conn, node, port, data, length);
    return true;
}

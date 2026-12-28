#pragma once
#include "MadridSensors.h"
#include "SensorsHid.h"

#ifdef __cplusplus
extern "C" {
#endif

struct MadridSscSource {
    uint16_t bus, type, address, i3c, irq;
};

struct MadridSensorHid {
    struct MadridSensors *hub;
    SscSuid suid;
    uint64_t last_ticks;
    uint32_t generation, sequence;
    unsigned kind;
};

// Bind only after the provider has matched this physical source to its SUID.
// The hub and binding share one serialized work queue. Discard all bindings
// before reinitializing the hub. No IOService registration is performed here.
bool madrid_sensor_hid_bind(struct MadridSensorHid *out, struct MadridSensors *hub,
                            uint32_t generation, unsigned kind, const SscSuid *id,
                            const struct MadridSscSource *verified);
const uint8_t *madrid_sensor_hid_descriptor(const struct MadridSensorHid *binding, uint32_t *length);
bool madrid_sensor_hid_demand(struct MadridSensorHid *binding, unsigned key, uint64_t value);
// Call from the sample callback to consume the current validated value once.
bool madrid_sensor_hid_event(struct MadridSensorHid *binding, SnsHidEvent *out);

// The selected SensorsHid.c descriptor uses input 2 and feature 1. Source
// ticks are from QTimer. Only the serialized provider knows the matching
// Mach absolute time. Preserve full precision if a HID axis saturates.
enum { MADRID_SENSOR_INPUT_BYTES = 7, MADRID_SENSOR_FEATURE_BYTES = 9, MADRID_SENSOR_DEPTH = 8 };
struct MadridSensorPacket {
    SnsHidEvent event;
    uint64_t source_ticks, absolute;
    uint8_t data[MADRID_SENSOR_INPUT_BYTES], bytes, clipped_axes;
};
struct MadridSensorQueue {
    struct MadridSensorHid binding;
    struct MadridSensorPacket packets[MADRID_SENSOR_DEPTH];
    uint64_t last_absolute, subscription;
    unsigned first, count;
    bool busy;
};
typedef bool (*MadridSensorSink)(void *context, const struct MadridSensorPacket *packet);
enum MadridSensorResult {
    MADRID_SENSOR_REJECTED, MADRID_SENSOR_QUEUED, MADRID_SENSOR_FULL,
    MADRID_SENSOR_RETRY, MADRID_SENSOR_DELIVERED, MADRID_SENSOR_STALE
};
// Bind a zeroed queue's binding exactly once. Offer from the SSC callback.
// Drain on the same work loop, after the QMI receive path returns. On FULL
// pause the producer and retry the current sample before advancing the hub.
enum MadridSensorResult madrid_sensor_offer(struct MadridSensorQueue *queue, uint32_t generation,
                                            const SnsSample *sample, uint64_t absolute);
enum MadridSensorResult madrid_sensor_drain(struct MadridSensorQueue *queue, uint32_t generation,
                                            MadridSensorSink sink, void *context);
// This profile has no batching. Proximity uses a separate detection-mode
// demand, ALS is on-change. Only motion Feature 1 accepts a new interval.
bool madrid_sensor_interval(unsigned kind, const uint8_t *data, uint32_t bytes, uint32_t *interval);
bool madrid_sensor_feature(unsigned kind, uint32_t interval, uint8_t *data, uint32_t bytes);

#ifdef __cplusplus
}
#endif

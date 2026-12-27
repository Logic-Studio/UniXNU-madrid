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

#ifdef __cplusplus
}
#endif

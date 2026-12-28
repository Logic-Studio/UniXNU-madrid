#pragma once
#include <stdbool.h>
#include "SensorsCore.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Allocate per controller, off the kernel stack. The router serializes all calls.
 * A null axis map permits SUID and attribute discovery only. The SSC registry
 * mount matrix has already been applied by the hub. Do not apply it twice. */
struct MadridSensors {
    SnsCore core;
    SnsOps ops;
    uint64_t subscription[PaganiSensorProximity + 1];
};

bool madrid_sensors_init(struct MadridSensors *hub, const SnsOps *ops, const SfxAxes maps[3]);
bool madrid_sensors_server(struct MadridSensors *hub, uint32_t service, bool up, uint32_t node,
                           uint32_t port, uint32_t instance, uint32_t generation);
bool madrid_sensors_receive(struct MadridSensors *hub, unsigned conn, uint32_t node, uint32_t port,
                            uint32_t generation, const uint8_t *data, uint32_t length);
bool madrid_sensors_demand(struct MadridSensors *hub, unsigned kind, uint32_t interval_us);

#ifdef __cplusplus
}
#endif

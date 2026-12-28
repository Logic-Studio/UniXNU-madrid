#pragma once
#include "MadridSensorHid.h"

class IOService;
class MadridQshDevice;

// One owner per verified QSH kind. Keep the hub alive through close.
// All entries below are called on the same serialized transport loop.
// Feature requests arrive on HID threads and are applied only by update.
extern "C" {
MadridQshDevice *madrid_qsh_device_open(IOService *provider, MadridSensors *hub, uint32_t generation,
                                        unsigned kind, const SscSuid *id, const MadridSscSource *wiring);
bool madrid_qsh_device_update(MadridQshDevice *owner, uint32_t generation, bool proximityEnabled);
MadridSensorResult madrid_qsh_device_offer(MadridQshDevice *owner, uint32_t generation,
                                           const SnsSample *sample, uint64_t absolute);
MadridSensorResult madrid_qsh_device_drain(MadridQshDevice *owner, uint32_t generation);
bool madrid_qsh_device_close(MadridQshDevice **owner, uint32_t generation);
}

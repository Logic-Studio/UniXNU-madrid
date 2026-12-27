#pragma once
#include "Madrid.h"

#ifdef __cplusplus
extern "C" {
#endif

// Bit (slot*4 + role) of the mask represents one client in the active
// camera supply snapshot. An absent client cannot own a vote.
enum MadridCameraRole { MADRID_CAM_SENSOR, MADRID_CAM_EEPROM, MADRID_CAM_ACTUATOR, MADRID_CAM_OIS };
struct MadridCameraBudget { uint32_t rail_mask, l5_uv; };

// A consistent voltage snapshot is necessary, never sufficient, for power.
bool madrid_camera_rails(uint32_t clients, struct MadridCameraBudget *out);

struct MadridCameraState {
    uint64_t generation;
    uint32_t i2c, bus_hz, mclk_hz, active_clients, l5_uv;
    uint16_t slave, csiphy, lane_assign, eeprom, mclk_pin, reset_pin, select_pin;
    char variant; // Independently confirmed calibration suffix, not inferred from sensor ID.
    bool calibrated, powered, clock_stable, reset_released, bus_owned, big_endian;
};

struct MadridCameraRead {
    uint64_t generation;
    uint32_t i2c;
    uint16_t slave;
    uint8_t offset[2];
};

struct MadridCameraOps {
    // The provider must hold a serialized, stable lease and change generation
    // on every reset, loss of ownership or calibration/configuration change.
    bool (*snapshot)(void *context, unsigned slot, struct MadridCameraState *state);
    // Single combined transaction: two address bytes, repeated START, read
    // two bytes, STOP. Report two only on success. Never split it into two
    // unrelated transactions or send data to the sensor, EEPROM, OIS or VCM.
    int (*read_id)(void *context, const struct MadridCameraRead *req, uint8_t reply[2]);
};

struct MadridCameraProbe {
    uint64_t generation;
    uint32_t active_clients;
    unsigned slot;
    struct MadridCameraIdentity identity;
};

// No GPIO, regulator or controller programming. Outputs are committed only
// after the provider has reconfirmed the original snapshot.
bool madrid_camera_probe(const struct MadridCameraOps *ops, void *context, unsigned slot,
                         uint64_t generation, struct MadridCameraProbe *out);
// Return a reservation only. Release it with madrid_flash_release after
// provider-confirmed shutoff. Never fire the LED from an ID or lease alone.
uint64_t madrid_camera_light(const struct MadridCameraOps *ops, void *context,
                             const struct MadridCameraProbe *probe,
                             unsigned flash, unsigned microamp, unsigned timeout_us);

#ifdef __cplusplus
}
#endif

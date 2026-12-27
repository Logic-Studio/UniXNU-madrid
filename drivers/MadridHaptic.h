#pragma once
#include "Madrid.h"
#include "MadridFirmware.h"

#ifdef __cplusplus
extern "C" {
#endif

enum { MADRID_HAPTIC_LEVELS = 128, MADRID_HAPTIC_PERIOD = NATIVE_IOA2_DEFAULT_ACTUATOR_BUCKET_FRAMES };

// A provider may supply this only after checking the raw file with
// madrid_audio_check, loading it and verifying the device RAM against it.
// Pulse lengths and clock readings are in 48 kHz frames. Never infer the
// selected motor, waveform, limit or gains from a controller default.
struct MadridHapticCalibration {
    uint64_t generation;
    uint32_t i2c;
    uint16_t address, irq, reset, pulse_frames;
    uint8_t file, waveform, ceiling;
    bool readback_ok, calibrated, protection_active;
    struct MadridFile image;
    uint8_t gains[MADRID_HAPTIC_LEVELS];
};

struct MadridPulse {
    uint64_t deadline;
    struct MadridWaveform span;
    uint8_t waveform, gain;
};

// The monotonic frame clock must be nonblocking and callable from audio IO.
// Only the serialized actuator work loop calls submit. A NULL pulse means
// stop immediately. The provider must enforce the generation, protection,
// hardware one-shot duration and deadline, and may never loop a waveform.
// Return false if the operation cannot be completed with these limits.
typedef uint64_t (*MadridHapticClock)(void *context);
typedef bool (*MadridHapticSubmit)(void *context, uint64_t generation, const struct MadridPulse *pulse);

struct MadridHaptic {
    struct NativeIOA2ActuatorOps ops;
    struct MadridHapticCalibration calibration;
    struct MadridWaveform span;
    MadridHapticClock clock;
    MadridHapticSubmit submit;
    void *context;
    uint64_t ticket, consumed, last_poll, next_start;
    uint32_t fault;
    bool playing, busy;
};

// Zero-initialize. Keep storage and provider pinned while IOAudio2 owns ops.
// Serialize publication, stream starts and shutdown. After cancel, drain
// callbacks and pump the stop before allowing a fresh stream to start.
bool madrid_haptic_open(struct MadridHaptic *motor, const struct MadridHapticCalibration *calibration,
                        MadridHapticClock clock, MadridHapticSubmit submit, void *context);
bool madrid_haptic_pump(struct MadridHaptic *motor, uint64_t generation);
bool madrid_haptic_close(struct MadridHaptic *motor, uint64_t generation, bool callbacks_drained);

#ifdef __cplusplus
}
#endif

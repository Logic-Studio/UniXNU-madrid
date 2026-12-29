// SPDX-License-Identifier: BSD-2-Clause-Patent
// Unpowered actuator fixture. Only metadata and commands cross the virtual port.
// No motor, register access, waveform payload or firmware load is involved.
#include "MadridHaptic.h"
#include "MadridWiring.inc"
#include "NativeIOA2Core.h"
#include "virtio_guest.h"

enum { CONSOLE = 3, FRAMES = 512, PERIOD = MADRID_HAPTIC_PERIOD };
static uintptr_t dev;
static volatile struct vq_small out;
static uint64_t frame;
static struct MadridHaptic motor;

static uint64_t clock_frames(void *context) {
    (void)context;
    return frame;
}

static bool submit(void *context, uint64_t generation, const struct MadridPulse *pulse) {
    (void)context;
    const struct MadridHapticCalibration *c = &motor.calibration;
    if (generation != c->generation) return false;
    struct {
        uint64_t now, deadline;
        uint16_t address, offset, length;
        uint8_t waveform, gain;
    } record = {.now = frame};
    _Static_assert(sizeof(record) == 24, "little-endian pulse record");
    if (pulse) {
        if (frame + c->pulse_frames > pulse->deadline || !pulse->gain || pulse->gain > c->ceiling)
            return false;
        record.deadline = pulse->deadline;
        record.address = pulse->span.ram_address;
        record.offset = pulse->span.file_offset;
        record.length = pulse->span.length;
        record.waveform = pulse->waveform;
        record.gain = pulse->gain;
    }
    out.desc[0].address = (uintptr_t)&record;
    out.desc[0].length = sizeof(record);
    vq_post(dev, 1, &out, 0);
    return vq_complete(&out, 0, 0);
}

static void probe(void) {
    dev = vq_find(CONSOLE, 0);
    CHECK(dev && !vq_find(CONSOLE, 1));
    CHECK(vq_negotiate(dev, 0, 0));
    CHECK(vq_setup(dev, 1, VQ_DEPTH, out.desc, &out.avail, &out.used));
    CHECK(vq_ready(dev));
    static const struct MadridFile metadata[] = MADRID_AUDIO_FILES;
    static const struct MadridTfaStatus amps[] = {
        {0xa8c000, 0x34, 0, 0, true}, {0xa8c000, 0x35, 2, 0, true}, {0xa8c000, 0x36, 1, 0, true}
    };
    for (unsigned pass = 0; pass < 2; ++pass) {
        // Synthetic limits and clock, deliberately unrelated to a physical calibration.
        struct MadridHapticCalibration c = {
            .generation = pass + 1, .i2c = 0x890000, .address = 0x5a, .irq = 97, .reset = 222,
            .pulse_frames = 113, .waveform = pass ? 4 : 11, .ceiling = 64,
            .file = pass ? MADRID_AW_RAM_0832_205 : MADRID_AW_RAM,
            .readback_ok = true, .calibrated = true
        };
        c.image = metadata[c.file];
        for (unsigned i = 1; i < MADRID_HAPTIC_LEVELS; ++i) c.gains[i] = (i + 1)/2;
        CHECK(!madrid_haptic_open(&motor, &c, clock_frames, submit, NULL));
        c.protection_active = true;
        CHECK(madrid_haptic_open(&motor, &c, clock_frames, submit, NULL));
        struct NativeIOA2Config config;
        CHECK(madrid_audio_config(&config, amps, 3, &motor.ops));
        CHECK(config.enable_actuator && !config.publish_ahs_ready);
        const struct NativeIOA2ActuatorOps *ops = config.actuator_ops;
        frame = 1 + pass*8*PERIOD;
        CHECK(ops && !ops->start(ops->ctx));
        ops->reset_cancel(ops->ctx);
        struct NativeIOA2ActuatorState state = {0};
        int16_t ring[FRAMES] = {0};
        const int16_t peaks[] = {INT16_MIN, 16384, 127, 8192, 0, 128};
        for (unsigned n = 0; n < sizeof(peaks)/sizeof(peaks[0]); ++n) {
            uint32_t target = (n+1)*PERIOD;
            ring[(target-1) % FRAMES] = peaks[n];
            uint8_t amplitude;
            CHECK(native_ioa2_actuator_consume(&state, ring, FRAMES, target, config.actuator_bucket_frames,
                                               config.actuator_noise_floor, &amplitude, 1, NULL, NULL) == 1);
            frame = 1 + (pass*8 + n)*PERIOD;
            ops->enqueue_sample(ops->ctx, amplitude);
            CHECK(madrid_haptic_pump(&motor, c.generation));
        }
        ++frame;
        ops->cancel(ops->ctx);
        CHECK(madrid_haptic_pump(&motor, c.generation) && !motor.playing);
        // A request arriving one frame too late to finish must never reach the sink.
        ops->reset_cancel(ops->ctx);
        frame += PERIOD;
        ops->enqueue_sample(ops->ctx, 127);
        frame += PERIOD - c.pulse_frames + 1;
        CHECK(madrid_haptic_pump(&motor, c.generation) && !motor.playing);
        CHECK(madrid_haptic_close(&motor, c.generation, true));
    }
    vq_write(dev, 0x70, 0);
    print("Madrid virtual haptics PASS\n");
}

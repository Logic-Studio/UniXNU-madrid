#include "MadridHaptic.h"
#include "MadridWiring.inc"
#include "NativeIOA2Core.h"

#define CHECK(expr) do { if (!(expr)) return __LINE__; } while (0)

namespace {
// This calibration and clock exist only for the unpowered fixture.
struct Plant {
    MadridHaptic *s;
    MadridPulse last;
    uint64_t now;
    unsigned pulses, stops;
    bool reject, stuck, cancel_in_submit, cancel_in_clock, recursion;
};

uint64_t frame(void *context) {
    auto p = (Plant *)context;
    if (p->cancel_in_clock) p->s->ops.cancel(p->s);
    return p->now;
}

bool send(void *context, uint64_t generation, const MadridPulse *pulse) {
    auto p = (Plant *)context;
    if (generation != 19) return false;
    if (madrid_haptic_pump(p->s, generation) || madrid_haptic_close(p->s, generation, true)) p->recursion = true;
    if (!pulse) {
        ++p->stops;
        return !p->stuck;
    }
    p->last = *pulse;
    ++p->pulses;
    if (p->cancel_in_submit) p->s->ops.cancel(p->s);
    return !p->reject;
}
}

int madrid_haptic_test() {
    constexpr uint32_t period = MADRID_HAPTIC_PERIOD;
    const MadridFile images[] = MADRID_AUDIO_FILES;
    MadridHaptic motor{};
    MadridHapticCalibration c{};
    Plant p{};
    p.s = &motor;
    p.now = 1;
    c.generation = 19;
    c.i2c = 0x890000;
    c.address = 0x5a;
    c.irq = 97;
    c.reset = 222;
    c.pulse_frames = 113;
    c.waveform = 11;
    c.file = MADRID_AW_RAM;
    c.image = images[c.file];
    c.ceiling = 64;
    for (unsigned i = 1; i < 128; ++i) c.gains[i] = (uint8_t)((i+1)/2);
    auto open = [&]() { return madrid_haptic_open(&motor, &c, frame, send, &p); };
    auto pump = [&]() { return madrid_haptic_pump(&motor, 19); };
    auto enqueue = [&](uint8_t v) { motor.ops.enqueue_sample(motor.ops.ctx, v); };
    auto close = [&]() { return madrid_haptic_close(&motor, 19, true); };
    auto arm = [&]() {
        if (motor.ops.start(&motor)) return false;
        motor.ops.reset_cancel(&motor);
        return !motor.fault;
    };
    CHECK(!open());
    c.readback_ok = true;
    CHECK(!open());
    c.calibrated = true;
    CHECK(!open());
    c.protection_active = true;
    const auto good = c;
#define BAD(field, value) do { c.field = value; CHECK(!open()); c = good; } while (0)
    BAD(generation, 0);
    BAD(i2c, 0xa8c000);
    BAD(address, 0x34);
    BAD(irq, 0);
    BAD(reset, 97);
    BAD(file, MADRID_TFA_PM3);
    BAD(image.digest[1], 0);
    BAD(image.bytes, 3098);
    BAD(waveform, 0);
    BAD(waveform, 12);
    BAD(pulse_frames, 0);
    BAD(pulse_frames, period+1);
    BAD(gains[17], 1);
    BAD(gains[0], 1);
    BAD(ceiling, 63);
#undef BAD
    CHECK(!madrid_haptic_open(&motor, &c, nullptr, send, &p));
    CHECK(!madrid_haptic_open(&motor, &c, frame, nullptr, &p));
    CHECK(open() && !open() && motor.ops.ctx == &motor);
    CHECK(!madrid_haptic_close(&motor, 19, false) && !madrid_haptic_close(&motor, 18, true));
    CHECK(!madrid_haptic_pump(&motor, 20));
    enqueue(100);
    CHECK(pump() && !p.pulses);
    NativeIOA2Config config{};
    MadridTfaStatus amps[] = {{0xa8c000,0x34,0,0,true}, {0xa8c000,0x35,2,0,true}, {0xa8c000,0x36,1,0,true}};
    CHECK(madrid_audio_config(&config, amps, 3, &motor.ops) && config.enable_actuator);
    CHECK(config.actuator_ops == &motor.ops && !config.publish_ahs_ready && config.actuator_bucket_frames == period);
    CHECK(arm() && motor.ops.start(&motor) != 0);
    // Drive the actual upstream peak detector over negative full scale,
    // half scale and a sub-threshold tail, splitting the first bucket.
    NativeIOA2ActuatorState io{};
    int16_t ring[1024]{};
    uint8_t samples[4]{};
    ring[period - 1] = INT16_MIN;
    ring[period] = 16384;
    ring[period*2+3] = 127;
    uint32_t envelopes = 0, peak = 0;
    auto consume = [&](unsigned frames) {
        return native_ioa2_actuator_consume(&io, ring, 1024, frames, period, config.actuator_noise_floor,
                                             samples, sizeof(samples), &envelopes, &peak);
    };
    CHECK(!consume(period-1));
    CHECK(consume(3*period) == 3 && peak == 32768 && envelopes == 2);
    CHECK(!consume(4*period));
    CHECK(samples[0] == 127 && samples[1] == 64 && samples[2] == 0);
    for (auto v : ring) CHECK(v == 0);
    enqueue(samples[0]);
    CHECK(pump() && p.pulses == 1 && p.last.waveform == 11 && p.last.gain == 64);
    CHECK(p.last.span.ram_address == 0x135f && p.last.span.length == 184 && p.last.deadline == 1+period);
    ++p.now;
    enqueue(1);
    enqueue(samples[1]);
    CHECK(pump() && p.pulses == 1);
    p.now += period-1;
    enqueue(samples[1]);
    CHECK(pump() && pump() && p.pulses == 2 && p.last.gain == 32);
    enqueue(samples[2]);
    CHECK(pump() && pump() && p.stops == 1);
    p.now += period;
    enqueue(127);
    p.now += period - c.pulse_frames + 1;
    CHECK(pump() && p.pulses == 2);
    enqueue(48);
    enqueue(0);
    CHECK(pump() && p.pulses == 2);
    enqueue(77);
    CHECK(pump() && p.pulses == 3);
    p.now += period - 1;
    CHECK(pump() && p.stops == 1);
    ++p.now;
    CHECK(pump() && p.stops == 2);
    enqueue(65);
    p.cancel_in_clock = true;
    enqueue(81);
    p.cancel_in_clock = false;
    enqueue(100);
    CHECK(pump() && p.pulses == 3);
    motor.ops.reset_cancel(&motor);
    p.cancel_in_submit = true;
    enqueue(100);
    CHECK(pump() && p.pulses == 4 && p.stops == 3 && !motor.playing && !p.recursion);
    CHECK(close() && !close());
    c.file = MADRID_AW_RAM_0832_205;
    c.waveform = 4;
    CHECK(!open());
    c.image = images[c.file];
    c.waveform = 5;
    CHECK(!open());
    c.waveform = 4;
    p.cancel_in_submit = false;
    CHECK(open() && arm());
    enqueue(34);
    CHECK(pump() && p.last.waveform == 4 && p.last.span.ram_address == 0xdc7 && p.last.span.length == 117);
    enqueue(128);
    CHECK(!pump() && motor.fault && !motor.playing && close());
    CHECK(open() && arm());
    p.reject = p.stuck = true;
    enqueue(2);
    CHECK(!pump() && motor.fault && motor.playing && !close());
    p.reject = p.stuck = false;
    CHECK(close() && open() && arm());
    --p.now;
    enqueue(55);
    CHECK(!pump() && motor.fault && close());
    p.now = UINT64_MAX;
    CHECK(open() && !arm() && close());
    CHECK(!p.recursion);
    return 0;
}

#pragma once
#include <stdint.h>
#include <stdbool.h>
#include "ArmSmmu4K.h"
#include "NativeIOA2Audio.h"

#ifdef __cplusplus
extern "C" {
#endif
#include "GeniSpi.h"
#include "SensorsSsc.h"

enum MadridPanelId { MADRID_DSI1 = 1, MADRID_DSI2 = 2 };
enum MadridRotation { MADRID_NATIVE = 0, MADRID_CW = 90, MADRID_CCW = 270 };

struct MadridPanel {
    uint32_t spi, maximum_hz;
    uint16_t chip, width, height, x_count, y_count, irq, reset;
};
struct MadridAudioNode {
    uint32_t i2c;
    uint16_t address, reset, irq;
};
struct MadridCamera {
    uint32_t i2c;
    uint16_t address, csiphy, flash, roll;
};
struct MadridPoint { uint16_t x, y; };
struct MadridSample {
    uint64_t ticks;
    uint32_t values[3]; /* Proximity flag or IEEE-754 bits, no kernel FP. */
};
struct NGPMode;

const struct MadridPanel *madrid_panel(unsigned connector);
bool madrid_gop_accept(unsigned connector, const struct NGPMode *mode, unsigned hz);
bool madrid_touch(unsigned connector, unsigned chip, unsigned rotation,
                  unsigned x, unsigned y, struct MadridPoint *point);
int madrid_spi_probe(unsigned connector, uint32_t controller, bool clocks_running, struct geni_spi *spi);
const struct MadridCamera *madrid_camera(unsigned index);
bool madrid_flash_matches(unsigned index, unsigned flash);
const struct MadridAudioNode *madrid_audio_node(unsigned index);
bool madrid_audio_config(struct NativeIOA2Config *cfg, unsigned ready_amplifiers,
                         const struct NativeIOA2ActuatorOps *motor);
int madrid_audio_publish(struct NativeIOA2SharedState *state, unsigned ready_amplifiers,
                         const struct NativeIOA2ActuatorOps *motor,
                         void (*route)(void *, uint32_t, bool), void *context);
bool madrid_qsh_event(const SscSuid *expected, const SscSuid *sender, const SscEvent *event,
                      bool proximity, struct MadridSample *last);
ArmSmmu4KStatus madrid_gpu_tables(uint32_t chip, const ArmSmmu4KConfig *cfg,
                                  const ArmSmmu4KRange *ranges, size_t count,
                                  uint64_t *tables, size_t capacity, ArmSmmu4KResult *result);
#ifdef __cplusplus
}
#endif

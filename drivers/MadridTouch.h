#pragma once
#include "Madrid.h"

#ifdef __cplusplus
extern "C" {
#endif

enum { MADRID_FINGERS = 10, MADRID_GOODIX_REPLY = 170, MADRID_GOODIX_PREFIX = 8 };
struct MadridDigit {
    struct MadridPoint position;
    uint16_t width;
};
struct MadridContacts {
    uint64_t timestamp;
    uint16_t active, pressed, released;
    uint8_t connector;
    bool palm;
    struct MadridDigit points[MADRID_FINGERS];
};
/* One controller per work loop. Invalidate the state after power loss.
 * The owner confirms the rotation and grid from calibration, supplies
 * a clocked GENI FIFO and retains interrupt ownership. These sampling
 * functions are read-only. The optional HID IRQ adapter handles sync. */
struct MadridGoodix {
    uint64_t last_timestamp;
    uint32_t address;
    uint16_t width, height, rotation, active;
    uint8_t connector, sensor;
};
bool madrid_goodix_bind(struct MadridGoodix *state, unsigned connector, unsigned rotation,
                        uint16_t raw_width, uint16_t raw_height,
                        const uint8_t *version, size_t version_bytes, const uint8_t *info, size_t info_bytes);
bool madrid_goodix_contacts(struct MadridGoodix *state, const uint8_t *data, size_t bytes,
                            uint64_t timestamp, struct MadridContacts *out);
int madrid_goodix_fifo_ready(unsigned connector, uint32_t controller, const struct geni_spi *spi);
int madrid_goodix_probe_fifo(struct MadridGoodix *state, unsigned connector, unsigned rotation,
                            uint16_t raw_width, uint16_t raw_height, uint32_t controller, struct geni_spi *spi);
int madrid_goodix_sample_fifo(struct MadridGoodix *state, uint32_t controller, struct geni_spi *spi,
                             uint64_t timestamp, struct MadridContacts *out);

#ifdef __cplusplus
}
#endif

#pragma once
#include "MadridTouch.h"

#ifdef __cplusplus
extern "C" {
#endif

enum {
    MADRID_HID_INPUT_ID = 1, MADRID_HID_MAX_ID = 2,
    MADRID_HID_CONTACT_BYTES = 6,
    MADRID_HID_INPUT_BYTES = 2 + MADRID_HID_CONTACT_BYTES * MADRID_FINGERS,
    MADRID_HID_DESCRIPTOR_CAPACITY = 768
};

/* One serialized owner and one digitizer per connector. A synchronous sink
 * must copy the packet before returning and may decline to accept it. */
typedef bool (*MadridHidSink)(void *context, unsigned connector, uint64_t timestamp,
                              const uint8_t *packet, size_t bytes);

// The provider owns clocks, power and IRQ masking. Confirm the mailbox and
// Berlin single-byte sync from a capture independent of the SPI info reply.
// No tool, firmware updater or gesture handler may share this IRQ session.
struct MadridIrqProfile {
    uint64_t generation;
    uint32_t controller, mailbox;
    uint16_t chip, irq, rotation, raw_width, raw_height, width_100um, height_100um;
    uint8_t connector, sensor;
    bool firmware_verified, sync_confirmed, exclusive;
};
enum MadridIrqResult {
    MADRID_IRQ_REJECTED,       // invalid caller, generation or duplicate time
    MADRID_IRQ_HANDLED,        // acknowledged and delivered, safe to unmask
    MADRID_IRQ_BACKPRESSURE,   // keep masked and retry delivery without any SPI
    MADRID_IRQ_REPROBE         // bus or framing error, keep masked until reprobed
};

// The provider masks one source before capture and only unmasks on HANDLED.
// Publish a fresh zeroed gate per probe. Keep its owner alive until both IRQ
// and work-loop callbacks are synchronized. Never run SPI from the IRQ.
struct MadridIrqGate {
    uint64_t generation, ticks;
    uint32_t source, state;
};
typedef enum MadridIrqResult (*MadridIrqWorker)(void *context, uint64_t generation, uint64_t ticks, bool retry);
bool madrid_irq_arm(struct MadridIrqGate *gate, uint64_t generation, uint32_t source);
bool madrid_irq_capture(struct MadridIrqGate *gate, uint64_t generation, uint32_t source, uint64_t ticks);
enum MadridIrqResult madrid_irq_drain(struct MadridIrqGate *gate, uint64_t generation, bool retry,
                                      MadridIrqWorker worker, void *context);
bool madrid_irq_stop(struct MadridIrqGate *gate, uint64_t generation, uint64_t after);

struct MadridHid {
    struct MadridGoodix link;
    struct MadridPoint last[MADRID_FINGERS];
    MadridHidSink sink;
    void *context;
    bool busy;
    struct geni_spi *spi;
    struct MadridIrqProfile irq;
    struct MadridContacts pending;
    bool fault;
};

/* Start with zeroed storage and a freshly probed Goodix. The two lengths
 * must be confirmed by the provider in hundredths of a centimetre. */
bool madrid_hid_open(struct MadridHid *stream, const struct MadridGoodix *link,
                     unsigned width_100um, unsigned height_100um, MadridHidSink sink, void *context);
size_t madrid_hid_descriptor(const struct MadridHid *stream, uint8_t *out, size_t capacity);
size_t madrid_hid_feature(const struct MadridHid *stream, unsigned id, uint8_t *out, size_t capacity);
bool madrid_hid_send(struct MadridHid *stream, const struct MadridContacts *contacts);
bool madrid_hid_poll(struct MadridHid *stream, uint32_t controller, struct geni_spi *spi, uint64_t timestamp);
// Use a dedicated serialized work loop with the source masked. Pin the
// exclusive SPI binding until close. Change generation on each new probe.
bool madrid_hid_irq_open(struct MadridHid *stream, const struct MadridIrqProfile *profile,
                         struct geni_spi *spi, MadridHidSink sink, void *context);
enum MadridIrqResult madrid_hid_irq(struct MadridHid *stream, uint64_t generation, uint64_t timestamp);
enum MadridIrqResult madrid_hid_retry(struct MadridHid *stream, uint64_t generation);
bool madrid_hid_close(struct MadridHid *stream, uint64_t timestamp);

#ifdef __cplusplus
}
#endif

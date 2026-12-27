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
struct MadridHid {
    struct MadridGoodix link;
    struct MadridPoint last[MADRID_FINGERS];
    MadridHidSink sink;
    void *context;
    bool busy;
};

/* Start with zeroed storage and a freshly probed Goodix. The two lengths
 * must be confirmed by the provider in hundredths of a centimetre. */
bool madrid_hid_open(struct MadridHid *stream, const struct MadridGoodix *link,
                     unsigned width_100um, unsigned height_100um, MadridHidSink sink, void *context);
size_t madrid_hid_descriptor(const struct MadridHid *stream, uint8_t *out, size_t capacity);
size_t madrid_hid_feature(const struct MadridHid *stream, unsigned id, uint8_t *out, size_t capacity);
bool madrid_hid_send(struct MadridHid *stream, const struct MadridContacts *contacts);
bool madrid_hid_poll(struct MadridHid *stream, uint32_t controller, struct geni_spi *spi, uint64_t timestamp);
bool madrid_hid_close(struct MadridHid *stream, uint64_t timestamp);

#ifdef __cplusplus
}
#endif

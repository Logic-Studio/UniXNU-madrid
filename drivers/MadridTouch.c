#include "MadridTouch.h"
#include "MadridWiring.inc"

/* Goodix Berlin public wire formats for Atlanta B and Marseille.
 * No writes to device registers. Extended vendor reports need a separate
 * decoder and a capture confirming their layout on each panel. */
static const uint8_t versions[2][12] = MADRID_GOODIX_VERSIONS;
enum { VERSION_LEN = 28, INFO_LEN = 256, HEADER = 8, POINT = 8 };

static uint16_t le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (uint16_t)p[1] << 8);
}

static uint32_t le32(const uint8_t *p)
{
    return le16(p) | (uint32_t)le16(p + 2) << 16;
}

static bool valid_sum(const uint8_t *data, size_t n)
{
    if (n < 2) return false;
    unsigned sum = 0;
    for (size_t i = 0; i < n-2; ++i) sum += data[i];
    return (uint16_t)sum == le16(data+n-2);
}

static bool expected_chip(unsigned connector, unsigned rotation, const uint8_t *version, size_t length)
{
    const struct MadridPanel *p = madrid_panel(connector);
    struct MadridPoint origin;
    if (!p || !version || length != VERSION_LEN || !valid_sum(version, VERSION_LEN) ||
        !madrid_touch(connector, p->chip, rotation, 0, 0, &origin)) return false;
    for (unsigned i = 0; i < 12; ++i)
        if (versions[connector-1][i] != version[10+i]) return false;
    return true;
}

/* Each result points at the touch address, both descriptor lengths and the
 * raw coordinate extents. The two IC info layouts place them differently. */
static const uint8_t *protocol(const uint8_t *info, size_t size)
{
    if (!info || size < 4) return NULL;
    size_t length = le16(info);
    if (length > size || length >= INFO_LEN || length < 14 || !valid_sum(info, length)) return NULL;
    const size_t end = length - 2;
    if (info[3] == 2) {
        const uint8_t *result = NULL;
        bool addresses = false;
        for (size_t pos = 12; pos < end;) {
            size_t packet = info[pos];
            if (packet < 4 || packet > end-pos) return NULL;
            uint32_t tag = le32(info+pos) >> 8;
            if (tag == 120) {
                if (addresses || packet < 28 || !le32(info+pos+4) || !le32(info+pos+22)) return NULL;
                addresses = true;
            } else if (tag == 160) {
                if (result || packet < 24) return NULL;
                result = info+pos+11;
            }
            pos += packet;
        }
        return addresses ? result : NULL;
    }
    if (info[3] != 1) return NULL;
    /* Fixed version, feature and channel fields, then five variable u16 lists. */
    size_t pos = 32;
    for (unsigned i = 0; i < 5; ++i) {
        if (pos >= end || info[pos] > 8) return NULL;
        pos += 1 + 2*info[pos];
    }
    if (pos+56 > end || !le32(info+pos) || !le32(info+pos+18)) return NULL;
    return info+pos+44;
}

bool madrid_goodix_bind(struct MadridGoodix *state, unsigned connector, unsigned rotation,
                        uint16_t raw_width, uint16_t raw_height,
                        const uint8_t *version, size_t version_bytes, const uint8_t *info, size_t info_bytes)
{
    if (!state) return false;
    *state = (struct MadridGoodix){0};
    if (!raw_width || !raw_height || !expected_chip(connector, rotation, version, version_bytes)) return false;
    const uint8_t *report = protocol(info, info_bytes);
    if (!report || le16(report+4) != HEADER || le16(report+6) != POINT ||
        le16(report+8) != raw_width || le16(report+10) != raw_height) return false;
    uint32_t address = le32(report);
    if (!address || address > UINT32_MAX - (MADRID_GOODIX_REPLY-1)) return false;
    state->connector = (uint8_t)connector;
    state->rotation = (uint16_t)rotation;
    state->sensor = version[23];
    state->address = address;
    state->width = raw_width;
    state->height = raw_height;
    return true;
}

bool madrid_goodix_contacts(struct MadridGoodix *state, const uint8_t *data, size_t bytes,
                            uint64_t timestamp, struct MadridContacts *out)
{
    if (!state || !state->address || !state->width || !state->height || !data || !out ||
        timestamp <= state->last_timestamp || bytes < HEADER || bytes > MADRID_GOODIX_REPLY) return false;
    const struct MadridPanel *p = madrid_panel(state->connector);
    if (!p || !valid_sum(data, HEADER) || data[0] != 0x80 || (data[3] & 0x10)) return false;
    unsigned count = data[2] & 15;
    size_t payload = count ? count*POINT + 2 : 0;
    if (count > MADRID_FINGERS || (bytes != HEADER+payload && bytes != MADRID_GOODIX_REPLY) ||
        (count && !valid_sum(data+HEADER, payload))) return false;

    struct MadridContacts contacts = { .timestamp = timestamp, .connector = state->connector,
                                       .palm = (data[2] & 0x10) != 0 };
    for (unsigned i = 0; i < count; ++i) {
        const uint8_t *item = data + HEADER + POINT*i;
        unsigned slot = item[0] >> 4;
        unsigned x = le16(item+2), y = le16(item+4), width = le16(item+6);
        if ((item[0] & 15) != 2 || slot >= MADRID_FINGERS || (contacts.active & (1u << slot)) ||
            x >= state->width || y >= state->height || width > 255) return false;
        struct MadridDigit *digit = &contacts.points[slot];
        if (!madrid_touch(state->connector, p->chip, state->rotation,
                          x*p->x_count/state->width, y*p->y_count/state->height, &digit->position))
            return false;
        digit->width = (uint16_t)width;
        contacts.active |= (uint16_t)(1u << slot);
    }
    if (contacts.palm) contacts.active = 0;
    contacts.pressed = contacts.active & ~state->active;
    contacts.released = state->active & ~contacts.active;
    *out = contacts;
    state->active = contacts.active;
    state->last_timestamp = timestamp;
    return true;
}

/* No DMA or automatic clock changes. Only a configured, clocked SPI engine
 * owned by the provider can enter this path. CS0, mode 0, MSB first. */
int madrid_goodix_fifo_ready(unsigned connector, uint32_t controller, const struct geni_spi *spi)
{
    const struct MadridPanel *p = madrid_panel(connector);
    if (!p || controller != p->spi || !spi || !spi->se.rd || !spi->se.wr ||
        !spi->cur_speed_hz || spi->cur_speed_hz > p->maximum_hz || spi->last_mode || spi->last_cs ||
        spi->info.protocol != GENI_PROTO_SPI || spi->info.tx_fifo_depth < 4 ||
        spi->info.fifo_width_bits != 32 || spi->tx_wm != 1 || !spi->poll_limit) return GENI_ERR_PARAM;
    if (spi->use_dma || spi->info.fifo_disabled) return GENI_ERR_NOTSUP;
    return 0;
}

static int read_fifo(unsigned connector, uint32_t controller, struct geni_spi *spi,
                     uint32_t address, uint8_t *rx, size_t size)
{
    if (!size || size > INFO_LEN || !address || address > UINT32_MAX - (size-1)) return GENI_ERR_PARAM;
    int status = madrid_goodix_fifo_ready(connector, controller, spi);
    if (status) return status;
    uint8_t tx[MADRID_GOODIX_PREFIX+INFO_LEN];
    tx[0] = 0xf1;
    for (unsigned i = 0; i < 4; ++i) tx[i+1] = (uint8_t)(address >> (24-8*i));
    for (size_t i = 5; i < size+MADRID_GOODIX_PREFIX; ++i) tx[i] = 0xff;
    return geni_spi_transfer(spi, tx, rx, size+MADRID_GOODIX_PREFIX, 0);
}

int madrid_goodix_probe_fifo(struct MadridGoodix *state, unsigned connector, unsigned rotation,
                            uint16_t raw_width, uint16_t raw_height, uint32_t controller, struct geni_spi *spi)
{
    if (!state) return GENI_ERR_PARAM;
    *state = (struct MadridGoodix){0};
    if (!raw_width || !raw_height) return GENI_ERR_PARAM;
    uint8_t version[MADRID_GOODIX_PREFIX+VERSION_LEN], info[MADRID_GOODIX_PREFIX+INFO_LEN];
    int rc = read_fifo(connector, controller, spi, 0x10014, version, VERSION_LEN);
    if (rc) return rc;
    if (!expected_chip(connector, rotation, version+MADRID_GOODIX_PREFIX, VERSION_LEN)) return GENI_ERR_PROTO;
    rc = read_fifo(connector, controller, spi, 0x10070, info, INFO_LEN);
    if (rc) return rc;
    return madrid_goodix_bind(state, connector, rotation, raw_width, raw_height,
                              version+MADRID_GOODIX_PREFIX, VERSION_LEN,
                              info+MADRID_GOODIX_PREFIX, INFO_LEN) ? 0 : GENI_ERR_PROTO;
}

int madrid_goodix_sample_fifo(struct MadridGoodix *state, uint32_t controller, struct geni_spi *spi,
                             uint64_t timestamp, struct MadridContacts *out)
{
    if (!state || !out || !state->address || timestamp <= state->last_timestamp) return GENI_ERR_PARAM;
    uint8_t rx[MADRID_GOODIX_PREFIX+MADRID_GOODIX_REPLY];
    int rc = read_fifo(state->connector, controller, spi, state->address, rx, MADRID_GOODIX_REPLY);
    if (rc) return rc;
    return madrid_goodix_contacts(state, rx+MADRID_GOODIX_PREFIX, MADRID_GOODIX_REPLY, timestamp, out)
        ? 0 : GENI_ERR_PROTO;
}

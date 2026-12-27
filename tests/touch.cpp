// Supply deterministic controller registers to the real QcomGeniSpi FIFO path.
// Every valid frame here is synthetic. No touch controller or host USB is used.
#include "MadridTouch.h"
#include "MadridWiring.inc"
#define EXPECT(x) do { if (!(x)) return __LINE__; } while (0)

namespace {
struct Model {
    uint8_t version[28], info[256], frame[MADRID_GOODIX_REPLY];
    uint32_t reg;
    unsigned length, receive, sent, read, transfers;
    bool bad;
};
void put(uint8_t *p, unsigned n) {
    p[0] = (uint8_t)n; p[1] = (uint8_t)(n >> 8);
}
void sum(uint8_t *p, size_t n) {
    unsigned total = 0;
    for (size_t i = 0; i < n-2; ++i) total += p[i];
    put(p+n-2, total);
}
void write_reg(void *ctx, uint32_t reg, uint32_t value) {
    Model &m = *static_cast<Model *>(ctx);
    if (reg == SE_SPI_TX_TRANS_LEN) m.length = value;
    if (reg == SE_SPI_RX_TRANS_LEN) m.receive = value;
    if (reg == SE_GENI_M_CMD0) {
        if (value != (GENI_M_CMD_TX_RX << GENI_M_OPCODE_SHIFT) || m.length != m.receive) m.bad = true;
        ++m.transfers;
        m.reg = m.sent = m.read = 0;
    }
    if (reg != SE_GENI_TX_FIFOn) return;
    for (unsigned i = 0; i < 4 && m.sent < m.length; ++i, ++m.sent) {
        uint8_t b = (uint8_t)(value >> (8*i));
        if (m.sent == 0) m.bad |= b != 0xf1;
        else if (m.sent < 5) m.reg = (m.reg << 8) | b;
        else m.bad |= b != 0xff;
    }
}
uint32_t read_reg(void *ctx, uint32_t reg) {
    Model &m = *static_cast<Model *>(ctx);
    unsigned available = m.sent - m.read;
    if (reg == SE_GENI_M_IRQ_STATUS)
        return m.bad ? GENI_M_CMD_FAILURE :
               m.sent == m.length ? GENI_M_CMD_DONE | GENI_M_RX_FIFO_LAST :
               GENI_M_TX_FIFO_WATERMARK | GENI_M_RX_FIFO_WATERMARK;
    if (reg == SE_GENI_RX_FIFO_STATUS)
        return (available+3)/4 | (m.sent == m.length ?
               GENI_RX_LAST | ((available%4) << GENI_RX_LAST_VALID_SHIFT) : 0);
    if (reg != SE_GENI_RX_FIFOn) return 0;
    const uint8_t *reply = nullptr;
    if (m.reg == 0x10014 && m.length == 8+sizeof(m.version)) reply = m.version;
    if (m.reg == 0x10070 && m.length == 8+sizeof(m.info)) reply = m.info;
    if (m.reg == 0x01234567 && m.length == 8+sizeof(m.frame)) reply = m.frame;
    if (!reply || !available) { m.bad = true; return 0; }
    uint32_t result = 0;
    for (unsigned i = 0; i < 4 && m.read < m.sent; ++i, ++m.read) {
        if (m.read >= 8) result |= (uint32_t)reply[m.read-8] << (i*8);
    }
    return result;
}
void finger(uint8_t *p, unsigned id, unsigned x, unsigned y) {
    p[0] = (uint8_t)(id << 4 | 2);
    put(p+2, x); put(p+4, y); put(p+6, 11);
}
void event(Model &m, unsigned count, unsigned palm = 0) {
    m.frame[0] = 0x80;
    m.frame[2] = (uint8_t)(count | (palm << 4));
    sum(m.frame, 8);
    if (count) sum(m.frame+8, 8*count+2);
}
void setup(Model &m, unsigned connector, bool v2, unsigned width, unsigned height) {
    const uint8_t versions[2][12] = MADRID_GOODIX_VERSIONS;
    for (unsigned i = 0; i < 12; ++i) m.version[10+i] = versions[connector-1][i];
    m.version[23] = 7;
    sum(m.version, 28);
    m.info[3] = v2 ? 2 : 1;
    if (v2) {
        put(m.info, 66);
        m.info[12] = 28; m.info[13] = 120;
        m.info[16] = 1; m.info[34] = 2;
        m.info[40] = 24; m.info[41] = 160;
    } else {
        put(m.info, 99);
        m.info[32] = 2;
        m.info[41] = 1; m.info[59] = 2;
    }
    auto p = m.info + (v2 ? 51 : 85);
    put(p, 0x4567); put(p+2, 0x0123);
    put(p+4, 8); put(p+6, 8);
    put(p+8, width); put(p+10, height);
    sum(m.info, m.info[0]);
}
}

int madrid_touch_test() {
    for (unsigned id = 1; id <= 2; ++id) {
        Model model{};
        const auto *panel = madrid_panel(id);
        const unsigned w = panel->x_count * 2, h = panel->y_count * 2;
        const unsigned rot = id == 1 ? MADRID_NATIVE : MADRID_CW;
        setup(model, id, id == 1, w, h);
        MadridGoodix link{};
        MadridContacts out{};
        geni_spi spi{};
        spi.se = {&model, read_reg, write_reg, nullptr};
        spi.info.protocol = GENI_PROTO_SPI;
        spi.info.tx_fifo_depth = 16;
        spi.info.fifo_width_bits = 32;
        spi.tx_wm = 1;
        spi.cur_speed_hz = panel->maximum_hz;
        spi.poll_limit = 20;
        auto probe = [&]() {
            return madrid_goodix_probe_fifo(&link, id, rot, w, h, panel->spi, &spi);
        };
        spi.info.fifo_disabled = 1;
        EXPECT(probe() == GENI_ERR_NOTSUP);
        spi.info.fifo_disabled = 0;
        spi.cur_speed_hz++;
        EXPECT(probe() == GENI_ERR_PARAM);
        spi.cur_speed_hz--;
        spi.last_mode = 1;
        EXPECT(probe() == GENI_ERR_PARAM);
        spi.last_mode = 0;
        EXPECT(!model.transfers && !link.address);
        EXPECT(!probe() && model.transfers == 2 && !model.bad);
        EXPECT(link.address == 0x01234567 && link.sensor == 7 && link.width == w);
        finger(model.frame+8, 1, 0, 0);
        finger(model.frame+16, 9, w-1, h-1);
        event(model, 2);
        EXPECT(madrid_goodix_sample_fifo(&link, panel->spi+1, &spi, 1, &out) == GENI_ERR_PARAM);
        EXPECT(!madrid_goodix_sample_fifo(&link, panel->spi, &spi, 1, &out));
        EXPECT(model.transfers == 3 && !model.bad && out.active == 514 && out.pressed == 514 &&
               out.released == 0 && out.connector == id);
        EXPECT(out.points[1].position.x == (id == 1 ? 0 : 595) && out.points[1].position.y == 0);
        EXPECT(out.points[9].position.x == (id == 1 ? 1207 : 0) &&
               out.points[9].position.y == (id == 1 ? 2623 : 975));
        EXPECT(madrid_goodix_sample_fifo(&link, panel->spi, &spi, 1, &out) == GENI_ERR_PARAM);
        auto decode = [&](size_t bytes, uint64_t stamp) {
            return madrid_goodix_contacts(&link, model.frame, bytes, stamp, &out);
        };
        for (size_t n = 0; n < 26; ++n) EXPECT(!decode(n, 2));
        for (size_t n = 0; n < 26; ++n) {
            model.frame[n] ^= 1;
            EXPECT(!decode(26, 2));
            model.frame[n] ^= 1;
        }
        finger(model.frame+16, 1, 20, 40);
        event(model, 2);
        EXPECT(!decode(26, 2));
        finger(model.frame+8, 10, 20, 40);
        event(model, 1);
        EXPECT(!decode(18, 2));
        finger(model.frame+8, 1, w, 0);
        event(model, 1);
        EXPECT(!decode(18, 2));
        EXPECT(out.timestamp == 1 && out.active == 514 && link.last_timestamp == 1);
        finger(model.frame+8, 1, 20, 40);
        event(model, 1);
        EXPECT(decode(18, 2) && !out.pressed && out.active == 2 && out.released == 512);
        EXPECT(out.points[1].position.x == (id == 1 ? 10 : 575));
        event(model, 1, 1);
        EXPECT(decode(18, 3) && out.palm && !out.active && out.released == 2);
        for (unsigned n = 0; n < 10; ++n) finger(model.frame+8+n*8, n, 3*n, 5*n);
        event(model, 10);
        EXPECT(decode(90, 4) && out.active == 1023 && out.pressed == 1023 && !out.palm);
        event(model, 0);
        EXPECT(decode(8, 5) && !out.active && out.released == 1023);
        auto bind = [&](size_t bytes) {
            return madrid_goodix_bind(&link, id, rot, w, h, model.version, 28, model.info, bytes);
        };
        for (unsigned n = 0; n < model.info[0]; ++n) EXPECT(!bind(n));
        EXPECT(!link.address);
        model.info[id == 1 ? 12 : 32] = id == 1 ? 0 : 9;
        sum(model.info, model.info[0]);
        EXPECT(!bind(256) && !link.address);
        model = {};
        setup(model, id, id == 1, w, h);
        model.version[10] ^= 1;
        sum(model.version, 28);
        EXPECT(!bind(256));
        EXPECT(probe() == GENI_ERR_PROTO && model.transfers == 1 && !link.address);
        model = {};
        setup(model, id, id == 1, w, h);
        EXPECT(!madrid_goodix_bind(&link, id, rot, w-1, h, model.version, 28, model.info, 256));
        if (id == 2) {
            EXPECT(!madrid_goodix_bind(&link, id, 0, w, h, model.version, 28, model.info, 256));
            EXPECT(madrid_goodix_bind(&link, id, MADRID_CCW, w, h, model.version, 28, model.info, 256));
            finger(model.frame+8, 4, 0, 0);
            event(model, 1);
            EXPECT(decode(18, 1) && out.points[4].position.x == 0 && out.points[4].position.y == 975);
        }
    }
    return 0;
}

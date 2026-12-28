// Supply deterministic controller registers to the real QcomGeniSpi FIFO path.
// Every valid frame here is synthetic. No touch controller or host USB is used.
#include "MadridHid.h"
#include "MadridWiring.inc"
#define EXPECT(x) do { if (!(x)) return __LINE__; } while (0)

namespace {
struct Model {
    uint8_t version[28], info[256], frame[MADRID_GOODIX_REPLY];
    uint32_t reg;
    unsigned length, receive, sent, read, transfers, acknowledgements;
    bool bad, tx_only, reject_ack, timeout_ack, fail_read;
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
        m.tx_only = value == (GENI_M_CMD_TX_ONLY << GENI_M_OPCODE_SHIFT);
        if (m.tx_only) {
            if (m.length != 6) m.bad = true;
        } else if (value != (GENI_M_CMD_TX_RX << GENI_M_OPCODE_SHIFT) || m.length != m.receive) m.bad = true;
        ++m.transfers;
        m.reg = m.sent = m.read = 0;
    }
    if (reg != SE_GENI_TX_FIFOn) return;
    for (unsigned i = 0; i < 4 && m.sent < m.length; ++i, ++m.sent) {
        uint8_t b = (uint8_t)(value >> (8*i));
        if (m.sent == 0) m.bad |= b != (m.tx_only ? 0xf0 : 0xf1);
        else if (m.sent < 5) m.reg = (m.reg << 8) | b;
        else if (m.tx_only) {
            if (m.sent != 5 || b || m.reg != 0x01234567) m.bad = true;
            ++m.acknowledgements;
        } else m.bad |= b != 0xff;
    }
}
uint32_t read_reg(void *ctx, uint32_t reg) {
    Model &m = *static_cast<Model *>(ctx);
    unsigned available = m.sent - m.read;
    if (reg == SE_GENI_M_IRQ_STATUS) {
        if (m.bad || (m.tx_only ? m.reject_ack : m.fail_read)) return GENI_M_CMD_FAILURE;
        if (m.tx_only) return m.timeout_ack ? 0 : GENI_M_CMD_DONE;
        return m.sent == m.length ? GENI_M_CMD_DONE | GENI_M_RX_FIFO_LAST :
               GENI_M_TX_FIFO_WATERMARK | GENI_M_RX_FIFO_WATERMARK;
    }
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

namespace {
struct Delivery {
    MadridHid stream;
    uint8_t packet[MADRID_HID_INPUT_BYTES];
    uint64_t stamp;
    unsigned connector, accepted;
    bool reject, invalid;
};
bool receive(void *ctx, unsigned connector, uint64_t stamp, const uint8_t *data, size_t bytes) {
    auto &sink = *static_cast<Delivery *>(ctx);
    if (sink.connector != connector || !sink.stream.busy || sink.stamp >= stamp ||
        bytes != 62 || data[0] != 1 || !data[61] || data[61] > 10 ||
        madrid_hid_close(&sink.stream, stamp+1) ||
        madrid_hid_irq(&sink.stream, sink.stream.irq.generation, stamp+1) != MADRID_IRQ_REJECTED ||
        madrid_hid_retry(&sink.stream, sink.stream.irq.generation) != MADRID_IRQ_REJECTED) sink.invalid = true;
    if (sink.invalid || sink.reject) return false;
    for (size_t i = 0; i < bytes; ++i) sink.packet[i] = data[i];
    ++sink.accepted;
    sink.stamp = stamp;
    return true;
}
bool point(const Delivery &sink, unsigned i, bool down, unsigned id, unsigned x, unsigned y) {
    auto p = sink.packet + 1 + i*6;
    return p[0] == down && p[1] == id && p[2]+256u*p[3] == x && p[4]+256u*p[5] == y;
}
MadridIrqProfile irq_model(unsigned connector, unsigned rotation, Model &m, geni_spi &spi) {
    const auto *p = madrid_panel(connector);
    setup(m, connector, connector == 1, p->x_count, p->y_count);
    spi.se = {&m, read_reg, write_reg, nullptr};
    spi.info.protocol = GENI_PROTO_SPI;
    spi.info.tx_fifo_depth = 16;
    spi.info.fifo_width_bits = 32;
    spi.tx_wm = 1;
    spi.cur_speed_hz = p->maximum_hz;
    spi.poll_limit = 20;
    return {19, p->spi, 0x01234567, p->chip, p->irq, uint16_t(rotation), p->x_count, p->y_count,
            p->physical_width, p->physical_height, uint8_t(connector), 7, true, true, true};
}
int test_irq(unsigned connector) {
    const auto *other = madrid_panel(3-connector);
    const auto *p = madrid_panel(connector);
    Model m{};
    geni_spi spi{};
    auto g = irq_model(connector, connector == 1 ? MADRID_NATIVE : MADRID_CCW, m, spi);
    Delivery sink{};
    sink.connector = connector;
    auto &s = sink.stream;
    auto open = [&]() { return madrid_hid_irq_open(&s, &g, &spi, receive, &sink); };
    auto irq = [&](uint64_t t) { return madrid_hid_irq(&s, g.generation, t); };
    auto retry = [&]() { return madrid_hid_retry(&s, g.generation); };
    auto good = g;
#define BAD(field, value) do { g.field = value; EXPECT(!open()); g = good; } while (0)
    BAD(generation, 0);
    BAD(chip, other->chip);
    BAD(controller, other->spi);
    BAD(irq, other->irq);
    BAD(width_100um, other->physical_width);
    BAD(firmware_verified, false);
    BAD(sync_confirmed, false);
    BAD(exclusive, false);
    BAD(mailbox, 0);
    BAD(mailbox, UINT32_MAX);
    EXPECT(!m.transfers);
    BAD(sensor, 8);
    BAD(mailbox, 0x01234568);
    BAD(raw_height, 1);
    EXPECT(m.transfers == 6 && !m.acknowledgements);
#undef BAD
    EXPECT(open() && !open() && m.transfers == 8);
    EXPECT(madrid_hid_irq(&s, 18, 1) == MADRID_IRQ_REJECTED && irq(0) == MADRID_IRQ_REJECTED);
    MadridContacts blank{};
    blank.timestamp = 1;
    blank.connector = (uint8_t)connector;
    EXPECT(!madrid_hid_poll(&s, p->spi, &spi, 1) && !madrid_hid_send(&s, &blank));
    EXPECT(!m.acknowledgements && m.transfers == 8 && retry() == MADRID_IRQ_REJECTED);
    finger(m.frame+8, 3, 20, 25);
    event(m, 1);
    sink.reject = true;
    EXPECT(irq(1) == MADRID_IRQ_BACKPRESSURE && m.acknowledgements == 1 && m.transfers == 10);
    EXPECT(!s.link.active && !s.link.last_timestamp && !sink.accepted && s.pending.timestamp == 1);
    EXPECT(madrid_hid_retry(&s, 20) == MADRID_IRQ_REJECTED);
    EXPECT(retry() == MADRID_IRQ_BACKPRESSURE && irq(2) == MADRID_IRQ_BACKPRESSURE);
    EXPECT(!madrid_hid_close(&s, 1) && !s.fault);
    event(m, 0);
    sink.reject = false;
    EXPECT(retry() == MADRID_IRQ_HANDLED && m.transfers == 10 && m.acknowledgements == 1);
    EXPECT(sink.accepted == 1 && sink.stamp == 1 && s.link.active == 8 && !s.pending.timestamp);
    EXPECT(point(sink, 0, true, 3, connector == 1 ? 20 : 25, connector == 1 ? 25 : 955));
    EXPECT(irq(1) == MADRID_IRQ_REJECTED && retry() == MADRID_IRQ_REJECTED && m.transfers == 10);
    EXPECT(irq(2) == MADRID_IRQ_HANDLED && !s.link.active && sink.accepted == 2);
    EXPECT(point(sink, 0, false, 3, connector == 1 ? 20 : 25, connector == 1 ? 25 : 955));
    EXPECT(irq(3) == MADRID_IRQ_HANDLED && sink.accepted == 2 && m.acknowledgements == 3);
    event(m, 1);
    EXPECT(irq(4) == MADRID_IRQ_HANDLED && s.link.active == 8);
    event(m, 0);
    m.reject_ack = true;
    EXPECT(irq(5) == MADRID_IRQ_REPROBE && s.fault && s.link.active == 8 && !s.pending.timestamp);
    EXPECT(irq(6) == MADRID_IRQ_REPROBE && retry() == MADRID_IRQ_REPROBE && m.acknowledgements == 5);
    EXPECT(m.transfers == 18 && !m.bad && sink.accepted == 3);
    sink.reject = true;
    EXPECT(!madrid_hid_close(&s, 7) && s.link.active == 8);
    sink.reject = false;
    EXPECT(madrid_hid_close(&s, 8) && sink.accepted == 4 && !s.sink && m.transfers == 18);
    EXPECT(irq(9) == MADRID_IRQ_REJECTED && retry() == MADRID_IRQ_REJECTED);
    m.reject_ack = false;
    for (unsigned mode = 0; mode < 5; ++mode) {
        ++g.generation;
        EXPECT(open());
        event(m, 1);
        unsigned transfers = m.transfers;
        unsigned acks = m.acknowledgements;
        if (mode == 0) m.frame[7] ^= 1;
        if (mode == 1) m.fail_read = true;
        if (mode == 2) m.timeout_ack = true;
        if (mode == 3) spi.use_dma = 1;
        if (mode == 4) s.irq.mailbox++;
        EXPECT(madrid_hid_irq(&s, g.generation-1, 9) == MADRID_IRQ_REJECTED);
        EXPECT(irq(9) == MADRID_IRQ_REPROBE && !s.link.active && !s.pending.timestamp);
        EXPECT(m.transfers == transfers + (mode == 2 ? 2u : mode >= 3 ? 0u : 1u));
        EXPECT(m.acknowledgements == acks + (mode == 2));
        EXPECT(madrid_hid_close(&s, 10) && sink.accepted == 4);
        spi.use_dma = 0;
        m.fail_read = m.timeout_ack = false;
    }
    EXPECT(!m.bad && !sink.invalid);
    return 0;
}

int test_hid() {
    Model fake[2]{};
    geni_spi spi[2]{};
    Delivery sink[2]{};
    for (unsigned i = 0; i < 2; ++i) {
        unsigned c = i+1;
        auto p = madrid_panel(c);
        auto &m = fake[i];
        auto &s = sink[i];
        s.connector = c;
        setup(m, c, i == 0, p->x_count, p->y_count);
        spi[i].se = {&m, read_reg, write_reg, nullptr};
        spi[i].info.protocol = GENI_PROTO_SPI;
        spi[i].info.tx_fifo_depth = 16;
        spi[i].info.fifo_width_bits = 32;
        spi[i].tx_wm = 1;
        spi[i].cur_speed_hz = p->maximum_hz;
        spi[i].poll_limit = 20;
        MadridGoodix link{};
        EXPECT(!madrid_goodix_probe_fifo(&link, c, i ? MADRID_CCW : MADRID_NATIVE,
                                         p->x_count, p->y_count, p->spi, &spi[i]));
        unsigned w = i ? 378 : 732, h = i ? 619 : 1590;
        EXPECT(!madrid_hid_open(&s.stream, &link, w, h, nullptr, &s));
        EXPECT(!madrid_hid_open(&s.stream, &link, h, w, receive, &s));
        EXPECT(madrid_hid_open(&s.stream, &link, w, h, receive, &s));
        EXPECT(!madrid_hid_open(&s.stream, &link, w, h, receive, &s));
        uint8_t descriptor[MADRID_HID_DESCRIPTOR_CAPACITY]{};
        size_t n = madrid_hid_descriptor(&s.stream, descriptor, sizeof(descriptor));
        EXPECT(n == 595 && descriptor[0] == 5 && descriptor[1] == 13 && descriptor[3] == 4 &&
               descriptor[n-1] == 0xc0 && !descriptor[n]);
        descriptor[0] = 0xee;
        EXPECT(!madrid_hid_descriptor(&s.stream, descriptor, n-1) && descriptor[0] == 0xee);
        EXPECT(!madrid_hid_feature(&s.stream, 2, descriptor, 1) && descriptor[0] == 0xee);
        EXPECT(!madrid_hid_feature(&s.stream, 1, descriptor, sizeof(descriptor)));
        EXPECT(madrid_hid_feature(&s.stream, 2, descriptor, sizeof(descriptor)) == 2 &&
               descriptor[0] == 2 && descriptor[1] == 10);
        /* Both controllers use slot 7 simultaneously. Keep their lifetimes separate. */
        finger(m.frame+8, 7, 0, 0);
        event(m, 1);
        EXPECT(!madrid_hid_poll(&s.stream, madrid_panel(2-i)->spi, &spi[i], 1));
        EXPECT(madrid_hid_poll(&s.stream, p->spi, &spi[i], 1));
        EXPECT(s.packet[61] == 1 && point(s, 0, true, 7, 0, i ? 975 : 0));
    }
    for (unsigned i = 0; i < 2; ++i) {
        auto p = madrid_panel(i+1);
        auto &s = sink[i];
        auto &m = fake[i];
        auto sample = [&](uint64_t ts) { return madrid_hid_poll(&s.stream, p->spi, &spi[i], ts); };
        EXPECT(!sample(1) && s.accepted == 1);
        finger(m.frame+8, 7, 3, 9);
        event(m, 1);
        EXPECT(sample(2) && point(s, 0, true, 7, i ? 9 : 3, i ? 972 : 9));
        finger(m.frame+8, 5, p->x_count-1, p->y_count-1);
        event(m, 1);
        m.frame[14] ^= 1;
        EXPECT(!sample(3));
        m.frame[14] ^= 1;
        s.reject = true;
        EXPECT(!sample(3) && s.stream.link.last_timestamp == 2 && s.stream.link.active == 128);
        s.reject = false;
        EXPECT(sample(3) && s.packet[61] == 2 &&
               point(s, 0, true, 5, i ? 595 : 1207, i ? 0 : 2623) &&
               point(s, 1, false, 7, i ? 9 : 3, i ? 972 : 9));
        for (unsigned pos = 13; pos < 61; ++pos) EXPECT(!s.packet[pos]);
        event(m, 1, 1);
        EXPECT(sample(4) && s.packet[61] == 1 && point(s, 0, false, 5, i ? 595 : 1207, i ? 0 : 2623));
        event(m, 0);
        EXPECT(sample(5) && s.accepted == 4);
        MadridContacts wrong{};
        wrong.connector = (uint8_t)(2-i);
        wrong.timestamp = 6;
        EXPECT(!madrid_hid_send(&s.stream, &wrong));
        wrong.connector = (uint8_t)(i+1);
        wrong.active = 2;
        EXPECT(!madrid_hid_send(&s.stream, &wrong));
        wrong.pressed = 2;
        wrong.points[1].position.x = p->width;
        EXPECT(!madrid_hid_send(&s.stream, &wrong));
        for (unsigned j = 0; j < 10; ++j) finger(m.frame+8+j*8, 9-j, 2*j, j);
        event(m, 10);
        EXPECT(sample(6) && s.accepted == 5 && s.packet[61] == 10);
        s.reject = true;
        EXPECT(!madrid_hid_close(&s.stream, 7) && s.stream.link.active == 1023);
        for (unsigned j = 0; j < 10; ++j)
            EXPECT(point(s, 9-j, true, 9-j, i ? j : 2*j, i ? 975-2*j : j));
        s.reject = false;
        EXPECT(madrid_hid_close(&s.stream, 7) && s.packet[61] == 10 && s.accepted == 6);
        for (unsigned j = 0; j < 10; ++j)
            EXPECT(point(s, 9-j, false, 9-j, i ? j : 2*j, i ? 975-2*j : j));
        EXPECT(!sample(8) && !s.invalid && !s.stream.sink && !m.bad);
    }
    return 0;
}
}

#include "DigitizerFixture.h"

static int digitizer_test() {
    using namespace hidtest;
    IOService providers[2];
    Model m[2]{};
    geni_spi bus[2]{};
    MadridIrqProfile g[2] = {irq_model(1, MADRID_NATIVE, m[0], bus[0]), irq_model(2, MADRID_CCW, m[1], bus[1])};
    auto open = [&](unsigned n) { return madrid_digitizer_open(&providers[n], &g[n], &bus[n]); };
    providers[0].inactive = true;
    EXPECT(!open(0) && !m[0].transfers);
    providers[0].inactive = false;
    g[0].exclusive = false;
    EXPECT(!open(0) && !m[0].transfers);
    g[0].exclusive = true;
    const Failure faults[] = {Init, Property, Attach, Start, Allocate};
    for (auto fault : faults) {
        fail = fault;
        EXPECT(!open(0) && !used[0] && !bufferHeld && !invalid);
    }
    EXPECT(starts == 2 && attaches == 2 && detaches == 2 && releases == 6);
    fail = None;
    auto *front = open(0);
    auto *rear = open(1);
    EXPECT(front && rear && front != rear && starts == 4);
    EXPECT(front->newLocationIDNumber()->value == g[0].controller &&
           rear->newLocationIDNumber()->value == g[1].controller);
    EXPECT(front->newProductString()->text[10] == '9' && rear->newProductString()->text[10] == '6');
    EXPECT(front->newReportDescriptor(nullptr) == kIOReturnBadArgument);
    IOBufferMemoryDescriptor output{};
    output.size = 1;
    EXPECT(front->getReport(&output, kIOHIDReportTypeFeature, 2) == kIOReturnBadArgument);
    output.size = 62;
    EXPECT(front->getReport(&output, kIOHIDReportTypeInput, 2) == kIOReturnUnsupported);
    EXPECT(front->getReport(&output, kIOHIDReportTypeFeature, 1) == kIOReturnUnsupported);
    output.shortWrite = true;
    EXPECT(front->getReport(&output, kIOHIDReportTypeFeature, 2) == kIOReturnIOError);
    output.shortWrite = false;
    EXPECT(!front->getReport(&output, kIOHIDReportTypeFeature, 0x102) && output.size == 2 &&
           output.data[0] == 2 && output.data[1] == 10);
    const uint64_t stamp = (1ULL << 42) + 101;
    for (auto &model : m) {
        finger(model.frame+8, 6, 3, 9);
        event(model, 1);
    }
    unsigned before = m[0].transfers;
    EXPECT(madrid_digitizer_irq(front, 18, stamp) == MADRID_IRQ_REJECTED && m[0].transfers == before);
    EXPECT(!madrid_digitizer_capture(front, 19, g[1].irq, stamp));
    EXPECT(!madrid_digitizer_capture(front, 18, g[0].irq, stamp));
    EXPECT(madrid_digitizer_capture(front, 19, g[0].irq, stamp));
    EXPECT(!madrid_digitizer_capture(front, 19, g[0].irq, stamp+1));
    EXPECT(madrid_digitizer_retry(front, 19) == MADRID_IRQ_REJECTED);
    EXPECT(madrid_digitizer_drain(front, 20) == MADRID_IRQ_REJECTED && m[0].transfers == before);
    fail = Allocate;
    EXPECT(madrid_digitizer_drain(front, 19) == MADRID_IRQ_BACKPRESSURE);
    EXPECT(madrid_digitizer_drain(front, 19) == MADRID_IRQ_REJECTED);
    EXPECT(!madrid_digitizer_capture(front, 19, g[0].irq, stamp+1));
    fail = Deliver;
    EXPECT(madrid_digitizer_retry(front, 19) == MADRID_IRQ_BACKPRESSURE && !bufferHeld);
    fail = None;
    EXPECT(madrid_digitizer_irq(rear, 19, stamp) == MADRID_IRQ_HANDLED);
    EXPECT(rear->frame[2] == 6 && rear->frame[3] == 9 && rear->frame[5] + 256*rear->frame[6] == 972);
    EXPECT(!front->delivered && madrid_digitizer_retry(front, 19) == MADRID_IRQ_HANDLED);
    EXPECT(!madrid_digitizer_capture(front, 19, g[0].irq, stamp));
    EXPECT(madrid_digitizer_drain(front, 19) == MADRID_IRQ_REJECTED);
    EXPECT(front->stamp == stamp && front->frame[2] == 6 && front->frame[3] == 3 && front->frame[5] == 9);
    EXPECT(!madrid_digitizer_close(&front, 18, stamp+1) && !madrid_digitizer_close(&front, 19, stamp));
    fail = Deliver;
    EXPECT(!madrid_digitizer_close(&front, 19, stamp+1) && front && !bufferHeld && !terminations);
    EXPECT(!madrid_digitizer_capture(front, 19, g[0].irq, stamp+2));
    fail = Terminate;
    touchOwner = &front;
    EXPECT(!madrid_digitizer_close(&front, 19, stamp+1) && front && terminations == 1);
    EXPECT(!touchOwner && !invalid);
    EXPECT(front->delivered == 2 && !front->frame[1] && front->frame[2] == 6 && front->stamp == stamp+1);
    EXPECT(madrid_digitizer_irq(front, 19, stamp+2) == MADRID_IRQ_REJECTED);
    fail = None;
    EXPECT(madrid_digitizer_close(&front, 19, stamp+2) && !front && terminations == 2);
    EXPECT(m[0].transfers == before+2 && m[0].acknowledgements == 1);
    EXPECT(madrid_digitizer_retry(front, 19) == MADRID_IRQ_REJECTED);
    rear->inactive = true;
    EXPECT(madrid_digitizer_irq(rear, 19, stamp+1) == MADRID_IRQ_REJECTED);
    EXPECT(madrid_digitizer_close(&rear, 19, stamp+1) && !rear && terminations == 2);
    EXPECT(!madrid_digitizer_close(&rear, 19, stamp+2) && releases == 8);
    EXPECT(m[1].transfers == 4 && m[1].acknowledgements == 1 && !invalid && !bufferHeld && !used[0] && !used[1]);
    return 0;
}

#ifndef MADRID_QEMU
/* Two validated contacts at opposite corners, then both released. Export
 * synthetic samples only for the host-side independent descriptor parser. */
extern "C" size_t madrid_hid_fixture(unsigned connector, uint8_t *out, size_t capacity) {
    auto p = madrid_panel(connector);
    if (!p || !out || capacity < MADRID_HID_DESCRIPTOR_CAPACITY + 2 + 2*MADRID_HID_INPUT_BYTES) return 0;
    Model model{};
    geni_spi spi{};
    auto profile = irq_model(connector, connector == 1 ? MADRID_NATIVE : MADRID_CW, model, spi);
    Delivery sink{};
    sink.connector = connector;
    auto &s = sink.stream;
    if (!madrid_hid_irq_open(&s, &profile, &spi, receive, &sink)) return 0;
    size_t n = madrid_hid_descriptor(&s, out, MADRID_HID_DESCRIPTOR_CAPACITY);
    if (!n || madrid_hid_feature(&s, 2, out+n, 2) != 2) return 0;
    n += 2;
    finger(model.frame+8, 9, p->x_count-1, p->y_count-1);
    finger(model.frame+16, 0, 0, 0);
    event(model, 2);
    if (madrid_hid_irq(&s, profile.generation, 1) != MADRID_IRQ_HANDLED) return 0;
    for (uint8_t v : sink.packet) out[n++] = v;
    event(model, 0);
    sink.reject = true;
    if (madrid_hid_irq(&s, profile.generation, 2) != MADRID_IRQ_BACKPRESSURE) return 0;
    sink.reject = false;
    if (madrid_hid_retry(&s, profile.generation) != MADRID_IRQ_HANDLED ||
        model.bad || model.transfers != 6 || model.acknowledgements != 2 || sink.accepted != 2 ||
        !madrid_hid_close(&s, 3)) return 0;
    for (uint8_t v : sink.packet) out[n++] = v;
    return n;
}
#endif

int madrid_touch_test() {
    if (int failure = digitizer_test()) return failure;
    if (int failure = test_hid()) return failure;
    if (int failure = test_irq(1)) return failure;
    if (int failure = test_irq(2)) return failure;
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

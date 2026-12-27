// Exercise the real QcomQshSensors manager with a deterministic QRTR peer.
#include "MadridSensors.h"
#define EXPECT(expr) do { if (!(expr)) return __LINE__; } while (0)

namespace {
struct Peer {
    uint64_t now;
    unsigned sent, found, delivered;
    uint16_t tx[SNS_CONNS];
    SnsSample last;
};

uint64_t clock_ms(void *ctx) { return static_cast<Peer *>(ctx)->now; }
int send_packet(void *ctx, unsigned conn, uint32_t node, uint32_t port, const uint8_t *data, uint32_t length) {
    SscQmi m{};
    if (node != 7 || port != 19 || conn > 5 || ssc_qmi_parse(data, length, &m) ||
        m.type != SSC_QMI_REQUEST || m.message != SSC_QMI_REQ || !m.transaction) return -1;
    auto &p = *static_cast<Peer *>(ctx);
    ++p.sent;
    p.tx[conn] = m.transaction;
    return 0;
}
void discovered(void *ctx, unsigned kind) { static_cast<Peer *>(ctx)->found |= 1u << kind; }
void receive_sample(void *ctx, const SnsSample *value) {
    auto &p = *static_cast<Peer *>(ctx);
    ++p.delivered;
    p.last = *value;
}
void put16(uint8_t *p, unsigned n) { p[0] = n & 255; p[1] = n >> 8; }
bool answer(MadridSensors &hub, unsigned slot, unsigned txn) {
    uint8_t bytes[] = {SSC_QMI_RESPONSE,0,0,SSC_QMI_REQ,0,7,0, 2,4,0,0,0,0,0};
    put16(bytes + 1, txn);
    return madrid_sensors_receive(&hub, slot, 7, 19, 3, bytes, sizeof(bytes));
}
void put_id(SpbOut *out, unsigned field, SscSuid suid) {
    const auto mark = spb_open(out, field);
    spb_put_fixed64(out, 1, suid.low);
    spb_put_fixed64(out, 2, suid.high);
    spb_close(out, mark);
}
uint32_t report(uint8_t (&pkt)[512], SscSuid suid, uint32_t msg, uint64_t ticks,
                const uint8_t *payload, unsigned n, bool repeated = false) {
    SpbOut out{};
    spb_out(&out, pkt+12, sizeof(pkt)-12);
    put_id(&out, 1, suid);
    for (int i = 0; i <= int(repeated); ++i) {
        const auto mark = spb_open(&out, 2);
        spb_put_fixed32(&out, 1, msg);
        spb_put_fixed64(&out, 2, ticks);
        spb_put_bytes(&out, 3, payload, n);
        spb_close(&out, mark);
    }
    const auto count = spb_done(&out);
    pkt[0] = SSC_QMI_INDICATION;
    put16(pkt+1, 0);
    put16(pkt+3, SSC_QMI_REPORT);
    put16(pkt+5, count+5);
    pkt[7] = 2;
    put16(pkt+8, count+2);
    put16(pkt+10, count);
    return count+12;
}
unsigned discover(uint8_t (&pkt)[512], SscSuid id, bool multiple) {
    uint8_t blob[128];
    SpbOut out{};
    spb_out(&out, blob, sizeof(blob));
    spb_put_string(&out, 1, "proximity");
    put_id(&out, 2, id);
    if (multiple) put_id(&out, 2, {0x101,0x202});
    return report(pkt, ssc_suid_lookup, SSC_MSG_SUID_EVENT, 10, blob, spb_done(&out));
}
unsigned attributes(uint8_t (&pkt)[512], SscSuid id, int stream) {
    uint8_t blob[128];
    SpbOut out{};
    spb_out(&out, blob, sizeof(blob));
    auto attr = spb_open(&out, 1);
    spb_put_varint(&out, 1, SSC_ATTR_STREAM_TYPE);
    auto value = spb_open(&out, 2);
    auto data = spb_open(&out, 1);
    spb_put_fixed64(&out, 4, stream);
    spb_close(&out, data);
    spb_close(&out, value);
    spb_close(&out, attr);
    return report(pkt, id, SSC_MSG_ATTR_EVENT, 11, blob, spb_done(&out));
}
}

int madrid_sensors_test() {
    static MadridSensors hub{};
    SfxAxes axes[3]{};
    Peer p{};
    SnsOps ops{};
    ops.context = &p;
    ops.now_ms = clock_ms;
    ops.send = send_packet;
    ops.found = discovered;
    ops.sample = receive_sample;
    auto &core = hub.core;
    const unsigned kind = PaganiSensorProximity, slot = kind+1;
    EXPECT(!madrid_sensors_init(&hub, &ops, axes));
    EXPECT(madrid_sensors_init(&hub, &ops, nullptr));
    EXPECT(core.cfg.mode == 2 && !madrid_sensors_demand(&hub, kind, 1));
    EXPECT(!madrid_sensors_server(&hub, 401, true, 7, 19, 1, 3) && !p.sent);
    for (auto &axis : axes) sfx_axes_identity(&axis);
    EXPECT(madrid_sensors_init(&hub, &ops, axes));
    EXPECT(core.cfg.mode == 3 && !core.cfg.prox_always && !core.cfg.list && !core.cfg.compass);
    EXPECT(!madrid_sensors_demand(&hub, PaganiSensorRotv, 10000));
    EXPECT(madrid_sensors_server(&hub, SSC_QMI_SERVICE, true, 7, 19, 1, 3));
    EXPECT(p.sent == 1 && p.tx[0] && !answer(hub, 0, p.tx[0]+1));
    for (unsigned i = 0; i < 5; ++i) {
        EXPECT(core.conn[0].pending && core.conn[0].pending_tag == i);
        EXPECT(answer(hub, 0, p.tx[0]));
    }
    EXPECT(!core.conn[0].pending && p.sent == 5);
    const SscSuid proximity{0x303,0x404};
    uint8_t pkt[512]{};
    auto input = [&](unsigned conn, unsigned n) {
        return madrid_sensors_receive(&hub, conn, 7, 19, 3, pkt, n);
    };
    EXPECT(!input(0, discover(pkt, proximity, true)) && !p.found);
    EXPECT(!input(0, discover(pkt, {0,0}, false)) && !p.found);
    auto size = discover(pkt, proximity, false);
    EXPECT(!madrid_sensors_receive(&hub, 0, 7, 19, 2, pkt, size));
    EXPECT(!madrid_sensors_receive(&hub, 0, 7, 18, 3, pkt, size));
    EXPECT(!input(0, size+1) && !p.found);
    pkt[10]--;
    EXPECT(!input(0, size) && !p.found);
    pkt[10]++;
    pkt[size] = 2;
    put16(pkt+size+1, 2);
    put16(pkt+5, size+5-SSC_QMI_HEADER);
    EXPECT(!input(0, size+5) && !p.found);
    put16(pkt+5, size-SSC_QMI_HEADER);
    EXPECT(input(0, size) && p.found == (1u << kind));
    EXPECT(core.conn[slot].pending_msg == SSC_MSG_ATTR_REQ && answer(hub, slot, p.tx[slot]));
    EXPECT(!input(slot, attributes(pkt, proximity, SSC_STREAM_STREAMING)));
    EXPECT(input(slot, attributes(pkt, proximity, SSC_STREAM_ON_CHANGE)));
    EXPECT(core.sensor[kind].attr_state == 2 && !core.sensor[kind].active);
    EXPECT(madrid_sensors_demand(&hub, kind, 1));
    EXPECT(core.conn[slot].pending_msg == SSC_MSG_ON_CHANGE_CONFIG && answer(hub, slot, p.tx[slot]));
    EXPECT(core.sensor[kind].active == SNS_ON_CHANGE);
    const uint8_t near[] = {8,1,24,3}, far[] = {8,0,24,2};
    EXPECT(!input(slot, report(pkt, {1,2}, SSC_MSG_PROXIMITY_EVENT, 20, near, sizeof(near))));
    EXPECT(!input(slot, report(pkt, proximity, SSC_MSG_PROXIMITY_EVENT, 20, near, sizeof(near), true)));
    size = report(pkt, proximity, SSC_MSG_PROXIMITY_EVENT, 20, near, sizeof(near));
    for (unsigned n = 0; n < size; ++n) EXPECT(!input(slot, n));
    EXPECT(!p.delivered && input(slot, size) && p.delivered == 1 && p.last.value[0] == 1);
    EXPECT(!input(slot, size) && p.delivered == 1);
    EXPECT(input(slot, report(pkt, proximity, SSC_MSG_PROXIMITY_RECURRENT, 21, far, sizeof(far))));
    EXPECT(p.delivered == 2 && p.last.kind == kind && !p.last.value[0] && p.last.timestamp == 21);
    EXPECT(madrid_sensors_demand(&hub, kind, 0));
    EXPECT(core.conn[slot].pending_msg == SSC_MSG_DISABLE_REQ && answer(hub, slot, p.tx[slot]));
    EXPECT(!core.sensor[kind].active && !input(slot, report(pkt, proximity, SSC_MSG_PROXIMITY_EVENT,
                                                          22, near, sizeof(near))));
    EXPECT(madrid_sensors_server(&hub, SSC_QMI_SERVICE, true, 7, 19, 1, 4));
    EXPECT(!madrid_sensors_server(&hub, SSC_QMI_SERVICE, true, 7, 19, 1, 3));
    EXPECT(!madrid_sensors_server(&hub, SSC_QMI_SERVICE, true, 7, 20, 1, 4));
    EXPECT(!core.sensor[kind].found && !madrid_sensors_server(&hub, SSC_QMI_SERVICE, false, 7, 19, 1, 3));
    EXPECT(madrid_sensors_server(&hub, SSC_QMI_SERVICE, false, 7, 19, 1, 4));
    EXPECT(!core.up && p.delivered == 2);
    return 0;
}

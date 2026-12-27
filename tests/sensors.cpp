// Exercise the real QcomQshSensors manager with a deterministic QRTR peer.
#include "MadridQrtr.h"
#include "GlinkSender.h"
#include "MadridSensorHid.h"
#define EXPECT(expr) do { if (!(expr)) return __LINE__; } while (0)

namespace {
struct Peer {
    uint64_t now;
    unsigned sent, found, delivered;
    uint16_t tx[SNS_CONNS];
    SnsSample last;
    MadridSensors *hub;
    MadridQshRoute route;
};

uint32_t le32(const uint8_t *p) {
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
uint64_t clock_ms(void *ctx) { return static_cast<Peer *>(ctx)->now; }
int send_packet(void *ctx, unsigned conn, uint32_t node, uint32_t port, const uint8_t *data, uint32_t length) {
    SscQmi m{};
    if (node != 7 || port != 19 || conn > 5 || ssc_qmi_parse(data, length, &m) ||
        m.type != SSC_QMI_REQUEST || m.message != SSC_QMI_REQ || !m.transaction) return -1;
    auto &p = *static_cast<Peer *>(ctx);
    uint8_t out[1066]{};
    uint8_t *frame = out+1;
    const uint32_t generation = p.hub->core.generation;
    size_t size = madrid_qsh_request(p.hub, &p.route, generation, conn, data, length, true, frame, 1064);
    if (size != 32+((length+3)&~3u) || le32(frame) != 1 || le32(frame+4) != 1 ||
        le32(frame+8) != 1 || le32(frame+12) != 0x4100+conn || le32(frame+16) != 1 ||
        le32(frame+20) != length || le32(frame+24) != 7 || le32(frame+28) != 19) return -1;
    for (size_t j = 32; j < size; ++j)
        if (frame[j] != (j-32 < length ? data[j-32] : 0)) return -1;
    static GlinkSender sender;
    __builtin_memset(&sender, 0, sizeof(sender));
    if (!sender.open(generation, true) || !sender.grant()) return -1;
    auto stage = [&](unsigned epoch) {
        return madrid_glink_tx_qsh(&sender.tx, epoch, p.hub, &p.route, conn, data, length, true);
    };
    if (stage(generation-1) || !stage(generation) || stage(generation) ||
        !sender.transfer(frame, (unsigned)size)) return -1;
    if (madrid_qsh_request(p.hub, &p.route, generation, conn, data, length, false, frame, size-1) ||
        madrid_qsh_request(p.hub, &p.route, generation-1, conn, data, length, false, frame, 1064)) return -1;
    // A jumbo request would change the manager's report contract.
    frame[32+length-1] = 1;
    uint8_t rejected[1064]{};
    if (madrid_qsh_request(p.hub, &p.route, generation, conn, frame+32, length,
                          false, rejected, sizeof(rejected))) return -1;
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
void put32(uint8_t *p, uint32_t n) { put16(p, n & 65535); put16(p+2, n >> 16); }
bool datagram(MadridSensors &hub, unsigned slot, const uint8_t *bytes, unsigned n, bool compact) {
    auto &peer = *static_cast<Peer *>(hub.ops.context);
    uint8_t packet[545]{};
    uint8_t *b = packet+1;
    if (n > 512 || slot >= MADRID_QSH_PORTS) return false;
    unsigned header = compact ? 16 : 32;
    if (compact) {
        b[0] = 3; b[1] = 1; b[2] = 1;
        put32(b+4, n); put16(b+8, 7); put16(b+10, 19); put16(b+12, 1); put16(b+14, 0x4100+slot);
    } else {
        put32(b, 1); put32(b+4, 1); put32(b+8, 7); put32(b+12, 19);
        put32(b+20, n); put32(b+24, 1); put32(b+28, 0x4100+slot);
    }
    for (unsigned i = 0; i < n; ++i) b[header+i] = bytes[i];
    const unsigned total = header + ((n+3)&~3u);
    uint32_t ack = 0;
    if (compact) {
        // Mutate one byte at a time without consuming the pending transaction.
        // Selecting a different local port must not implicitly select lookup.
        const unsigned offsets[] = {0, 1, 2, 3, 4, 7, 8, 10, 12, 15};
        for (unsigned offset : offsets) {
            b[offset] ^= 0x80;
            if (madrid_qsh_datagram(&hub, &peer.route, 3, b, total, &ack) || ack) return false;
            b[offset] ^= 0x80;
        }
        if (madrid_qsh_datagram(&hub, &peer.route, 2, b, total, &ack) || ack) return false;
    }
    return madrid_qsh_datagram(&hub, &peer.route, 3, b, total, &ack) && ack == (compact ? 0x4100+slot : 0);
}
bool answer(MadridSensors &hub, unsigned slot, unsigned txn) {
    uint8_t bytes[] = {SSC_QMI_RESPONSE,0,0,SSC_QMI_REQ,0,7,0, 2,4,0,0,0,0,0};
    put16(bytes + 1, txn);
    return datagram(hub, slot, bytes, sizeof(bytes), true);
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
unsigned discover(uint8_t (&pkt)[512], SscSuid id, bool multiple, const char *type = "proximity") {
    uint8_t blob[128];
    SpbOut out{};
    spb_out(&out, blob, sizeof(blob));
    spb_put_string(&out, 1, type);
    put_id(&out, 2, id);
    if (multiple) put_id(&out, 2, {0x101,0x202});
    return report(pkt, ssc_suid_lookup, SSC_MSG_SUID_EVENT, 10, blob, spb_done(&out));
}
unsigned attributes(uint8_t (&pkt)[512], SscSuid id, int stream) {
    uint8_t blob[128];
    SpbOut out{};
    spb_out(&out, blob, sizeof(blob));
    auto put = [&](unsigned key, int v) {
        auto attr = spb_open(&out, 1);
        spb_put_varint(&out, 1, key);
        auto value = spb_open(&out, 2);
        auto data = spb_open(&out, 1);
        spb_put_fixed64(&out, 4, v);
        spb_close(&out, data);
        spb_close(&out, value);
        spb_close(&out, attr);
    };
    put(SSC_ATTR_STREAM_TYPE, stream);
    if (stream == SSC_STREAM_STREAMING) put(SSC_ATTR_HW_ID, 0);
    return report(pkt, id, SSC_MSG_ATTR_EVENT, 11, blob, spb_done(&out));
}
}

int madrid_sensors_test() {
    static MadridSensors hub{};
    SfxAxes axes[3]{};
    Peer p{};
    p.hub = &hub;
    p.route = {madrid_ipcrtr(2, 3, 0), 1, 7, {0x4100,0x4101,0x4102,0x4103,0x4104,0x4105}};
    EXPECT(p.route.channel && p.route.channel->network == 2 && p.route.channel->no_wake_service == 400);
    EXPECT(!madrid_ipcrtr(2, 3, 2) && !madrid_ipcrtr(1, 3, 0) && !madrid_ipcrtr(2, 2, 0));
    const auto *modem = madrid_ipcrtr(1, 2, 0);
    EXPECT(modem && !modem->no_wake_service && modem->minimum_intent == 2048);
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
    uint8_t raw[53]{}, *ctl = raw+1;
    put32(ctl, 1); put32(ctl+4, 4); put32(ctl+8, 7); put32(ctl+12, 0xfffffffe);
    put32(ctl+20, 20); put32(ctl+24, 1); put32(ctl+28, 0xfffffffe); put32(ctl+32, 4);
    put32(ctl+36, 400); put32(ctl+40, 1); put32(ctl+44, 7); put32(ctl+48, 19);
    uint32_t confirm = 1;
    auto service = [&](uint32_t generation, size_t n = 52) {
        return madrid_qsh_datagram(&hub, &p.route, generation, ctl, n, &confirm);
    };
    for (unsigned n = 0; n < 52; ++n) EXPECT(!service(3, n) && !confirm);
    const unsigned bad[] = {0,4,8,12,16,20,24,28,32,36,44,48};
    for (unsigned i : bad) {
        const uint32_t saved = le32(ctl+i);
        put32(ctl+i, UINT32_MAX);
        EXPECT(!service(3) && !core.up && !p.sent);
        put32(ctl+i, saved);
    }
    p.route.channel = modem;
    EXPECT(!service(3) && !core.up);
    p.route.channel = madrid_ipcrtr(2, 3, 0);
    p.route.ports[1]--;
    EXPECT(!service(3));
    p.route.ports[1]++;
    {
        static uint8_t storage[2048];
        GlinkFixture q{};
        EXPECT(q.arm(2, 3, storage, sizeof(storage)) && q.split(ctl, 52));
        MadridModemService other{};
        EXPECT(!madrid_modem_service(&q.rx, 21, 3, 7, 1, &other));
        EXPECT(!madrid_qsh_glink(&hub, &p.route, 3, &q.rx, 22, &confirm) && !p.sent);
        EXPECT(!madrid_qsh_glink(&hub, &p.route, 4, &q.rx, 21, &confirm) && !p.sent);
        EXPECT(madrid_qsh_glink(&hub, &p.route, 3, &q.rx, 21, &confirm) && !confirm);
        EXPECT(!madrid_qsh_glink(&hub, &p.route, 3, &q.rx, 21, &confirm));
    }
    EXPECT(service(3) && !confirm);
    EXPECT(p.sent == 1 && p.tx[0] && !answer(hub, 0, p.tx[0]+1));
    for (unsigned i = 0; i < 5; ++i) {
        EXPECT(core.conn[0].pending && core.conn[0].pending_tag == i);
        EXPECT(answer(hub, 0, p.tx[0]));
    }
    EXPECT(!core.conn[0].pending && p.sent == 5);
    const SscSuid proximity{0x303,0x404};
    uint8_t pkt[512]{};
    auto input = [&](unsigned conn, unsigned n) {
        return datagram(hub, conn, pkt, n, false);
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
    MadridSensorHid hid{};
    const MadridSscSource front{5, 0, 0x39, 0, 11}, rear{3, 0, 0x39, 0, 224};
    EXPECT(!madrid_sensor_hid_bind(&hid, &hub, 3, kind, &proximity, &front));
    EXPECT(core.conn[slot].pending_msg == SSC_MSG_ATTR_REQ && answer(hub, slot, p.tx[slot]));
    EXPECT(!input(slot, attributes(pkt, proximity, SSC_STREAM_STREAMING)));
    EXPECT(input(slot, attributes(pkt, proximity, SSC_STREAM_ON_CHANGE)));
    EXPECT(core.sensor[kind].attr_state == 2 && !core.sensor[kind].active);
    EXPECT(!madrid_sensor_hid_bind(&hid, &hub, 3, kind, &proximity, &rear));
    EXPECT(!madrid_sensor_hid_bind(&hid, &hub, 2, kind, &proximity, &front));
    const SscSuid other{0x301,0x404};
    EXPECT(!madrid_sensor_hid_bind(&hid, &hub, 3, kind, &other, &front));
    EXPECT(madrid_sensor_hid_bind(&hid, &hub, 3, kind, &proximity, &front));
    uint32_t bytes = 0;
    const auto *descriptor = madrid_sensor_hid_descriptor(&hid, &bytes);
    EXPECT(descriptor && bytes > 30 && descriptor[4] == 8 && descriptor[bytes-1] == 0xc0);
    EXPECT(!madrid_sensor_hid_demand(&hid, SNS_HID_KEY_REPORT_INTERVAL, 1));
    EXPECT(madrid_sensor_hid_demand(&hid, SNS_HID_KEY_DETECTION_MODE, 1));
    EXPECT(core.conn[slot].pending_msg == SSC_MSG_ON_CHANGE_CONFIG && answer(hub, slot, p.tx[slot]));
    EXPECT(core.sensor[kind].active == SNS_ON_CHANGE);
    const uint8_t near[] = {8,1,24,3}, far[] = {8,0,24,2};
    EXPECT(!input(slot, report(pkt, {1,2}, SSC_MSG_PROXIMITY_EVENT, 20, near, sizeof(near))));
    EXPECT(!input(slot, report(pkt, proximity, SSC_MSG_PROXIMITY_EVENT, 20, near, sizeof(near), true)));
    size = report(pkt, proximity, SSC_MSG_PROXIMITY_EVENT, 20, near, sizeof(near));
    for (unsigned n = 0; n < size; ++n) EXPECT(!input(slot, n));
    EXPECT(!p.delivered && input(slot, size) && p.delivered == 1 && p.last.value[0] == 1);
    SnsHidEvent event{};
    EXPECT(madrid_sensor_hid_event(&hid, &event) && event.sequence == 1 &&
           event.type == SNS_HID_EVENT_PROXIMITY && event.mask == SNS_HID_PROXIMITY_NEAR);
    EXPECT(!madrid_sensor_hid_event(&hid, &event));
    EXPECT(!input(slot, size) && p.delivered == 1);
    EXPECT(input(slot, report(pkt, proximity, SSC_MSG_PROXIMITY_RECURRENT, 21, far, sizeof(far))));
    EXPECT(p.delivered == 2 && p.last.kind == kind && !p.last.value[0] && p.last.timestamp == 21);
    EXPECT(madrid_sensor_hid_event(&hid, &event) && event.sequence == 2 && event.mask == 0);
    EXPECT(madrid_sensor_hid_demand(&hid, SNS_HID_KEY_DETECTION_MODE, 0));
    EXPECT(core.conn[slot].pending_msg == SSC_MSG_DISABLE_REQ && answer(hub, slot, p.tx[slot]));
    EXPECT(!core.sensor[kind].active && !input(slot, report(pkt, proximity, SSC_MSG_PROXIMITY_EVENT,
                                                          22, near, sizeof(near))));
    const char *types[] = {"accel", "gyro", "mag", "ambient_light"};
    const unsigned events[] = {SNS_HID_EVENT_ACCELEROMETER, SNS_HID_EVENT_GYRO,
                               SNS_HID_EVENT_COMPASS, SNS_HID_EVENT_AMBIENT_LIGHT};
    const MadridSscSource sources[] = {{1,3,0x68,10,80}, {1,3,0x68,10,80}, {6,0,0x0c,0,226}, front};
    for (unsigned k = 0; k < 4; ++k) {
        const unsigned port = 1+k;
        const SscSuid id{0x1000+k, 0x2000+k};
        const bool light = k == PaganiSensorLight;
        EXPECT(input(0, discover(pkt, id, false, types[k])));
        EXPECT(core.conn[port].pending_msg == SSC_MSG_ATTR_REQ && answer(hub, port, p.tx[port]));
        EXPECT(input(port, attributes(pkt, id, light ? SSC_STREAM_ON_CHANGE : SSC_STREAM_STREAMING)));
        MadridSensorHid channel{};
        EXPECT(!madrid_sensor_hid_bind(&channel, &hub, 3, k, &id, &rear));
        EXPECT(madrid_sensor_hid_bind(&channel, &hub, 3, k, &id, &sources[k]));
        EXPECT(madrid_sensor_hid_descriptor(&channel, &bytes) && bytes > 30);
        EXPECT(madrid_sensor_hid_demand(&channel, SNS_HID_KEY_REPORT_INTERVAL, 20000) == !light);
        EXPECT(core.conn[port].pending && answer(hub, port, p.tx[port]));
        EXPECT(core.sensor[k].active == (light ? SNS_ON_CHANGE : SNS_STREAMING));
        // 1, 2 and 3 in single-precision wire form and a high accuracy flag.
        const uint8_t axes_data[] = {13,0,0,128,63, 13,0,0,0,64, 13,0,0,64,64, 16,3};
        size = report(pkt, id, SSC_MSG_SENSOR_EVENT, 30+k, axes_data, sizeof(axes_data));
        EXPECT(input(port, size) && !input(port, size));
        EXPECT(madrid_sensor_hid_event(&channel, &event) && event.type == events[k] && event.sequence == 1);
        if (light) EXPECT(event.level == 1);
        else {
            EXPECT(event.x && event.x == p.last.value[0] && event.y == p.last.value[1] && event.z == p.last.value[2]);
            EXPECT(madrid_sensor_hid_demand(&channel, SNS_HID_KEY_REPORT_INTERVAL, 0));
            EXPECT(core.conn[port].pending_msg == SSC_MSG_DISABLE_REQ && answer(hub, port, p.tx[port]));
        }
        EXPECT(!madrid_sensor_hid_event(&channel, &event));
    }
    EXPECT(p.found == 31 && p.delivered == 6);
    EXPECT(service(4));
    EXPECT(!madrid_sensor_hid_descriptor(&hid, &bytes) && !bytes && !madrid_sensor_hid_event(&hid, &event));
    EXPECT(!madrid_sensor_hid_demand(&hid, SNS_HID_KEY_DETECTION_MODE, 1));
    EXPECT(!madrid_sensors_server(&hub, SSC_QMI_SERVICE, true, 7, 19, 1, 3));
    EXPECT(!madrid_sensors_server(&hub, SSC_QMI_SERVICE, true, 7, 20, 1, 4));
    EXPECT(!core.sensor[kind].found && !madrid_sensors_server(&hub, SSC_QMI_SERVICE, false, 7, 19, 1, 3));
    put32(ctl+4, 5); put32(ctl+32, 5);
    EXPECT(!service(3) && service(4) && !core.up && !service(4));
    put32(ctl+4, 4); put32(ctl+32, 4);
    EXPECT(!service(4) && service(5));
    // A compact advertisement is idempotent for the same direct instance.
    uint8_t compact[36] = {3,4,0,0,20,0,0,0,7,0,0xfe,0xff,1,0,0xfe,0xff};
    for (unsigned i = 0; i < 20; ++i) compact[16+i] = ctl[32+i];
    const unsigned before = p.sent;
    EXPECT(madrid_qsh_datagram(&hub, &p.route, 5, compact, sizeof(compact), &confirm) &&
           !confirm && p.sent == before);
    put32(ctl+4, 3); put32(ctl+32, 3);
    EXPECT(!service(4) && service(5) && !core.up && p.delivered == 6);
    return 0;
}

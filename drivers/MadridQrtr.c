#include "MadridQrtr.h"
#include "MadridWiring.inc"

static const struct MadridQrtrChannel channels[] = MADRID_QRTR;
enum { QR_DATA = 1, QR_BYE = 3, QR_NEW = 4, QR_DEL = 5, QR_HEADER = 32, QR_SHORT = 16 };
#define QR_CONTROL UINT32_C(0xfffffffe)
_Static_assert(PaganiSensorProximity + 2 == MADRID_QSH_PORTS, "QSH connection ordering");

const struct MadridQrtrChannel *madrid_ipcrtr(unsigned processor, unsigned client, unsigned signal)
{
    for (size_t i = 0; i < sizeof(channels)/sizeof(channels[0]); ++i) {
        const struct MadridQrtrChannel *c = &channels[i];
        if (processor == c->remote_pid && client == c->ipcc_client && signal == c->ipcc_signal)
            return c;
    }
    return NULL;
}

static uint32_t get16(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8;
}

static uint32_t get32(const uint8_t *p)
{
    return get16(p) | get16(p+2) << 16;
}

static void put32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i) p[i] = (uint8_t)(value >> (8*i));
}

static bool data_port(uint32_t port)
{
    return port && port < QR_CONTROL && port != 0xfffe && port != 0xffff;
}

static bool routed(const struct MadridSensors *hub, const struct MadridQshRoute *r)
{
    if (!hub || hub->core.ops != &hub->ops || !r || !r->channel ||
        r->channel != madrid_ipcrtr(2, 3, 0) || r->channel->network != 2 ||
        r->channel->no_wake_service != SSC_QMI_SERVICE ||
        r->local_node >= QR_CONTROL || r->remote_node >= QR_CONTROL ||
        r->local_node == r->remote_node) return false;
    for (unsigned i = 0; i < MADRID_QSH_PORTS; ++i) {
        if (!data_port(r->ports[i])) return false;
        for (unsigned j = 0; j < i; ++j) if (r->ports[i] == r->ports[j]) return false;
    }
    return true;
}

bool madrid_qsh_datagram(struct MadridSensors *hub, const struct MadridQshRoute *r,
                         uint32_t generation, const uint8_t *wire, size_t bytes,
                         uint32_t *confirm_port)
{
    if (!confirm_port) return false;
    *confirm_port = 0;
    if (!routed(hub, r) || !generation || !wire || bytes < QR_SHORT ||
        bytes > r->channel->minimum_intent || bytes % 4) return false;
    uint32_t type, from, source, to, dest, confirm, length, header;
    if (get32(wire) == 1 && bytes >= QR_HEADER) {
        header = QR_HEADER;
        type = get32(wire+4);
        from = get32(wire+8);
        source = get32(wire+12);
        confirm = get32(wire+16);
        length = get32(wire+20);
        to = get32(wire+24);
        dest = get32(wire+28);
    } else if (wire[0] == 3 && !wire[3]) {
        // Version byte 3 denotes the compact header. No optional extensions.
        header = QR_SHORT;
        type = wire[1];
        confirm = wire[2];
        length = get32(wire+4);
        from = get16(wire+8);
        source = get16(wire+10);
        to = get16(wire+12);
        dest = get16(wire+14);
        if (source == 0xfffe) source = QR_CONTROL;
        if (dest == 0xfffe) dest = QR_CONTROL;
    } else return false;
    if (from != r->remote_node || to != r->local_node || confirm > 1 || !length ||
        length > bytes-header || ((length+3u) & ~3u) != bytes-header) return false;
    const uint8_t *payload = wire+header;
    if (type == QR_DATA) {
        if (!data_port(source) || !data_port(dest)) return false;
        unsigned conn = 0;
        while (conn < MADRID_QSH_PORTS && r->ports[conn] != dest) ++conn;
        if (conn == MADRID_QSH_PORTS ||
            !madrid_sensors_receive(hub, conn, from, source, generation, payload, length))
            return false;
        if (confirm) *confirm_port = dest;
        return true;
    }
    if (source != QR_CONTROL || (dest != QR_CONTROL && dest != 0xffff) || confirm ||
        length != 20 || type != get32(payload)) return false;
    if (type == QR_BYE) {
        const SnsCore *core = &hub->core;
        return madrid_sensors_server(hub, SSC_QMI_SERVICE, false, from, core->port,
                                     core->instance, generation);
    }
    // Require a direct advertisement from the selected peer. Never discover
    // bridged endpoints, infer a SUID, or handle services on the modem edge.
    if ((type != QR_NEW && type != QR_DEL) || get32(payload+4) != SSC_QMI_SERVICE ||
        get32(payload+12) != from || !data_port(get32(payload+16))) return false;
    return madrid_sensors_server(hub, SSC_QMI_SERVICE, type == QR_NEW, from, get32(payload+16),
                                 get32(payload+8), generation);
}

size_t madrid_qsh_request(const struct MadridSensors *hub, const struct MadridQshRoute *r,
                          uint32_t generation, unsigned conn, const uint8_t *message,
                          uint32_t bytes, bool confirm, uint8_t *out, size_t capacity)
{
    if (!routed(hub, r) || !hub->core.up || hub->core.generation != generation ||
        hub->core.node != r->remote_node || !data_port(hub->core.port) ||
        conn >= MADRID_QSH_PORTS || !message || !out || bytes < 17 ||
        bytes > SSC_QMI_MAX_PAYLOAD + 16) return 0;
    const size_t total = QR_HEADER + ((bytes+3u) & ~3u);
    if (total > capacity || total > r->channel->minimum_intent) return 0;
    SscQmi packet;
    // Exact two-TLV envelope emitted by the pinned non-jumbo QSH manager.
    if (ssc_qmi_parse(message, bytes, &packet) || packet.type != SSC_QMI_REQUEST ||
        !packet.transaction || packet.message != SSC_QMI_REQ || bytes != packet.length+SSC_QMI_HEADER ||
        message[7] != 1 || get16(message+8) != bytes-14 || get16(message+10) != bytes-16 ||
        get32(message+bytes-4) != 0x110) return 0;
    put32(out, 1);
    put32(out+4, QR_DATA);
    put32(out+8, r->local_node);
    put32(out+12, r->ports[conn]);
    put32(out+16, confirm ? 1 : 0);
    put32(out+20, bytes);
    put32(out+24, r->remote_node);
    put32(out+28, hub->core.port);
    for (uint32_t i = 0; i < bytes; ++i) out[QR_HEADER+i] = message[i];
    for (size_t i = QR_HEADER+bytes; i < total; ++i) out[i] = 0;
    return total;
}

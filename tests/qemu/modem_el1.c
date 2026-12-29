// SPDX-License-Identifier: BSD-2-Clause-Patent
// QEMU-only loopback of synthetic MPSS observations. Never issue modem
// commands or touch shared memory, a SIM, a radio, or a physical network.
#include "MadridGlink.h"
#include "MadridQrtr.h"
#include "MadridRemote.h"
#include "virtio_guest.h"

enum { CONSOLE = 3, DEPTH = 128, FIFO = 128, EVENTS = 16, REMOTE = 6, LOCAL = 1 };
enum result {
    INVALID, BASELINE, READY, FRAGMENT, ONLINE, OFFLINE, BAD_ROUTE,
    FATAL, DISCONNECTED, STALE, SHUTDOWN
};

// Only the active prefix of the synthetic SMP2P item or one padded GLINK
// command travels on the private pipe. Neither address nor pointer is sent.
struct packet {
    uint8_t kind, sequence, epoch, tail;
    uint32_t bytes;
    uint8_t payload[88];
};
struct observation {
    uint8_t sequence, result, epoch, ready;
    uint32_t service, instance, node, port;
};
_Static_assert(sizeof(struct packet) == 96 && sizeof(struct observation) == 20, "modem wire format");

static struct MadridSmp2pState state;
static struct MadridGlinkRx message;
static struct MadridModemService server;
static uint8_t epoch, storage[2048];
static bool ready;

static void disconnect(void)
{
    ready = false;
    memset(&message, 0, sizeof(message));
    memset(&server, 0, sizeof(server));
}

static enum result observe_state(const struct packet *p)
{
    uint8_t item[340] = {0};
    if (p->bytes != 40 || p->tail || p->epoch) return INVALID;
    memcpy(item, p->payload, p->bytes);
    if (!madrid_smp2p_observe(&state, MADRID_MODEM, 2, 2, 435, p->sequence, item, sizeof(item)) ||
        madrid_smp2p_observe(&state, MADRID_MODEM, 2, 2, 435, p->sequence, item, sizeof(item)))
        return INVALID;
    if (state.baseline) {
        if (state.rising || state.falling) return INVALID;
        disconnect();
        ++epoch;
        return BASELINE;
    }
    if (!state.rising || (state.rising & (state.rising-1))) return INVALID;
    switch (madrid_smp2p_event(MADRID_MODEM, 2, 2, __builtin_ctz(state.rising))) {
    case MADRID_REMOTE_READY:
        ready = true;
        return READY;
    case MADRID_REMOTE_FATAL:
        disconnect();
        return FATAL;
    case MADRID_REMOTE_SHUTDOWN_ACK:
        disconnect();
        return SHUTDOWN;
    default:
        return INVALID;
    }
}

static enum result observe_command(const struct packet *p)
{
    if (!ready) return DISCONNECTED;
    if (p->tail >= FIFO || p->bytes < 16 || p->bytes > sizeof(p->payload) ||
        (p->tail | p->bytes) % 8) return INVALID;
    const struct MadridGlinkPool *pool =
        madrid_glink_pool(MADRID_MODEM, 2, 0, "IPCRTR", sizeof("IPCRTR"), sizeof(storage));
    const struct MadridGlinkGrant grant = {pool, epoch, state.sequence, p->sequence, 11, 7};
    if (!message.grant.pool) {
        if (!madrid_glink_arm(&message, &grant, storage, sizeof(storage))) return INVALID;
    } else if (message.copied && message.next_tail != p->tail) return INVALID;

    uint8_t desc[32] = {0}, fifo[FIFO] = {0};
    desc[8] = p->tail;
    desc[12] = (p->tail + p->bytes) % FIFO;
    for (unsigned i = 0; i < p->bytes; ++i) fifo[(p->tail+i) % FIFO] = p->payload[i];
    const struct MadridGlinkSnapshot view = {
        p->epoch, p->sequence, MADRID_MODEM, 2, 0, 478, 480, desc, fifo, sizeof(desc), sizeof(fifo)
    };
    enum MadridGlinkResult rc = madrid_glink_receive(&message, &view);
    if (p->epoch != epoch)
        return rc == MADRID_GLINK_REJECT && !message.copied ? STALE : INVALID;
    if (message.next_tail != desc[12]) return INVALID;
    struct MadridModemService decoded;
    if (rc == MADRID_GLINK_FRAGMENT)
        return !madrid_modem_service(&message, epoch, state.sequence, REMOTE, LOCAL, &decoded) &&
               !message.consumed ? FRAGMENT : INVALID;
    if (rc != MADRID_GLINK_COMPLETE) return INVALID;
    bool ok = madrid_modem_service(&message, epoch, state.sequence, REMOTE, LOCAL, &decoded);
    if (!message.consumed ||
        madrid_modem_service(&message, epoch, state.sequence, REMOTE, LOCAL, &decoded)) return INVALID;
    memset(&message, 0, sizeof(message));
    if (!ok) return BAD_ROUTE;
    if (!decoded.available && (!server.available || server.service != decoded.service ||
        server.instance != decoded.instance || server.node != decoded.node || server.port != decoded.port))
        return INVALID;
    server = decoded;
    return server.available ? ONLINE : OFFLINE;
}

// Win32 stdio may split a packet into single bytes. Prepost sufficient RX
// descriptors before signalling each turn. TX carries observations only.
static volatile struct {
    _Alignas(16) struct { uint64_t address; uint32_t length; uint16_t flags, next; } desc[DEPTH];
    struct { uint16_t flags, index, ring[DEPTH]; } avail;
    struct { uint16_t flags, index; struct { uint32_t id, length; } ring[DEPTH]; } used;
    uint8_t data[DEPTH][sizeof(struct packet)];
} rx;
static volatile struct vq_small tx;
static uint16_t consumed;

static bool receive(uintptr_t dev, struct packet *p)
{
    vq_barrier();
    rx.avail.index = consumed + DEPTH;
    vq_barrier();
    vq_write(dev, 0x50, 0);
    print("MPSS ready\n");
    uint64_t deadline = vq_ticks() + 2*vq_hz();
    unsigned size = 0;
    while (size < sizeof(*p)) {
        while (rx.used.index == consumed)
            if (vq_ticks() >= deadline) return false;
        vq_barrier();
        unsigned slot = consumed++ % DEPTH;
        unsigned id = rx.used.ring[slot].id, length = rx.used.ring[slot].length;
        if (id != slot || !length || length > sizeof(*p) - size) return false;
        for (unsigned i = 0; i < length; ++i) ((uint8_t *)p)[size++] = rx.data[id][i];
    }
    return true;
}

static void probe(void)
{
    uintptr_t dev = vq_find(CONSOLE, 0);
    CHECK(dev && !vq_find(CONSOLE, 1) && vq_negotiate(dev, 0, 0));
    for (unsigned i = 0; i < DEPTH; ++i) {
        rx.desc[i].address = (uintptr_t)rx.data[i];
        rx.desc[i].length = sizeof(rx.data[i]);
        rx.desc[i].flags = 2;
        rx.avail.ring[i] = i;
    }
    CHECK(vq_setup(dev, 0, DEPTH, rx.desc, &rx.avail, &rx.used));
    CHECK(vq_setup(dev, 1, VQ_DEPTH, tx.desc, &tx.avail, &tx.used) && vq_ready(dev));
    for (unsigned i = 0; i < EVENTS; ++i) {
        struct packet p;
        CHECK(receive(dev, &p) && p.sequence == 40+i && (p.kind == 1 || p.kind == 2));
        enum result rc = p.kind == 1 ? observe_state(&p) : observe_command(&p);
        CHECK(rc != INVALID);
        struct observation result = {p.sequence, rc, epoch, ready, 0, 0, 0, 0};
        if (server.available) {
            result.service = server.service;
            result.instance = server.instance;
            result.node = server.node;
            result.port = server.port;
        }
        tx.desc[0].address = (uintptr_t)&result;
        tx.desc[0].length = sizeof(result);
        vq_post(dev, 1, &tx, 0);
        CHECK(vq_complete(&tx, 0, 0));
    }
    CHECK(consumed == rx.used.index && !ready && !server.available && !message.grant.pool);
    vq_write(dev, 0x70, 0);
    print("Madrid MPSS PASS\n");
}

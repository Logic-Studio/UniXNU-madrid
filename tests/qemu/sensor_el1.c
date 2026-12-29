// SPDX-License-Identifier: BSD-2-Clause-Patent
// Inject a synthetic SSC session via VirtIO console, return the board's HID bytes.
#include "MadridSensorHid.h"
#include "MadridWiring.inc"
#include "virtio_guest.h"

enum { CONSOLE = 3, KINDS = 5, GENERATION = 3, NODE = 7, PORT = 19 };
static const struct MadridSscSource sources[KINDS] = MADRID_SSC_SOURCES;
// Windows stdio may deliver each byte separately. Pre-post enough descriptors
// for a complete packet before asking the host to send the next one.
enum { SLOTS = 128 };
static volatile struct {
    _Alignas(16) struct { uint64_t address; uint32_t length; uint16_t flags, next; } desc[SLOTS];
    struct { uint16_t flags, index, ring[SLOTS]; } avail;
    struct { uint16_t flags, index; struct { uint32_t id, length; } ring[SLOTS]; } used;
    uint8_t data[SLOTS][SLOTS];
} rx;
static volatile struct vq_small tx;
static uintptr_t dev;
static uint16_t consumed;
static struct MadridSensors hub;
static struct MadridSensorQueue streams[KINDS];
static uint16_t pending[KINDS + 1];
static bool invalid;

static uint64_t now_ms(void *context) {
    (void)context;
    return vq_ticks()*1000/vq_hz();
}

// Local provider acknowledges only the manager's outstanding QMI transactions.
// Discovery data, attributes and sensor readings all come from the host pipe.
static int send_request(void *context, unsigned conn, uint32_t node, uint32_t port,
                        const uint8_t *data, uint32_t length) {
    (void)context;
    SscQmi cmd;
    if (conn > KINDS || pending[conn] || node != NODE || port != PORT ||
        ssc_qmi_parse(data, length, &cmd) || cmd.type != SSC_QMI_REQUEST ||
        cmd.message != SSC_QMI_REQ || !cmd.transaction) return -1;
    pending[conn] = cmd.transaction;
    return 0;
}

static bool acknowledge(unsigned conn) {
    unsigned id = pending[conn];
    pending[conn] = 0;
    uint8_t reply[] = {SSC_QMI_RESPONSE, id, id >> 8, SSC_QMI_REQ, 0, 7, 0, 2, 4, 0, 0, 0, 0, 0};
    return id && madrid_sensors_receive(&hub, conn, NODE, PORT, GENERATION, reply, sizeof(reply));
}

static void sample(void *context, const SnsSample *s) {
    (void)context;
    if (s->kind >= KINDS || madrid_sensor_offer(&streams[s->kind], GENERATION, s, s->timestamp)
        != MADRID_SENSOR_QUEUED) invalid = true;
}

static bool transmit(void *context, const struct MadridSensorPacket *pkt) {
    uint8_t output[3 + MADRID_SENSOR_INPUT_BYTES];
    if (pkt->bytes > MADRID_SENSOR_INPUT_BYTES) return false;
    output[0] = *(unsigned *)context;
    output[1] = pkt->clipped_axes;
    output[2] = pkt->bytes;
    memcpy(output + 3, pkt->data, pkt->bytes);
    tx.desc[0].address = (uintptr_t)output;
    tx.desc[0].length = 3 + pkt->bytes;
    vq_post(dev, 1, &tx, 0);
    return vq_complete(&tx, 0, 0);
}

// Each packet has a one-byte length. A pipe read may split the packet.
static bool receive(unsigned conn, bool reject_replay) {
    uint8_t packet[SLOTS];
    unsigned size = 0;
    vq_barrier();
    rx.avail.index = consumed + SLOTS;
    vq_barrier();
    vq_write(dev, 0x50, 0);
    print("SSC ready\n");
    uint64_t deadline = vq_ticks() + 2*vq_hz();
    while (!size || size <= packet[0]) {
        while (rx.used.index == consumed)
            if (vq_ticks() >= deadline) return false;
        vq_barrier();
        unsigned slot = consumed++ % SLOTS;
        unsigned id = rx.used.ring[slot].id, length = rx.used.ring[slot].length;
        if (id != slot || !length || length > sizeof(packet) - size) return false;
        for (unsigned i = 0; i < length; ++i) packet[size++] = rx.data[id][i];
    }
    if (size != packet[0] + 1u) return false;
    // Win32 QEMU stdio consumes carriage returns. Undo the host's byte stuffing.
    unsigned length = 0;
    for (unsigned i = 1; i < size; ++i) {
        uint8_t b = packet[i];
        if (b == 0x7d) {
            if (++i == size) return false;
            b = packet[i] ^ 0x20;
            if (b != 13 && b != 0x7d) return false;
        }
        packet[length++] = b;
    }
    return madrid_sensors_receive(&hub, conn, NODE, PORT, GENERATION, packet, length) &&
           (!reject_replay || !madrid_sensors_receive(&hub, conn, NODE, PORT, GENERATION, packet, length));
}

static void probe(void) {
    // Port zero in single-port mode. No control messages or system console.
    dev = vq_find(CONSOLE, 0);
    CHECK(dev && !vq_find(CONSOLE, 1));
    CHECK(vq_negotiate(dev, 0, 0));
    for (unsigned i = 0; i < SLOTS; ++i) {
        rx.desc[i].address = (uintptr_t)rx.data[i];
        rx.desc[i].length = sizeof(rx.data[i]);
        rx.desc[i].flags = 2;
        rx.avail.ring[i] = i;
    }
    CHECK(vq_setup(dev, 0, SLOTS, rx.desc, &rx.avail, &rx.used));
    CHECK(vq_setup(dev, 1, VQ_DEPTH, tx.desc, &tx.avail, &tx.used));
    CHECK(vq_ready(dev));
    SnsOps ops = {.now_ms = now_ms, .send = send_request, .sample = sample};
    SfxAxes axes[3];
    for (unsigned i = 0; i < 3; ++i) sfx_axes_identity(&axes[i]);
    CHECK(madrid_sensors_init(&hub, &ops, axes));
    CHECK(madrid_sensors_server(&hub, SSC_QMI_SERVICE, true, NODE, PORT, 1, GENERATION));
    for (unsigned k = 0; k < KINDS; ++k) CHECK(acknowledge(0));
    for (unsigned k = 0; k < KINDS; ++k) {
        CHECK(receive(0, false)); // SUID discovery
        CHECK(acknowledge(k + 1));
        CHECK(receive(k + 1, false)); // stream type and hardware identity
        SscSuid id = {0x1000 + k, 0x2000 + k};
        struct MadridSensorHid *binding = &streams[k].binding;
        CHECK(madrid_sensor_hid_bind(binding, &hub, GENERATION, k, &id, &sources[k]));
        if (k == PaganiSensorProximity)
            CHECK(madrid_sensor_hid_demand(binding, SNS_HID_KEY_DETECTION_MODE, 1));
        else if (k != PaganiSensorLight)
            CHECK(madrid_sensor_hid_demand(binding, SNS_HID_KEY_REPORT_INTERVAL, 20000));
        CHECK(acknowledge(k + 1));
    }
    for (unsigned n = 0; n < KINDS*2; ++n) {
        unsigned k = n % KINDS;
        CHECK(receive(k + 1, true) && !invalid && streams[k].count == 1);
        CHECK(madrid_sensor_drain(&streams[k], GENERATION, transmit, &k) == MADRID_SENSOR_DELIVERED);
    }
    CHECK(consumed == rx.used.index);
    vq_write(dev, 0x70, 0);
    print("Madrid SSC HID PASS\n");
}

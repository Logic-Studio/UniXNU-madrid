#pragma once
#include <stddef.h>
#include "MadridSensors.h"

#ifdef __cplusplus
extern "C" {
#endif

struct MadridQrtrChannel {
    uint16_t remote_pid, ipcc_client, ipcc_signal, minimum_intent;
    uint16_t network, no_wake_service; /* Zero denotes an absent property here. */
};

// The GLINK provider supplies both QRTR node IDs and six distinct local ports
// (lookup, accel, gyro, mag, light, proximity). They are not SMEM processor IDs.
enum { MADRID_QSH_PORTS = 6 };
struct MadridQshRoute {
    const struct MadridQrtrChannel *channel;
    uint32_t local_node, remote_node;
    uint32_t ports[MADRID_QSH_PORTS];
};

const struct MadridQrtrChannel *madrid_ipcrtr(unsigned processor, unsigned client, unsigned signal);

struct MadridGlinkRx;
struct MadridModemService {
    uint32_t service, instance, node, port;
    bool available;
};

// Observe direct MPSS QRTR announcements only. Never connect to a service,
// relay to the SSC, transmit modem traffic or select a radio configuration.
bool madrid_modem_service(struct MadridGlinkRx *rx, uint64_t epoch, uint64_t generation,
                          uint32_t remote, uint32_t local, struct MadridModemService *out);
bool madrid_qsh_glink(struct MadridSensors *hub, const struct MadridQshRoute *route,
                      uint32_t generation, struct MadridGlinkRx *rx, uint64_t epoch,
                      uint32_t *confirm_port);

// An immutable inbound datagram from the selected ADSP channel. The serialized
// provider tags captures with the discovery generation and owns GLINK/QRTR
// flow control. A nonzero confirm_port identifies a requested receive ACK.
bool madrid_qsh_datagram(struct MadridSensors *hub, const struct MadridQshRoute *route,
                         uint32_t generation, const uint8_t *wire, size_t bytes,
                         uint32_t *confirm_port);

// Encode only a non-jumbo SnsOps.send request in a separate caller-owned buffer.
// No sends, queue advancement, wake requests or modem operations here.
size_t madrid_qsh_request(const struct MadridSensors *hub, const struct MadridQshRoute *route,
                          uint32_t generation, unsigned conn, const uint8_t *message,
                          uint32_t bytes, bool confirm, uint8_t *out, size_t capacity);

#ifdef __cplusplus
}
#endif

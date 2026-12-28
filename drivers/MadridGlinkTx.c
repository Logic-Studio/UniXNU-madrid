// Native GLINK v1 ADSP output. The owner negotiates both channel IDs,
// intent reuse and FIFO ownership before presenting serialized snapshots.
#include "MadridGlinkTx.h"
#include "MadridGlinkWire.h"
#include "MadridPcm.h"
#include "MadridQrtr.h"

enum { INTENT = 5, DONE = 6, DONE_REUSE = 14, RING_RESERVE = 8, NOTIFY_RESERVE = 8 };

static bool channel_ok(const struct MadridGlinkChannel *c)
{
    return c && c->pool && c->link_epoch && c->client_epoch && c->first_sequence &&
           c->local && c->remote &&
           (c->pool == madrid_glink_pool(2, 3, 0, "IPCRTR", sizeof("IPCRTR"), 2048) ||
            c->pool == madrid_glink_pool(2, 3, 0, "adsp_apps", sizeof("adsp_apps"), 512));
}

bool madrid_glink_tx_open(struct MadridGlinkTx *tx, const struct MadridGlinkChannel *c)
{
    if (!tx || tx->channel.pool || !channel_ok(c) || !separate(tx, sizeof(*tx), c, sizeof(*c)))
        return false;
    tx->channel = *c;
    return true;
}

static bool live(const struct MadridGlinkTx *tx, uint64_t epoch)
{
    return tx && !tx->publishing && !tx->aborted && channel_ok(&tx->channel) &&
           tx->channel.client_epoch == epoch && tx->count <= MADRID_TX_INTENTS;
}

static bool cursors(const struct MadridGlinkTx *tx, const struct MadridGlinkSnapshot *s,
                    unsigned item, uint32_t *tail, uint32_t *head)
{
    const struct MadridGlinkPool *pool = tx->channel.pool;
    if (!s || s->link_epoch != tx->channel.link_epoch || s->sequence <= tx->sequence ||
        s->sequence < tx->channel.first_sequence || s->descriptor_item != DESCRIPTOR ||
        s->fifo_item != item || s->descriptor_bytes != DESCRIPTOR_BYTES ||
        s->peer != pool->peer || s->client != pool->client || s->signal != pool->signal ||
        s->fifo_bytes < 32 || s->fifo_bytes > UINT32_MAX || s->fifo_bytes % ALIGNMENT ||
        !separate(tx, sizeof(*tx), s, sizeof(*s)) ||
        !separate(tx, sizeof(*tx), s->descriptor, s->descriptor_bytes) ||
        !separate(tx, sizeof(*tx), s->fifo, s->fifo_bytes) ||
        !separate(s->descriptor, s->descriptor_bytes, s->fifo, s->fifo_bytes))
        return false;
    const uint8_t *d = s->descriptor + (item == TX_FIFO ? 0 : 8);
    *tail = little32(d);
    *head = little32(d+4);
    return *tail < s->fifo_bytes && *head < s->fifo_bytes && !((*tail | *head) % ALIGNMENT);
}

static unsigned find_intent(const struct MadridGlinkTx *tx, uint32_t id)
{
    for (unsigned i = 0; i < tx->count; ++i)
        if (tx->intents[i].id == id) return i;
    return tx->count;
}

static bool offer(struct MadridGlinkTx *tx, const struct MadridGlinkSnapshot *s,
                  uint32_t tail, uint32_t count)
{
    // Validate the complete batch first. A duplicate ID must not release
    // or change an already occupied intent.
    uint32_t id[MADRID_TX_INTENTS], bytes[MADRID_TX_INTENTS];
    const uint32_t size = (uint32_t)s->fifo_bytes;
    for (unsigned n = 0; n < count; ++n) {
        tail = advance(tail, 8, size);
        const uint8_t *p = s->fifo + tail; // every tuple starts on an 8-byte boundary
        bytes[n] = little32(p);
        id[n] = little32(p+4);
        if (!bytes[n] || !id[n] || find_intent(tx, id[n]) != tx->count) return false;
        for (unsigned j = 0; j < n; ++j) if (id[j] == id[n]) return false;
    }
    for (unsigned n = 0; n < count; ++n)
        tx->intents[tx->count++] = (struct MadridGlinkIntent){id[n], bytes[n], false};
    return true;
}

enum MadridGlinkResult madrid_glink_tx_control(struct MadridGlinkTx *tx, uint64_t epoch,
                                               const struct MadridGlinkSnapshot *s)
{
    uint32_t tail, head;
    if (!live(tx, epoch) || !cursors(tx, s, RX_FIFO, &tail, &head)) return MADRID_GLINK_REJECT;
    const uint32_t size = (uint32_t)s->fifo_bytes;
    const uint32_t available = head >= tail ? head-tail : size-tail+head;
    if (!available) return MADRID_GLINK_WAIT;
    const uint8_t *p = s->fifo + tail;
    const uint16_t cmd = little16(p);
    if (little16(p+2) != tx->channel.remote ||
        (cmd != INTENT && cmd != DONE && cmd != DONE_REUSE)) return MADRID_GLINK_OTHER;
    const uint32_t param = little32(p+4);
    uint32_t span = 8;
    if (cmd == INTENT) {
        if (!param || param > MADRID_TX_INTENTS - tx->count) return MADRID_GLINK_REJECT;
        span += 8 * param;
        if (span > size - ALIGNMENT) return MADRID_GLINK_REJECT;
        if (span > available) return MADRID_GLINK_WAIT;
        if (!offer(tx, s, tail, param)) return MADRID_GLINK_REJECT;
    } else {
        const unsigned index = find_intent(tx, param);
        if (index == tx->count || !tx->intents[index].busy || param == tx->active ||
            (cmd == DONE_REUSE && !tx->channel.reuse)) return MADRID_GLINK_REJECT;
        if (cmd == DONE_REUSE) tx->intents[index].busy = false;
        else {
            --tx->count;
            tx->intents[index] = tx->intents[tx->count];
            tx->intents[tx->count] = (struct MadridGlinkIntent){0};
        }
    }
    tx->sequence = s->sequence;
    tx->next_tail = advance(tail, span, size);
    return MADRID_GLINK_COMPLETE;
}

static struct MadridGlinkIntent *select_intent(struct MadridGlinkTx *tx, uint64_t epoch,
                                              unsigned service, size_t bytes)
{
    if (!live(tx, epoch) || tx->active || tx->length || tx->sent ||
        tx->channel.pool->service != service || !bytes || bytes > MADRID_TX_PACKET) return NULL;
    struct MadridGlinkIntent *best = NULL;
    for (unsigned i = 0; i < tx->count; ++i) {
        struct MadridGlinkIntent *intent = tx->intents + i;
        if (!intent->busy && intent->id && intent->bytes >= bytes &&
            (!best || intent->bytes < best->bytes)) best = intent;
    }
    return best;
}

static void begin(struct MadridGlinkTx *tx, struct MadridGlinkIntent *intent, uint32_t length)
{
    intent->busy = true;
    tx->active = intent->id;
    tx->length = length;
}

bool madrid_glink_tx_pcm(struct MadridGlinkTx *tx, uint64_t generation, struct MadridPcm *pcm)
{
    struct MadridGlinkIntent *intent = select_intent(tx, generation, MADRID_ADSP_APPS, MADRID_GPR_WRITE_BYTES);
    if (!intent || !pcm || !separate(tx, sizeof(*tx), pcm, sizeof(*pcm)) ||
        !separate(tx, sizeof(*tx), pcm->graph.pool, pcm->graph.pool_bytes) ||
        !separate(tx, sizeof(*tx), pcm->io, sizeof(*pcm->io)) ||
        !separate(tx, sizeof(*tx), pcm->ring, 2 * sizeof(int16_t) * NATIVE_IOA2_RING_FRAMES) ||
        !madrid_pcm_prepare(pcm, generation, tx->storage + HEADER, MADRID_GPR_WRITE_BYTES)) return false;
    tx->pcm = pcm;
    tx->pcm_token = pcm->staged;
    begin(tx, intent, MADRID_GPR_WRITE_BYTES);
    return true;
}

bool madrid_glink_tx_qsh(struct MadridGlinkTx *tx, uint32_t generation, const struct MadridSensors *hub,
                         const struct MadridQshRoute *route, unsigned conn,
                         const uint8_t *request, uint32_t bytes, bool confirm)
{
    if (!bytes || bytes > MADRID_TX_PACKET-32) return false;
    const uint32_t length = 32 + ((bytes+3) & ~3u);
    struct MadridGlinkIntent *intent = select_intent(tx, generation, MADRID_IPCRTR, length);
    if (!intent || !separate(tx, sizeof(*tx), hub, sizeof(*hub)) ||
        !separate(tx, sizeof(*tx), route, sizeof(*route)) ||
        !separate(tx, sizeof(*tx), request, bytes) ||
        madrid_qsh_request(hub, route, generation, conn, request, bytes, confirm,
                           tx->storage + HEADER, length) != length) return false;
    begin(tx, intent, length);
    return true;
}

static void store32(uint8_t *to, uint32_t word)
{
    for (unsigned i = 0; i < 4; ++i) to[i] = (uint8_t)(word >> (8*i));
}

enum MadridGlinkResult madrid_glink_tx_pump(struct MadridGlinkTx *tx, uint64_t epoch,
                                            const struct MadridGlinkSnapshot *s,
                                            MadridGlinkCommit commit, void *context)
{
    uint32_t tail, head;
    if (!commit || !live(tx, epoch) || !tx->active || tx->length > MADRID_TX_PACKET ||
        tx->sent >= tx->length || tx->sent % ALIGNMENT || !cursors(tx, s, TX_FIFO, &tail, &head))
        return MADRID_GLINK_REJECT;
    const unsigned index = find_intent(tx, tx->active);
    if (index == tx->count || !tx->intents[index].busy || tx->intents[index].bytes < tx->length)
        return MADRID_GLINK_REJECT;
    const bool audio = tx->channel.pool->service == MADRID_ADSP_APPS;
    if (audio && !madrid_pcm_ready(tx->pcm, epoch, tx->pcm_token)) {
        tx->aborted = true;
        return MADRID_GLINK_ABORT;
    }
    const uint32_t size = (uint32_t)s->fifo_bytes;
    const uint32_t free_bytes = tail > head ? tail-head : size-head+tail;
    const uint32_t overhead = RING_RESERVE + NOTIFY_RESERVE + HEADER;
    if (size < overhead + ALIGNMENT) return MADRID_GLINK_REJECT;
    if (free_bytes < overhead + ALIGNMENT) return MADRID_GLINK_WAIT;
    const uint32_t left = tx->length - tx->sent;
    const uint32_t part = left < free_bytes-overhead ? left : free_bytes-overhead;
    const uint32_t span = (HEADER + part + ALIGNMENT-1) & ~(ALIGNMENT-1u);

    // The next header can overwrite only bytes committed previously.
    // A refused callback keeps all uncommitted payload bytes intact.
    uint8_t *packet = tx->storage + tx->sent;
    store32(packet, ((uint32_t)tx->channel.local << 16) | (tx->sent ? CONTINUATION : DATA));
    store32(packet+4, tx->active);
    store32(packet+8, part);
    store32(packet+12, left-part);
    for (unsigned i = HEADER+part; i < span; ++i) packet[i] = 0;
    const struct MadridGlinkWrite write = {head, advance(head, span, size), span,
                                            span < size-head ? span : size-head, packet};
    const uint64_t sequence = s->sequence;
    tx->publishing = true;
    const bool committed = commit(context, s, &write);
    tx->publishing = false;
    if (committed) {
        tx->sequence = sequence;
        tx->sent += part;
    }
    // A callback can race a change in IOA2. Record any publication before
    // aborting so even an already committed final fragment cannot be retried.
    if (audio) {
        const bool valid = committed && part == left
            ? madrid_pcm_sent(tx->pcm, epoch, tx->pcm_token)
            : madrid_pcm_ready(tx->pcm, epoch, tx->pcm_token);
        if (!valid) {
            tx->aborted = true;
            return MADRID_GLINK_ABORT;
        }
    }
    if (!committed) return MADRID_GLINK_WAIT;
    if (part < left) return MADRID_GLINK_FRAGMENT;
    tx->pcm = NULL;
    tx->pcm_token = 0;
    tx->active = tx->length = tx->sent = 0;
    return MADRID_GLINK_COMPLETE;
}

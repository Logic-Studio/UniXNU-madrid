#include "GlinkSender.h"
#include "MadridQrtr.h"
#define CHECK(ok) do { if (!(ok)) return __LINE__; } while (0)

static int data_path()
{
    uint8_t data[64], bytes[514];
    for (unsigned i = 0; i < 64; ++i) data[i] = (uint8_t)(i+1);
    for (auto &v : bytes) v = 0xd1;
    GlinkFixture q{};
    CHECK(q.arm(2, 23, bytes+1, 512));
    auto &s = q.s;
    CHECK(!madrid_glink_arm(&q.rx, &q.rx.grant, bytes+1, 512));
    q.frame(120, 9, data, 17, 47);
    auto good = s;
    auto reject = [&]() {
        bool ok = q.receive() == MADRID_GLINK_REJECT && !q.rx.sequence && !q.rx.copied &&
                  !q.rx.next_tail && bytes[1] == 0xd1;
        s = good;
        return ok;
    };
    s.link_epoch++; CHECK(reject());
    s.sequence--; CHECK(reject());
    s.descriptor_item = 480; CHECK(reject());
    s.fifo_item = 479; CHECK(reject());
    s.descriptor_bytes--; CHECK(reject());
    s.fifo_bytes--; CHECK(reject());
    s.fifo_bytes = 24; CHECK(reject());
    s.peer = 1; CHECK(reject());
    s.client = 2; CHECK(reject());
    s.signal = 2; CHECK(reject());
    s.descriptor = bytes; CHECK(reject());
    s.descriptor = s.fifo; CHECK(reject());
    s.fifo = bytes; CHECK(reject());
    s.fifo = (const uint8_t *)&q.rx; CHECK(reject());
    s.descriptor = nullptr; CHECK(reject());
    s.fifo = nullptr; CHECK(reject());
    q.pointers(120, 32+1); CHECK(reject());
    q.pointers(121, 32); CHECK(reject());
    q.pointers(128, 32); CHECK(reject());
    q.pointers(120, 128); CHECK(reject());
    for (unsigned avail = 0; avail < 40; avail += 8) {
        q.pointers(120, (120+avail)%128);
        CHECK(q.receive() == MADRID_GLINK_WAIT && !q.rx.sequence && bytes[1] == 0xd1);
    }
    q.frame(120, 12, data, 17, 47); CHECK(reject());
    q.frame(120, 9, nullptr, 0, 1); CHECK(reject());
    q.frame(120, 9, data, 17, 496); CHECK(reject());
    q.frame(120, 9, data, 17, UINT32_MAX); CHECK(reject());
    q.frame(120, 9, nullptr, 105, 0);
    CHECK(q.receive() == MADRID_GLINK_WAIT); // equal cursors, no visible header
    q.pointers(120, 8); CHECK(reject()); // advertised record can never fit
    q.frame(120, 9, nullptr, UINT32_MAX, 0); CHECK(reject());
    q.frame(120, 9, data, 17, 47);
    for (unsigned i = 120; i < 128; ++i) {
        q.fifo()[i] ^= 0x80;
        CHECK(q.receive() == MADRID_GLINK_OTHER && !q.rx.sequence && bytes[1] == 0xd1);
        q.fifo()[i] ^= 0x80;
    }
    CHECK(q.receive() == MADRID_GLINK_FRAGMENT && q.rx.next_tail == 32 && q.rx.copied == 17);
    CHECK(!madrid_glink_take(&q.rx, 21, 23, 2, MADRID_ADSP_APPS) && !q.rx.consumed);
    CHECK(q.receive() == MADRID_GLINK_REJECT);
    ++s.sequence;
    q.frame(32, 9, data+17, 47, 0);
    CHECK(q.receive() == MADRID_GLINK_REJECT);
    q.frame(32, 12, data+17, 47, 1);
    CHECK(q.receive() == MADRID_GLINK_REJECT);
    q.frame(32, 12, data+17, 46, 0);
    CHECK(q.receive() == MADRID_GLINK_REJECT && q.rx.copied == 17 && bytes[18] == 0xd1);
    q.frame(32, 12, data+17, 15, 32);
    CHECK(q.receive() == MADRID_GLINK_FRAGMENT && q.rx.next_tail == 64 && q.rx.copied == 32);
    // An intervening command on another channel can change the ring offset.
    ++s.sequence;
    q.frame(88, 12, data+32, 32, 0);
    ++s.link_epoch;
    CHECK(q.receive() == MADRID_GLINK_REJECT && bytes[33] == 0xd1);
    --s.link_epoch;
    CHECK(q.receive() == MADRID_GLINK_COMPLETE && q.rx.next_tail == 8 && q.rx.copied == 64);
    ++s.sequence;
    CHECK(q.receive() == MADRID_GLINK_REJECT);
    CHECK(!madrid_glink_take(&q.rx, 21, 23, 2, MADRID_IPCRTR));
    CHECK(!madrid_glink_take(&q.rx, 21, 23, 1, MADRID_ADSP_APPS));
    CHECK(madrid_glink_take(&q.rx, 21, 23, 2, MADRID_ADSP_APPS) == bytes+1);
    CHECK(!madrid_glink_take(&q.rx, 21, 23, 2, MADRID_ADSP_APPS));
    for (unsigned i = 0; i < 64; ++i) CHECK(bytes[i+1] == data[i]);
    for (unsigned i = 65; i < sizeof(bytes); ++i) CHECK(bytes[i] == 0xd1);
    CHECK(bytes[0] == 0xd1);

    for (unsigned tail = 0; tail < 128; tail += 8) {
        for (unsigned n = 1; n <= 64; ++n) {
            GlinkFixture f{};
            CHECK(f.arm(2, 45, bytes+1, 512));
            f.frame(tail, 9, data, n, 0);
            bytes[n+1] = 0xd1;
            CHECK(f.receive() == MADRID_GLINK_COMPLETE);
            CHECK(f.rx.next_tail == (tail+16+((n+7)&~7u))%128 && f.rx.copied == n);
            CHECK(bytes[n+1] == 0xd1 && bytes[0] == 0xd1);
            for (unsigned i = 0; i < n; ++i) CHECK(bytes[i+1] == data[i]);
        }
    }
    return 0;
}

static int full_intent(unsigned peer, unsigned size)
{
#ifdef _WIN32
    static uint8_t buffer[17408+2];
#else
    uint8_t buffer[17408+2];
#endif
    GlinkFixture f{};
    CHECK(size <= sizeof(buffer)-2 && f.arm(peer, 9, buffer+1, size));
    buffer[0] = buffer[size+1] = 0xa5;
    uint8_t packet[103];
    unsigned at = 0, tail = 120;
    while (at < size) {
        const unsigned n = size-at < sizeof(packet) ? size-at : sizeof(packet);
        for (unsigned i = 0; i < n; ++i) packet[i] = (uint8_t)(at+i);
        f.frame(tail, at ? 12 : 9, packet, n, size-at-n);
        CHECK(f.receive() == (at+n == size ? MADRID_GLINK_COMPLETE : MADRID_GLINK_FRAGMENT));
        at += n;
        ++f.s.sequence;
        tail = (tail + 16 + ((n+7)&~7u)) % 128;
        CHECK(f.rx.next_tail == tail && f.rx.copied == at && f.rx.left == size-at);
    }
    for (unsigned i = 0; i < size; ++i) CHECK(buffer[i+1] == (uint8_t)i);
    CHECK(buffer[0] == 0xa5 && buffer[size+1] == 0xa5);
    return 0;
}

static int control_path()
{
    static GlinkSender f;
    auto &tx = f.tx;
    MadridGlinkChannel modem{madrid_glink_pool(1, 2, 0, "IPCRTR", 7, 2048), 21, 23, 500, 1, 2, true};
    CHECK(!madrid_glink_tx_open(&tx, &modem) && !tx.channel.pool);
    CHECK(f.open(23, true) && !f.open(23, false));
    auto &s = f.snapshot;
    f.notice(5, 2, 24);
    f.item(0, 96, 7);
    f.item(1, 128, 7);
    CHECK(f.control() == MADRID_GLINK_REJECT && !tx.count && !tx.sequence);
    f.item(1, 0, 8);
    CHECK(f.control() == MADRID_GLINK_REJECT && !tx.count);
    f.item(1, 128, 0);
    CHECK(f.control() == MADRID_GLINK_REJECT && !tx.count);
    f.item(1, 128, 8);
    f.notice(5, 2, 16);
    CHECK(f.control() == MADRID_GLINK_WAIT && !tx.sequence);
    f.notice(5, UINT32_MAX);
    CHECK(f.control() == MADRID_GLINK_REJECT);
    f.notice(5, 0);
    CHECK(f.control() == MADRID_GLINK_REJECT);
    f.notice(5, 15);
    CHECK(f.control() == MADRID_GLINK_REJECT);
    f.notice(9, 2, 24);
    CHECK(f.control() == MADRID_GLINK_OTHER);
    f.notice(5, 2, 24);
    f.ring[123] ^= 1;
    CHECK(f.control() == MADRID_GLINK_OTHER);
    f.ring[123] ^= 1;
    CHECK(madrid_glink_tx_control(&tx, 24, &s) == MADRID_GLINK_REJECT);
    auto good = s;
    auto reject = [&]() {
        auto rc = f.control();
        s = good;
        return rc == MADRID_GLINK_REJECT && !tx.count && !tx.sequence;
    };
    s.link_epoch++; CHECK(reject());
    s.sequence--; CHECK(reject());
    s.fifo_bytes--; CHECK(reject());
    s.fifo_item = 479; CHECK(reject());
    s.peer = 1; CHECK(reject());
    s.client = 2; CHECK(reject());
    s.signal = 2; CHECK(reject());
    s.descriptor = s.fifo; CHECK(reject());
    s.descriptor = nullptr; CHECK(reject());
    s.fifo = tx.storage; CHECK(reject());
    s.descriptor_bytes++; CHECK(reject());
    ++f.desc[13]; CHECK(reject()); --f.desc[13];
    CHECK(f.control() == MADRID_GLINK_COMPLETE && tx.count == 2 && tx.sequence == 500 && tx.next_tail == 16);
    CHECK(f.control() == MADRID_GLINK_REJECT && tx.count == 2);
    ++s.sequence;
    f.item(0, 240, 10);
    CHECK(f.control() == MADRID_GLINK_REJECT && tx.count == 2 && tx.intents[1].bytes == 128);
    for (unsigned n = 0; n < 30; n += 10) {
        f.notice(5, 10, 88);
        for (unsigned i = 0; i < 10; ++i) f.item(i, 2048, 100+n+i);
        CHECK(f.control() == MADRID_GLINK_COMPLETE && tx.count == n+12);
        ++s.sequence;
    }
    f.notice(5, 1, 16);
    f.item(0, 2048, 150);
    CHECK(f.control() == MADRID_GLINK_REJECT && tx.count == MADRID_TX_INTENTS);
    f.notice(6, 7);
    CHECK(f.control() == MADRID_GLINK_REJECT && tx.count == MADRID_TX_INTENTS);
    return 0;
}

int madrid_glink_test()
{
    if (int error = control_path()) return error;
    const unsigned capacity[] = {2048,8192,17408}, slots[] = {5,3,2};
    for (unsigned peer = 1; peer <= 2; ++peer) {
        for (unsigned i = 0; i < 3; ++i) {
            auto p = madrid_glink_pool(peer, peer+1, 0, "IPCRTR", 7, capacity[i]);
            CHECK(p && p->slots == slots[i] && p->service == MADRID_IPCRTR);
            if (int error = full_intent(peer, capacity[i])) return error;
        }
    }
    CHECK(!madrid_glink_pool(1, 2, 0, "adsp_apps", 10, 512));
    CHECK(!madrid_glink_pool(2, 3, 0, "IPCRTR", 6, 2048));
    CHECK(!madrid_glink_pool(2, 3, 0, "IPCRTR", 7, 512));
    CHECK(!madrid_glink_pool(2, 3, 2, "IPCRTR", 7, 2048));
    CHECK(!madrid_glink_pool(2, 2, 0, "IPCRTR", 7, 2048));
    if (int error = full_intent(2, 512)) return error;
    if (int error = data_path()) return error;

    static uint8_t storage[2048];
    uint8_t notice[52]{};
    auto put = [&](unsigned pos, uint32_t value) { GlinkFixture::store(notice+pos, value); };
    put(0, 1); put(8, 6); put(12, 0xfffffffe); put(20, 20); put(24, 1); put(28, 0xfffffffe);
    put(36, 8); put(40, 39); put(44, 6); put(48, 82);
    MadridModemService out{};
    for (unsigned type = 4; type <= 5; ++type) {
        put(4, type); put(32, type);
        GlinkFixture q{};
        CHECK(q.arm(1, 8, storage, sizeof(storage)) && q.split(notice, 52));
        CHECK(!madrid_modem_service(&q.rx, 21, 9, 6, 1, &out) && !q.rx.consumed);
        CHECK(!madrid_glink_take(&q.rx, 21, 8, 2, MADRID_IPCRTR));
        CHECK(madrid_modem_service(&q.rx, 21, 8, 6, 1, &out));
        CHECK(out.available == (type == 4) && out.service == 8 && out.instance == 39 &&
              out.node == 6 && out.port == 82);
        CHECK(!madrid_modem_service(&q.rx, 21, 8, 6, 1, &out));
    }
    {
        uint8_t compact[36] = {3,4,0,0, 20,0,0,0, 6,0,0xfe,0xff, 1,0,0xfe,0xff,
                               4,0,0,0, 8,0,0,0, 39,0,0,0, 6,0,0,0, 82,0,0,0};
        GlinkFixture q{};
        CHECK(q.arm(1, 8, storage, sizeof(storage)) && q.split(compact, 36));
        MadridModemService observed{};
        CHECK(madrid_modem_service(&q.rx, 21, 8, 6, 1, &observed) && observed.available);
        CHECK(observed.service == 8 && observed.instance == 39 && observed.node == 6 && observed.port == 82);
    }
    for (unsigned pos = 0; pos < sizeof(notice); pos += 4) {
        if (pos == 36 || pos == 40) continue;
        uint8_t save[4];
        for (unsigned i = 0; i < 4; ++i) save[i] = notice[pos+i];
        put(pos, UINT32_MAX);
        GlinkFixture f{};
        CHECK(f.arm(1, 8, storage, sizeof(storage)) && f.split(notice, 52));
        CHECK(!madrid_modem_service(&f.rx, 21, 8, 6, 1, &out) && f.rx.consumed);
        CHECK(!out.available && out.service == 8 && out.port == 82);
        for (unsigned i = 0; i < 4; ++i) notice[pos+i] = save[i];
    }
    return 0;
}

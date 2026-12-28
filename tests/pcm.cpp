#include "MadridPcm.h"
#include "GlinkSender.h"

#define VERIFY(test) do { if (!(test)) return __LINE__; } while (0)

namespace {
#ifdef _WIN32
// A PE section may start on a 4 KiB boundary even for an over-aligned
// COFF input. Reserve one extra page and round the actual address up.
int16_t samples[2*NATIVE_IOA2_RING_FRAMES + MADRID_PCM_PAGE/sizeof(int16_t)];
int32_t pages[3*MADRID_PCM_PAGE/sizeof(int32_t)];
template<typename T> T *aligned_page(T *p) {
    const auto delta = (MADRID_PCM_PAGE - (uintptr_t)p % MADRID_PCM_PAGE) % MADRID_PCM_PAGE;
    return p + delta/sizeof(T);
}
#endif
uint64_t produced, advance, notified, ticks;
unsigned calls;
constexpr uint64_t initial = NATIVE_IOA2_RING_FRAMES-1;
}

extern "C" uint64_t native_ioa2_client_output_pos(uint32_t route) {
    if (route != NATIVE_IOA2_ROUTE_SPEAKER) return 0;
    const auto value = produced;
    produced += advance;
    return value;
}

extern "C" void native_ioa2_on_output_dma(uint32_t route, uint64_t frames, uint64_t host) {
    if (route == NATIVE_IOA2_ROUTE_SPEAKER) {
        ++calls;
        notified = frames;
        ticks = host;
    }
}

int madrid_pcm_test() {
#ifdef _WIN32
    auto ring = aligned_page(samples);
    auto pool = aligned_page(pages);
    VERIFY(!((uintptr_t)ring % MADRID_PCM_PAGE) && !((uintptr_t)pool % MADRID_PCM_PAGE));
#else
    // Reuse the fixture's 256 KiB test stack. Never add these arrays to
    // the portable archive or increase the guest's 1 MiB mapping limit.
    alignas(MADRID_PCM_PAGE) int16_t ring[2*NATIVE_IOA2_RING_FRAMES];
    alignas(MADRID_PCM_PAGE) int32_t pool[MADRID_PCM_PAGE/2];
#endif
    NativeIOA2SharedState io{};
    io.speaker_ring = ring;
    io.speaker_anchor_host = 100;
    io.speaker_running = 1;
    io.published = 1;
    io.wanted_route = NATIVE_IOA2_ROUTE_SPEAKER;
    io.active_route = NATIVE_IOA2_ROUTE_SPEAKER;
    io.output_epoch = 8;
    io.speaker_volume = 100;
    // Explicit fixture permutation and gains. Never use these as hardware defaults.
    MadridPcmGraph g{14, 0x01020304, 0x02030405, 0x90807060, 4, 48000, 3, 32, true, true, true,
                     {{0xa8c000, 0x34, 0, 0, true}, {0xa8c000, 0x35, 2, 0, true},
                      {0xa8c000, 0x36, 1, 0, true}},
                     {{0x35, 16384, 16384}, {0x34, 32768, 0}, {0x36, 0, -32768}},
                     0x18000000, pool, 2*MADRID_PCM_PAGE};
    MadridPcm s{};
    auto start = [&]() { return madrid_pcm_open(&s, &io, &g, initial); };
    g.rx = 1;
    VERIFY(!start());
    g.rx = 4;
    g.order_confirmed = false;
    VERIFY(!start());
    g.order_confirmed = true;
    g.protection_active = false;
    VERIFY(!start());
    g.protection_active = true;
    g.calibrated = false;
    VERIFY(!start());
    g.calibrated = true;
    g.amps[2].ready = false;
    VERIFY(!start());
    g.amps[2].ready = true;
    g.matrix[0].address = 0x36;
    VERIFY(!start());
    g.matrix[0].address = 0x35;
    ++g.matrix[0].left;
    VERIFY(!start());
    g.matrix[0].left = 16384;
    g.iova = 0x17ffc000;
    VERIFY(!start());
    g.iova = 0xffffc000;
    VERIFY(!start());
    g.iova = 0x18000000;
    g.pool = (int32_t *)ring;
    VERIFY(!start());
    g.pool = pool;
    VERIFY(start() && !start());

    // The first two frames straddle the ring end, including both int16 limits.
    ring[2*initial] = 32767;
    ring[2*initial+1] = -32768;
    ring[0] = -32768;
    ring[1] = 32767;
    for (size_t i = 1; i < initial; ++i) {
        ring[2*i] = (int16_t)i;
        ring[2*i+1] = (int16_t)(-2*(int)i);
    }
    for (unsigned i = 0; i < MADRID_PCM_PAGE/2; ++i) pool[i] = -1;
    uint8_t packet[MADRID_GPR_WRITE_BYTES] = {};
    auto stage = [&]() { return madrid_pcm_prepare(&s, 14, packet, sizeof(packet)); };
    produced = initial + 479;
    advance = notified = ticks = calls = 0;
    VERIFY(!stage());
    produced = initial + 8193;
    VERIFY(!stage());
    produced = initial + 480;
    VERIFY(!madrid_pcm_prepare(&s, 15, packet, sizeof(packet)));
    VERIFY(!madrid_pcm_prepare(&s, 14, packet, sizeof(packet)-1));
    VERIFY(!madrid_pcm_prepare(&s, 14, pool, sizeof(packet)));
    VERIFY(!madrid_pcm_prepare(&s, 14, ring, sizeof(packet)));
    VERIFY(!s.sequence && s.cursor == initial && pool[0] == -1);
    static GlinkSender sender;
    __builtin_memset(&sender, 0, sizeof(sender));
    VERIFY(sender.open(14, false, false));
    VERIFY(!madrid_glink_tx_pcm(&sender.tx, 14, &s) && !s.sequence && pool[0] == -1);
    VERIFY(sender.grant() && !madrid_glink_tx_pcm(&sender.tx, 15, &s));
    VERIFY(madrid_glink_tx_pcm(&sender.tx, 14, &s) && s.sequence == 1);
    VERIFY(!madrid_glink_tx_pcm(&sender.tx, 14, &s));
    VERIFY(pool[0] == -32768 && pool[1] == 2147418112 && pool[2] == INT32_MAX);
    VERIFY(pool[3] == -32768 && pool[4] == INT32_MIN && pool[5] == -2147418112);
    for (int i = 2; i < MADRID_PCM_FRAMES; ++i) {
        VERIFY(pool[3*i] == -(i-1)*32768 && pool[3*i+1] == (i-1)*65536 && pool[3*i+2] == (i-1)*131072);
    }
    constexpr unsigned page = MADRID_PCM_PAGE / 4;
    for (unsigned i = MADRID_PCM_TRANSFER/4; i < page; ++i) VERIFY(!pool[i]);
    VERIFY(pool[page] == -1);
    const uint8_t expected[68] = {
        0x60,68,0,0, 2,3,0,0, 4,3,2,1, 5,4,3,2, 1,0,0,0, 10,16,0,4,
        0,0,0,0x18, 0,0,0,0, 0x60,0x70,0x80,0x90, 0x80,0x16,0,0
    };
    uint8_t done[56] = {
        0x60,56,0,0, 3,2,0,0, 5,4,3,2, 4,3,2,1, 1,0,0,0, 4,16,0,5,
        0,0,0,0x18, 0,0,0,0, 0x60,0x70,0x80,0x90
    };
    auto complete = [&]() { return madrid_pcm_complete(&s, 14, done, sizeof(done)); };
    VERIFY(!complete() && !s.submitted && s.staged == 1 && !s.failed);
    VERIFY(!madrid_pcm_sent(&s, 14, 0) && !madrid_pcm_sent(&s, 14, 2) && !madrid_pcm_sent(&s, 15, 1));
    VERIFY(madrid_pcm_ready(&s, 14, 1) && !madrid_pcm_progress(&s, 14, 1, 200) && !calls);
    VERIFY(sender.transfer(expected, sizeof(expected), false));
    VERIFY(!sender.tx.pcm && !sender.tx.pcm_token && !s.staged && s.submitted == 480);
    VERIFY(!madrid_pcm_sent(&s, 14, 1));
    VERIFY(s.pending[0] == 1 && !s.pending[1] && !calls); // Transport ACK is not GPR WRITE_DONE.
    produced += 480;
    io.speaker_volume = 0;
    VERIFY(stage() && packet[16] == 2 && packet[25] == 0x40);
    for (unsigned i = page; i < page*2; ++i) VERIFY(!pool[i]);
    produced += 480;
    VERIFY(!stage() && !madrid_pcm_progress(&s, 14, 481, 200));
    VERIFY(madrid_pcm_sent(&s, 14, 2));
    VERIFY(!stage()); // no free page
    VERIFY(!madrid_pcm_complete(&s, 15, done, sizeof(done)));
    VERIFY(!madrid_pcm_complete(&s, 14, done, sizeof(done)-1));
    for (unsigned i = 0; i < 56; ++i) {
        auto copy = s;
        done[i] ^= 1;
        VERIFY(!madrid_pcm_complete(&copy, 14, done, sizeof(done)));
        VERIFY(copy.failed == ((i >= 36 && i < 40) || i >= 52));
        done[i] ^= 1;
    }
    {
        uint8_t storage[512];
        GlinkFixture q{};
        VERIFY(q.arm(2, 14, storage, sizeof(storage)) && q.split(done, sizeof(done)));
        VERIFY(!madrid_pcm_glink(&s, 14, &q.rx, 20) && !madrid_pcm_glink(&s, 15, &q.rx, 21));
        VERIFY(madrid_pcm_glink(&s, 14, &q.rx, 21));
        VERIFY(!madrid_pcm_glink(&s, 14, &q.rx, 21) && !complete() && !calls);
    }
    io.speaker_volume = 50;
    VERIFY(stage() && packet[16] == 3 && !packet[25]);
    VERIFY(madrid_pcm_sent(&s, 14, 3) && s.submitted == 1440);
    VERIFY(pool[1] == (int32_t)(959 * 2 * native_ioa2_volume_q15(50)));
    VERIFY(!complete()); // stale completion on the reused address
    VERIFY(!madrid_pcm_progress(&s, 14, 1441, 200) && !madrid_pcm_progress(&s, 14, 480, 99));
    VERIFY(madrid_pcm_progress(&s, 14, 480, 200));
    VERIFY(!madrid_pcm_progress(&s, 14, 480, 201) && !madrid_pcm_progress(&s, 14, 481, 200));
    VERIFY(calls == 1 && notified == 480 && ticks == 200);
    done[16] = 3;
    VERIFY(complete()); // out of order
    done[16] = 2;
    done[25] = 0x40;
    VERIFY(complete());
    produced += 480;
    advance = 8192;
    VERIFY(!stage() && s.submitted == 1440 && !pool[1] && !s.pending[0]);
    advance = 0;
    produced = initial + 1920;
    ++io.output_epoch;
    VERIFY(!stage() && !madrid_pcm_progress(&s, 14, 960, 300));
    VERIFY(!madrid_pcm_close(&s, 14, false) && !madrid_pcm_close(&s, 13, true));
    VERIFY(madrid_pcm_close(&s, 14, true) && !stage());
    for (unsigned i = 0; i < page*2; ++i) VERIFY(!pool[i]);

    // Interrupt a 68-byte GPR packet before each possible continuation
    // boundary. Never reuse a partial packet or count a speculative frame.
    done[16] = 1;
    done[25] = 0;
    for (unsigned split = 0; split <= 64; split += 8) {
        for (unsigned why = 0; why < 6; ++why) {
            __builtin_memset(&sender, 0, sizeof(sender));
            ++g.generation;
            ++io.output_epoch;
            io.speaker_running = 1;
            io.speaker_volume = 100;
            const uint64_t id = g.generation;
            VERIFY(start() && sender.open(id, false) && sender.grant());
            VERIFY(madrid_glink_tx_pcm(&sender.tx, id, &s));
            auto &snapshot = sender.snapshot;
            ++snapshot.sequence;
            snapshot.fifo_item = 479;
            GlinkSender::put(sender.desc+5, 120);
            if (split) {
                GlinkSender::put(sender.desc+1, 24+split);
                VERIFY(sender.pump() == MADRID_GLINK_FRAGMENT && sender.tx.sent == split);
                ++snapshot.sequence;
            }
            VERIFY(!s.submitted && !madrid_pcm_complete(&s, id, done, sizeof(done)));
            VERIFY(!madrid_pcm_progress(&s, id, 1, 200) && s.pending[0] == 1 && !s.failed);
            GlinkSender::put(sender.desc+1, 120);
            if (why < 3) {
                if (why == 0) io.speaker_volume = 0;
                if (why == 1) io.speaker_running = 0;
                if (why == 2) ++io.output_epoch;
                VERIFY(sender.pump() == MADRID_GLINK_ABORT);
                VERIFY(sender.callbacks == (split ? 1u : 0u) && sender.tx.sent == split);
            } else {
                // Simulate an IOA2 stop during refusal, a final commit
                // or the first of two remaining fragments.
                if (why == 5) GlinkSender::put(sender.desc+1, 32);
                struct Race { NativeIOA2SharedState *io; bool accepted, ran; } race{&io, why != 3, false};
                auto stop = [](void *p, const MadridGlinkSnapshot *, const MadridGlinkWrite *) {
                    auto *r = static_cast<Race *>(p);
                    r->ran = true;
                    r->io->speaker_running = 0;
                    return r->accepted;
                };
                VERIFY(madrid_glink_tx_pump(&sender.tx, id, &snapshot, stop, &race) == MADRID_GLINK_ABORT);
                unsigned sent = why == 3 ? split : (why == 5 && split < 64 ? split+8 : 68);
                VERIFY(race.ran && sender.tx.sent == sent);
            }
            io.speaker_running = 1;
            io.speaker_volume = 100;
            VERIFY(sender.tx.aborted && s.failed && !s.submitted && s.pending[0] == 1);
            ++snapshot.sequence;
            VERIFY(sender.pump() == MADRID_GLINK_REJECT && !madrid_pcm_sent(&s, id, 1));
            VERIFY(!madrid_pcm_complete(&s, id, done, sizeof(done)) && !madrid_pcm_close(&s, id, false));
            VERIFY(pool[1] == 2147418112 && madrid_pcm_close(&s, id, true));
            for (unsigned i = 0; i < page*2; ++i) VERIFY(!pool[i]);
        }
    }
    return 0;
}

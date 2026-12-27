#include "MadridRemote.h"

#define VERIFY(expr) do { if (!(expr)) return __LINE__; } while (0)

namespace {
void put(uint8_t *dest, const char *name) {
    unsigned i = 0;
    for (; i < 16 && name[i]; ++i) dest[i] = (uint8_t)name[i];
    for (; i < 16; ++i) dest[i] = 0;
}
}

int madrid_remote_test() {
    for (unsigned pid = 1; pid <= 2; ++pid) {
        const unsigned client = pid + 1, item = pid == 1 ? 435 : 443;
        alignas(8) uint8_t storage[345]{};
        uint8_t *p = storage+1; // Intentionally unaligned.
        p[0]=0x24; p[1]=0x53; p[2]=0x4d; p[3]=0x50;
        p[4]=1; p[5]=1; p[8]=(uint8_t)pid; p[12]=16; p[14]=3;
        put(p+20, "smp2p");
        put(p+40, "slave-kernel");
        put(p+60, pid == 1 ? "ipa" : "sleepstate_see");
        p[36]=0xff; p[56]=0x52; p[59]=0xff;
        MadridSmp2pState state{};
        auto read = [&](uint64_t seq, size_t n = 340) {
            return madrid_smp2p_observe(&state, pid, client, 2, item, seq, p, n);
        };
        for (size_t n=0; n < 340; ++n) VERIFY(!read(1, n));
        VERIFY(!read(1, 341) && !read(1, 345) && !read(0));
        VERIFY(!madrid_smp2p_observe(&state, pid, client, 1, item, 1, p, 340));
        VERIFY(!madrid_smp2p_observe(&state, pid, client, 2, pid == 1 ? 428 : 429, 1, p, 340));
        VERIFY(!madrid_smp2p_observe(&state, pid, 5-client, 2, item, 1, p, 340));
        VERIFY(!madrid_smp2p_observe(&state, pid, client, 2, item, 1, nullptr, 340));
        for (size_t i=0; i < 20; ++i) {
            p[i] ^= 0x80;
            VERIFY(!read(1));
            p[i] ^= 0x80;
        }
        VERIFY(!state.sequence && read(1) && state.baseline && state.levels == 2 &&
               state.index == 1 && !state.rising && !state.falling && state.processor == pid);
        p[56]=0x8d;
        VERIFY(!read(1) && state.levels == 2);
        VERIFY(read(2,344) && !state.baseline && state.rising == 0x8d && state.falling == 2);
        VERIFY(read(3) && !state.rising && !state.falling);
        put(p+60, "slave-kernel");
        VERIFY(!read(4));
        put(p+40, "slave-kernel-x");
        VERIFY(!read(4)); // The selected slot cannot move without a new baseline.
        put(p+60, "master-kernel");
        VERIFY(!read(4));
        put(p+40, "slave-kernel");
        p[14]=2;
        VERIFY(!read(4));
        p[14]=16;
        put(p+40, "rdbg");
        put(p+320, "slave-kernel");
        p[336]=1;
        VERIFY(!read(4) && state.sequence == 3 && state.levels == 0x8d);
        p[16]=1;
        VERIFY(read(4) && state.baseline && state.ssr_level && state.index==15 &&
               state.levels == 1 && !state.rising && !state.falling);
        p[16]=3; p[336]=2;
        VERIFY(read(5) && !state.baseline && state.rising == 2 && state.falling == 1);
        p[16]=2; p[336]=0;
        VERIFY(read(6) && state.baseline && !state.ssr_level && !state.levels && !state.falling);
        p[5]=0; p[16]=0;
        VERIFY(!read(7) && state.sequence==6);
        state = {};
        VERIFY(read(1) && !state.ssr_feature);
        for (unsigned value=0; value<256; ++value) {
            const uint32_t before = state.levels;
            p[336]=(uint8_t)value;
            VERIFY(read(value+2) && state.levels == (value & 0x8fu));
            VERIFY(state.rising == (state.levels & ~before) && state.falling == (before & ~state.levels));
        }
    }
    return 0;
}

// Same queue and DMA boundaries as the kernel build, without a controller.
#include "MadridUfs.h"

namespace {
constexpr unsigned page = MADRID_STORAGE_PAGE;
constexpr uint64_t dma = 0x102000000ULL;
constexpr uint8_t capacity[] = {0x9e,0x10,0,0,0,0,0,0,0,0,0,0,0,32,0,0};
constexpr uint8_t read4[] = {0x88,0,1,2,3,4,5,6,7,8,0,0,0,4,0,0};

uint64_t le(const uint8_t *p, unsigned n)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < n; ++i) value |= uint64_t(p[i]) << (8*i);
    return value;
}

struct Probe {
    MadridUfsQueue *q;
    unsigned calls, fault;
    bool fields;
};

bool submit(void *context, uint64_t generation, unsigned tag, uint32_t size)
{
    auto *p = static_cast<Probe *>(context);
    ++p->calls;
    uint8_t *list = p->q->descriptors, *data = p->q->data;
    auto *tr = list + 32*tag;
    auto *cmd = list + MADRID_UFS_COMMAND;
    auto *rsp = list + MADRID_UFS_RESPONSE;
    auto *prd = list + MADRID_UFS_PRDT;
    if (!p->q->busy || generation != 41 || tag != 31 ||
        le(tr, 8) != 0x15000000 || le(tr+8, 8) != 15 || le(tr+16, 8) != dma+4096 ||
        le(tr+24, 4) != 0x00800010 || le(tr+28, 4) != 0x01000001 ||
        le(cmd, 4) != (size == 32 ? 0x1f044001 : 0x1f004001) ||
        le(cmd+4, 8) || le(cmd+12, 2) || (uint32_t(cmd[14]) << 8 | cmd[15]) != size ||
        le(prd, 8) != dma+page || le(prd+8, 4) || le(prd+12, 4) != size-1) return false;
    const auto *expected = size == 32 ? capacity : read4;
    for (unsigned i = 0; i < 16; i++) if (cmd[16+i] != expected[i]) return false;
    for (unsigned i = 0; i < size; i++) if (data[i]) return false;
    MadridScsiResult r{};
    uint8_t nested[32];
    if (madrid_ufs_receive(p->q, generation, 4, capacity, nested, 32, &r)) return false;
    p->fields = true;
    for (unsigned i = 0; i < size; ++i) data[i] = uint8_t(1+(i % 251));
    tr[8] = 0;
    rsp[0] = 0x21;
    rsp[2] = cmd[2];
    rsp[3] = cmd[3];
    rsp[11] = size == 32 ? 0 : 2;
    if (p->fault >= 1 && p->fault <= 16) rsp[p->fault-1] ^= 1;
    if (p->fault == 17) rsp[32] = 1;
    if (p->fault == 18) rsp[33] = 1;
    if (p->fault == 19) tr[8] = 15;
    if (p->fault == 20) ++p->q->generation;
    if (p->fault == 21) ++p->q->data_iova;
    if (p->fault == 23) p->q->submit = nullptr;
    if (p->fault == 24) p->q->context = nullptr;
    return p->fault != 22;
}
}

#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)

int madrid_ufs_test()
{
#ifdef _WIN32
    static uint8_t backing[3*page], output[page];
#else
    // Share the EL1 test stack with the non-overlapping GPT and audio fixtures.
    uint8_t backing[3*page], output[page];
#endif
    uint8_t *list = backing + ((0-(uintptr_t)backing) & (page-1));
    uint8_t *data = list + page;
    for (unsigned i = 0; i < 2*page; i++) list[i] = 0;
    Probe probe{};
    MadridUfsQueue q{41, dma, dma+page, list, data, submit, &probe, 31, false, false};
    probe.q = &q;
    MadridScsiResult r{};
    list[0] = 0xc6;
    CHECK(madrid_ufs_receive(&q, 41, 4, capacity, output, 32, &r));
    CHECK(r.generation == 41 && r.lun == 4 && r.transferred == 32 && !r.host_status && !r.target_status);
    CHECK(madrid_ufs_receive(&q, 41, 0, read4, output, page, &r));
    CHECK(list[0] == 0xc6 && probe.calls == 2 && r.lun == 0 && r.transferred == page);
    for (unsigned i = 0; i < page; ++i) CHECK(output[i] == uint8_t(1+(i%251)) && !data[i]);
    for (unsigned i = 0; i < 16; ++i) {
        uint8_t malformed[16] = {};
        for (unsigned j = 0; j < 16; j++) malformed[j] = capacity[j];
        malformed[i] ^= 1;
        CHECK(!madrid_ufs_receive(&q, 41, 4, malformed, output, 32, &r));
    }
    uint8_t write[16] = {0x8a};
    write[13] = 4;
    CHECK(!madrid_ufs_receive(&q, 41, 0, write, output, page, &r));
    CHECK(!madrid_ufs_receive(&q, 40, 0, read4, output, page, &r));
    CHECK(!madrid_ufs_receive(&q, 41, 1, read4, output, page, &r));
    CHECK(!madrid_ufs_receive(&q, 41, 0, read4, output, page-1, &r));
    CHECK(!madrid_ufs_receive(&q, 41, 0, read4, list, page, &r));
    CHECK(!madrid_ufs_receive(&q, 41, 0, read4, data, page, &r));
    CHECK(!madrid_ufs_receive(&q, 41, 0, read4, &q, page, &r));
    for (unsigned i = 0; i < 16; ++i) output[page-16+i] = read4[i];
    CHECK(!madrid_ufs_receive(&q, 41, 0, output+page-16, output, page, &r));
    auto *overlap = reinterpret_cast<uint8_t *>(&r);
    for (unsigned i = 0; i < 16; ++i) overlap[i] = read4[i];
    CHECK(!madrid_ufs_receive(&q, 41, 0, overlap, output, page, &r));
    auto good = q;
    for (unsigned test = 0; test < 5; ++test) {
        q = good;
        if (test == 0) q.tag = 32;
        if (test == 1) q.data_iova = dma;
        if (test == 2) q.descriptors_iova++;
        if (test == 3) q.data = list;
        if (test == 4) q.data_iova = UINT64_MAX-(page-1);
        CHECK(!madrid_ufs_receive(&q, 41, 0, read4, output, page, &r));
    }
    CHECK(probe.calls == 2);
    for (unsigned fault = 1; fault <= 24; ++fault) {
        q = good;
        probe = {&q, 0, fault, false};
        output[0] = output[page-1] = 0xd7;
        r = {};
        CHECK(!madrid_ufs_receive(&q, 41, 0, read4, output, page, &r));
        CHECK(q.failed && !q.busy && probe.fields && !r.transferred);
        CHECK(output[0] == 0xd7 && output[page-1] == 0xd7 && data[0] == unsigned(fault == 22));
        CHECK(!madrid_ufs_receive(&q, q.generation, 0, read4, output, page, &r) && probe.calls == 1);
    }
    return 0;
}

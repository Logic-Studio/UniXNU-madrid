#pragma once
#include "GlinkFixture.h"
#include "MadridGlinkTx.h"

// ADSP loopback. Render the actual wire record into a second, byte-unaligned
// 128-byte ring and consume it with the independent receiving endpoint.
struct GlinkSender {
    MadridGlinkTx tx{};
    uint8_t desc[33]{}, ring[129]{}, buffer[2048]{};
    MadridGlinkSnapshot snapshot{};
    GlinkFixture receiver{};
    unsigned callbacks{};
    bool block{};
    static void put(uint8_t *dst, uint32_t n) { GlinkFixture::store(dst, n); }
    bool open(uint64_t epoch, bool qsh, bool reuse = true) {
        const auto pool = qsh ? madrid_glink_pool(2, 3, 0, "IPCRTR", 7, 2048)
                              : madrid_glink_pool(2, 3, 0, "adsp_apps", 10, 512);
        MadridGlinkChannel c{pool, 21, epoch, 500, 0x421, 0x343, reuse};
        snapshot = {21, 500, 2, 3, 0, 478, 480, desc+1, ring+1, 32, 128};
        return madrid_glink_tx_open(&tx, &c);
    }
    void notice(unsigned code, uint32_t param, unsigned length = 8) {
        snapshot.fifo_item = 480;
        put(desc+9, 120);
        put(desc+13, (120+length)%128);
        put(ring+121, (0x343u << 16) | code);
        put(ring+125, param);
    }
    void item(unsigned i, uint32_t size, uint32_t id) {
        put(ring+1+8*i, size);
        put(ring+5+8*i, id);
    }
    MadridGlinkResult control() {
        return madrid_glink_tx_control(&tx, tx.channel.client_epoch, &snapshot);
    }
    bool grant() {
        notice(5, 2, 24);
        item(0, 8192, 0x701);
        item(1, tx.channel.pool->bytes, 0x306);
        return control() == MADRID_GLINK_COMPLETE && tx.count == 2 && tx.next_tail == 16;
    }
    static bool copy(void *ctx, const MadridGlinkSnapshot *s, const MadridGlinkWrite *w) {
        auto &f = *static_cast<GlinkSender *>(ctx);
        ++f.callbacks;
        auto &r = f.receiver;
        if (s != &f.snapshot || w->size > 112 || w->size < 24 || w->size % 8 ||
            w->head != 120 || w->first != 8 || w->next_head != w->size-8 ||
            madrid_glink_tx_pump(&f.tx, f.tx.channel.client_epoch, s, copy, ctx) != MADRID_GLINK_REJECT ||
            f.control() != MADRID_GLINK_REJECT || f.block) return false;
        const unsigned part = w->record[8];
        if (w->size != ((16+part+7)&~7u)) return false;
        for (unsigned i = 16+part; i < w->size; ++i)
            if (w->record[i]) return false;
        for (unsigned i = 0; i < w->first; ++i) r.fifo()[w->head+i] = w->record[i];
        for (unsigned i = w->first; i < w->size; ++i) r.fifo()[i-w->first] = w->record[i];
        r.pointers(w->head, w->next_head);
        return true;
    }
    MadridGlinkResult pump() {
        return madrid_glink_tx_pump(&tx, tx.channel.client_epoch, &snapshot, copy, this);
    }
    bool transfer(const uint8_t *expected, unsigned length, bool reuse = true) {
        if (tx.active != 0x306 || tx.length != length || tx.sent ||
            !receiver.arm(2, tx.channel.client_epoch, buffer, tx.channel.pool->bytes)) return false;
        ++snapshot.sequence;
        notice(6, 0x306);
        if (control() != MADRID_GLINK_REJECT || !tx.active) return false;
        snapshot.fifo_item = 479;
        put(desc+5, 120);
        put(desc+1, 24); // 32 bytes free. No payload fits after both reserves.
        if (pump() != MADRID_GLINK_WAIT || callbacks || tx.sent) return false;
        put(desc+1, 32);
        block = true;
        if (pump() != MADRID_GLINK_WAIT || callbacks != 1 || tx.sent) return false;
        block = false;
        snapshot.descriptor_item++;
        if (pump() != MADRID_GLINK_REJECT || callbacks != 1) return false;
        snapshot.descriptor_item--;
        unsigned fragments = 0;
        while (tx.active) {
            put(desc+1, (32+8*(fragments%12))%128);
            const auto sent = pump();
            if ((sent != MADRID_GLINK_FRAGMENT && sent != MADRID_GLINK_COMPLETE) ||
                receiver.receive() != sent || pump() != MADRID_GLINK_REJECT ||
                receiver.rx.next_tail != receiver.s.descriptor[12] ||
                ++fragments > 256) return false;
            ++receiver.s.sequence;
            ++snapshot.sequence;
        }
        if (fragments < 2 || receiver.rx.copied != length ||
            madrid_glink_take(&receiver.rx, 21, tx.channel.client_epoch, 2,
                              tx.channel.pool->service) != buffer) return false;
        for (unsigned j = 0; j < length; ++j) if (expected[j] != buffer[j]) return false;
        notice(14, 0x701);
        if (control() != MADRID_GLINK_REJECT) return false;
        notice(14, 0x306);
        if (!reuse) {
            if (control() != MADRID_GLINK_REJECT) return false;
            notice(6, 0x306);
        }
        if (control() != MADRID_GLINK_COMPLETE || tx.next_tail || tx.count != (reuse ? 2u : 1u)) return false;
        ++snapshot.sequence;
        return control() == MADRID_GLINK_REJECT && (!reuse || !tx.intents[1].busy);
    }
};

#include "MadridCamera.h"

#define CHECK(expr) do { if (!(expr)) return __LINE__; } while (0)

namespace {
struct TestModule {
    unsigned slot;
    char variant;
    uint16_t reg, id;
    unsigned flash;
};
constexpr TestModule all[] = {
    {0, 'a', 0x3107, 0xbf89, 1}, {0, 'b', 0x3107, 0xbf89, 1},
    {0, 'c', 0x3107, 0xbfa1, 1}, {0, 'd', 0x3107, 0xbfa1, 1},
    {1, 'a', 0x300b, 0x5144, 0}, {1, 'b', 0x300b, 0x5144, 0},
    {2, 'a', 0x300b, 0x5144, 3},
    {3, 'a', 0, 0x1b75, 2}, {3, 'b', 0, 0x1b75, 0},
};

struct Fixture {
    MadridCameraState state;
    TestModule module;
    unsigned calls, reads, change;
    int status;
    uint16_t reply;
};

Fixture setup(const TestModule &m) {
    constexpr uint32_t routes[][7] = {
        {0x1984000, 0x10, 3, 0x51, 90, 112, 73}, {0x884000, 0x10, 4, 0x51, 93, 7, 65535},
        {0x880000, 0x36, 2, 0x50, 91, 3, 65535}, {0x1988000, 0x2d, 1, 0x54, 92, 114, 65535},
    };
    const auto &r = routes[m.slot];
    MadridCameraState state{37, r[0], 1000000, 19200000, 1u << (4*m.slot), 1800000,
                            (uint16_t)r[1], (uint16_t)r[2], (uint16_t)(m.slot == 0 || m.slot == 3 ? 0x210 : 0x3210),
                            (uint16_t)r[3], (uint16_t)r[4], (uint16_t)r[5], (uint16_t)r[6], m.variant,
                            true, true, true, true, true, true};
    return Fixture{state, m, 0, 0, 0, 2, m.id};
}

bool snapshot(void *context, unsigned slot, MadridCameraState *result) {
    auto &f = *static_cast<Fixture *>(context);
    if (f.module.slot != slot) return false;
    *result = f.state;
    if (++f.calls % 2 == 0) {
        switch (f.change) {
            case 1: ++result->generation; break;
            case 2: result->powered = false; break;
            case 3: result->variant = (result->variant == 'a' ? 'b' : 'a'); break;
            case 4: result->active_clients |= 2; break;
            case 5: return false;
        }
    }
    return true;
}

int read_id(void *context, const MadridCameraRead *r, uint8_t out[2]) {
    auto &f = *static_cast<Fixture *>(context);
    ++f.reads;
    if (r->generation != 37 || r->i2c != f.state.i2c || r->slave != f.state.slave ||
        r->offset[0] != (f.module.reg >> 8) || r->offset[1] != (f.module.reg & 255)) return -1;
    out[0] = (uint8_t)(f.reply >> 8);
    out[1] = (uint8_t)f.reply;
    return f.status;
}
constexpr MadridCameraOps ops{snapshot, read_id};
}

int madrid_camera_test() {
    MadridCameraBudget b{};
    unsigned admitted = 0;
    for (uint32_t mask = 0; mask < 65536; ++mask) {
        // No front or ultrawide OIS. Tele OIS excludes all twelve L5
        // consumers at 1.8 V. Wide OIS is independent of L5.
        const bool allowed = !(mask & 0x880) && !((mask & 0x8000) && (mask & 0x7777));
        b = {UINT32_MAX, 42};
        CHECK(madrid_camera_rails(mask, &b) == allowed);
        if (allowed) {
            ++admitted;
            CHECK((b.rail_mask != 0) == (mask != 0));
            CHECK(b.l5_uv == ((mask & 0x8000) ? 3300000u : (mask & 0x7777) ? 1800000u : 0u));
        } else CHECK(b.rail_mask == UINT32_MAX && b.l5_uv == 42);
    }
    CHECK(admitted == 8194 && !madrid_camera_rails(65536, &b) && !madrid_camera_rails(1, nullptr));

    for (const auto &m : all) {
        Fixture f = setup(m);
        MadridCameraProbe p{};
        auto probe = [&]() { return madrid_camera_probe(&ops, &f, m.slot, 37, &p); };
        auto light = [&]() { return madrid_camera_light(&ops, &f, &p, m.flash ? m.flash : 2, 500000, 300000); };
        CHECK(probe() && f.reads == 1 && f.calls == 2 && p.slot == m.slot &&
              p.generation == 37 && p.identity.id_register == m.reg && p.identity.sensor_id == m.id &&
              p.identity.variant == m.variant && madrid_camera_match(&p.identity)->flash == m.flash);
        if (m.flash) {
            for (unsigned i = 1; i <= 5; ++i) {
                f.change = i;
                CHECK(!light());
            }
            f.change = 0;
            auto token = light();
            CHECK(token && !light() && madrid_flash_release(token));
            CHECK(!madrid_camera_light(&ops, &f, &p, m.flash, 500001, 300000));
            CHECK(!madrid_camera_light(&ops, &f, &p, m.flash, 500000, 300001));
        } else CHECK(!light());
        ++f.state.generation;
        CHECK(!light());

        p.generation = 99;
        for (unsigned i = 1; i <= 5; ++i) {
            f = setup(m);
            f.change = i;
            CHECK(!probe() && f.reads == 1 && f.calls == 2 && p.generation == 99);
        }
        for (int n = -1; n <= 3; ++n) {
            if (n == 2) continue;
            f = setup(m);
            f.status = n;
            CHECK(!probe() && f.reads == 1 && p.generation == 99);
        }
        for (unsigned i = 0; i < 16; ++i) {
            f = setup(m);
            f.reply ^= (uint16_t)(1u << i);
            CHECK(!probe() && f.reads == 1 && p.generation == 99);
        }
        for (unsigned issue = 0; issue < 22; ++issue) {
            f = setup(m);
            auto &s = f.state;
            switch (issue) {
                case 0: s.generation = 36; break;
                case 1: ++s.i2c; break;
                case 2: ++s.bus_hz; break;
                case 3: ++s.mclk_hz; break;
                case 4: s.active_clients = 0; break;
                case 5: s.active_clients |= 0x8000; break;
                case 6: s.l5_uv = 3300000; break;
                case 7: s.slave *= 2; break;
                case 8: s.csiphy = 0; break;
                case 9: s.lane_assign ^= 0x3000; break;
                case 10: ++s.eeprom; break;
                case 11: ++s.mclk_pin; break;
                case 12: ++s.reset_pin; break;
                case 13: s.select_pin ^= 1; break;
                case 14: s.variant = 'x'; break;
                case 15: s.calibrated = false; break;
                case 16: s.powered = false; break;
                case 17: s.clock_stable = false; break;
                case 18: s.reset_released = false; break;
                case 19: s.bus_owned = false; break;
                case 20: s.big_endian = false; break;
                case 21: s.active_clients |= 0x10000; break;
            }
            CHECK(!probe() && !f.reads && p.generation == 99);
        }
    }
    Fixture f = setup(all[0]);
    MadridCameraProbe p{};
    MadridCameraOps absent{};
    CHECK(!madrid_camera_probe(nullptr, &f, 0, 37, &p));
    CHECK(!madrid_camera_probe(&absent, &f, 0, 37, &p));
    CHECK(!madrid_camera_probe(&ops, &f, 4, 37, &p));
    CHECK(!madrid_camera_probe(&ops, &f, 0, 0, &p));
    CHECK(!madrid_camera_probe(&ops, &f, 0, 37, nullptr));
    CHECK(!madrid_camera_light(&ops, &f, nullptr, 1, 10, 10));
    CHECK(!f.calls && !f.reads);
    return 0;
}

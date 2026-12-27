#include "MadridCamera.h"
#include "MadridWiring.inc"

static const struct MadridCamera cameras[] = MADRID_CAMERAS;
static const struct MadridCameraModule modules[] = MADRID_CAMERA_MODULES;

const struct MadridCamera *madrid_camera(unsigned index)
{
    return index < sizeof(cameras) / sizeof(*cameras) ? &cameras[index] : NULL;
}

const struct MadridCameraModule *madrid_camera_match(const struct MadridCameraIdentity *identity)
{
    if (!identity) return NULL;
    for (size_t i = 0; i < sizeof(modules) / sizeof(*modules); ++i) {
        const struct MadridCameraModule *module = &modules[i];
        const struct MadridCamera *cam = madrid_camera(module->slot);
        if (cam && cam->i2c == identity->i2c && cam->address == identity->address &&
            cam->csiphy == identity->csiphy && module->variant == identity->variant &&
            module->id_register == identity->id_register && module->sensor_id == identity->sensor_id)
            return module;
    }
    return NULL;
}

bool madrid_flash_matches(unsigned index, unsigned flash)
{
    const struct MadridCamera *cam = madrid_camera(index);
    return cam && flash && cam->flash == flash;
}

/* All rear cameras share a single PMH0101 emitter. A lease protects its owner,
 * including against a delayed release after the same sensor starts a new request.
 * Thermal approval, hardware timeout and final power-off remain provider duties. */
static uint64_t flash_lease;
uint64_t madrid_flash_claim(const struct MadridCameraIdentity *identity, unsigned flash,
                            unsigned microamp, unsigned timeout_us)
{
    const struct MadridCameraModule *module = madrid_camera_match(identity);
    if (!module || flash != module->flash || !madrid_flash_matches(module->slot, flash) ||
        !microamp || microamp > 500000 ||
        !timeout_us || timeout_us > 300000) return 0;
    uint64_t old = __atomic_load_n(&flash_lease, __ATOMIC_ACQUIRE);
    if ((old & 7) || old > UINT64_MAX - 15) return 0;
    uint64_t lease = (old + 8) | (module->slot + 1);
    return __atomic_compare_exchange_n(&flash_lease, &old, lease, false,
                                       __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) ? lease : 0;
}

bool madrid_flash_release(uint64_t token)
{
    if (!(token & 7)) return false;
    uint64_t idle = token & ~UINT64_C(7);
    return __atomic_compare_exchange_n(&flash_lease, &token, idle, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
}

struct Route { uint32_t bus_hz, mclk_hz; uint16_t eeprom, mclk, reset, select; };
static const struct Route routes[] = MADRID_CAMERA_ROUTES;
static const struct MadridCameraBudget clients[] = MADRID_CAMERA_RAILS;
_Static_assert(sizeof(routes)/sizeof(*routes) == 4 && sizeof(cameras)/sizeof(*cameras) == 4, "camera slots");
_Static_assert(sizeof(clients)/sizeof(*clients) == 16, "camera clients");

bool madrid_camera_rails(uint32_t mask, struct MadridCameraBudget *out)
{
    if (!out || mask > UINT16_MAX) return false;
    struct MadridCameraBudget aggregate = {0};
    for (unsigned bit = 0; mask; ++bit, mask >>= 1) {
        if (!(mask & 1)) continue;
        const struct MadridCameraBudget *v = &clients[bit];
        if (!v->rail_mask) return false;
        // On this overlay the only disjoint voltage requests are on PM8010
        // L5. Sensor/EEPROM/AF request 1.8 V, tele OIS requests 3.3 V.
        if (v->l5_uv) {
            if (aggregate.l5_uv && aggregate.l5_uv != v->l5_uv) return false;
            aggregate.l5_uv = v->l5_uv;
        }
        aggregate.rail_mask |= v->rail_mask;
    }
    *out = aggregate;
    return true;
}

static const struct MadridCameraModule *
confirmed(const struct MadridCameraOps *ops, void *context, unsigned slot, uint64_t generation,
          uint32_t *active)
{
    const struct MadridCamera *cam = madrid_camera(slot);
    if (!cam || !generation || !ops || !ops->snapshot) return NULL;
    const struct Route *r = &routes[slot];
    struct MadridCameraState state = {0};
    struct MadridCameraBudget budget;
    if (!ops->snapshot(context, slot, &state) || state.generation != generation ||
        !state.calibrated || !state.powered || !state.clock_stable || !state.reset_released ||
        !state.bus_owned || !state.big_endian || state.i2c != cam->i2c || state.slave != cam->address ||
        state.csiphy != cam->csiphy || state.bus_hz != r->bus_hz || state.mclk_hz != r->mclk_hz ||
        state.eeprom != r->eeprom || state.mclk_pin != r->mclk || state.reset_pin != r->reset ||
        state.select_pin != r->select || !(state.active_clients & (1u << (slot*4))) ||
        !madrid_camera_rails(state.active_clients, &budget) || budget.l5_uv != state.l5_uv) return NULL;
    for (unsigned i = 0; i < sizeof(modules)/sizeof(*modules); ++i) {
        const struct MadridCameraModule *m = &modules[i];
        if (m->slot == slot && m->variant == state.variant && m->lane_assign == state.lane_assign) {
            *active = state.active_clients;
            return m;
        }
    }
    return NULL;
}

bool madrid_camera_probe(const struct MadridCameraOps *ops, void *context, unsigned slot,
                         uint64_t generation, struct MadridCameraProbe *out)
{
    if (!out || !ops || !ops->read_id) return false;
    uint32_t before, after;
    const struct MadridCameraModule *m = confirmed(ops, context, slot, generation, &before);
    if (!m) return false;
    const struct MadridCamera *cam = &cameras[slot];
    const struct MadridCameraRead read = {generation, cam->i2c, cam->address,
                                         {(uint8_t)(m->id_register >> 8), (uint8_t)m->id_register}};
    uint8_t bytes[2] = {0};
    if (ops->read_id(context, &read, bytes) != 2 ||
        confirmed(ops, context, slot, generation, &after) != m || before != after) return false;
    const struct MadridCameraIdentity id = {cam->i2c, cam->address, cam->csiphy, m->id_register,
                                            (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]), (char)m->variant};
    if (madrid_camera_match(&id) != m) return false;
    *out = (struct MadridCameraProbe){generation, before, slot, id};
    return true;
}

uint64_t madrid_camera_light(const struct MadridCameraOps *ops, void *context,
                             const struct MadridCameraProbe *probe,
                             unsigned flash, unsigned microamp, unsigned timeout_us)
{
    if (!probe) return 0;
    // Match the module twice, including across the atomic reservation. A
    // failed second snapshot releases this lease without touching the LED.
    const struct MadridCameraProbe p = *probe;
    const struct MadridCameraModule *m = madrid_camera_match(&p.identity);
    uint32_t active;
    if (!m || !m->flash || flash != m->flash || m->slot != p.slot ||
        confirmed(ops, context, p.slot, p.generation, &active) != m || active != p.active_clients)
        return 0;
    uint64_t token = madrid_flash_claim(&p.identity, flash, microamp, timeout_us);
    if (token && (confirmed(ops, context, p.slot, p.generation, &active) != m || active != p.active_clients)) {
        madrid_flash_release(token);
        return 0;
    }
    return token;
}

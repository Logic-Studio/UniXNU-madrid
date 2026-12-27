#include "MadridHaptic.h"
#include "MadridWiring.inc"

enum { BOUND = 0, READY = 1, STOP = 2 };
#define READ(field) __atomic_load_n(&(field), __ATOMIC_ACQUIRE)
#define FRAME_MAX ((UINT64_MAX >> 8) - MADRID_HAPTIC_PERIOD)

static bool transition(struct MadridHaptic *s, uint64_t from, uint64_t to)
{
    return __atomic_compare_exchange_n(&s->ticket, &from, to, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

static void cancel(void *context)
{
    struct MadridHaptic *s = context;
    __atomic_store_n(&s->ticket, STOP, __ATOMIC_RELEASE);
}

static void fail(struct MadridHaptic *s)
{
    __atomic_store_n(&s->fault, 1, __ATOMIC_RELEASE);
    cancel(s);
}

static int start(void *context)
{
    struct MadridHaptic *s = context;
    return !READ(s->fault) && transition(s, BOUND, READY) ? 0 : -1;
}

static void arm(void *context)
{
    struct MadridHaptic *s = context;
    uint64_t now = s->clock(s->context);
    if (!now || now > FRAME_MAX || READ(s->fault) || !transition(s, READY, now << 8)) fail(s);
}

// IOA2 can emit several historical buckets in one callback. A single atomic
// latest value prevents queued effects from playing late. Only IOA2 writes
// samples. A stop racing that writer wins even if the clock read finishes late.
static void sample(void *context, uint8_t amplitude)
{
    struct MadridHaptic *s = context;
    uint64_t before = READ(s->ticket);
    if (before <= STOP || READ(s->fault)) return;
    uint64_t now = s->clock(s->context);
    if (now < (before >> 8) || now > FRAME_MAX || amplitude >= MADRID_HAPTIC_LEVELS) {
        fail(s);
        return;
    }
    (void)transition(s, before, (now << 8) | amplitude);
}

bool madrid_haptic_open(struct MadridHaptic *s, const struct MadridHapticCalibration *g,
                        MadridHapticClock clock, MadridHapticSubmit submit, void *context)
{
    static const struct MadridWaveform waves[] = MADRID_AW_WAVES;
    const struct MadridAudioNode *hw = madrid_audio_node(3);
    if (!s || s->calibration.generation || !g || !g->generation || !clock || !submit || !hw ||
        g->i2c != hw->i2c || g->address != hw->address || g->irq != hw->irq || g->reset != hw->reset ||
        !g->calibrated || !g->readback_ok || !g->protection_active || !g->pulse_frames ||
        g->pulse_frames > MADRID_HAPTIC_PERIOD || !g->waveform ||
        (g->file != MADRID_AW_RAM && g->file != MADRID_AW_RAM_0832_205) ||
        !madrid_audio_identity(g->file, g->image.bytes, g->image.digest) ||
        g->gains[0] || !g->gains[MADRID_HAPTIC_LEVELS-1]) return false;
    unsigned base = g->file == MADRID_AW_RAM ? 0 : MADRID_AW_COUNT;
    size_t end = base ? sizeof(waves)/sizeof(*waves) : MADRID_AW_COUNT;
    if (base + g->waveform > end) return false;
    for (unsigned i = 1; i < MADRID_HAPTIC_LEVELS; ++i)
        if (g->gains[i] < g->gains[i-1] || g->gains[i] > g->ceiling) return false;
    *s = (struct MadridHaptic){
        .ops = {s, start, arm, sample, cancel},
        .calibration = *g, .span = waves[base + g->waveform - 1],
        .clock = clock, .submit = submit, .context = context,
    };
    return true;
}

static bool silence(struct MadridHaptic *s)
{
    if (s->playing) {
        if (!s->submit(s->context, s->calibration.generation, NULL)) {
            fail(s);
            return false;
        }
        s->playing = false;
    }
    if (READ(s->fault)) return false;
    (void)transition(s, STOP, READY);
    return true;
}

static bool service(struct MadridHaptic *s, uint64_t now)
{
    uint64_t t = READ(s->ticket);
    if (!now || now > FRAME_MAX || now < s->last_poll) fail(s);
    if (READ(s->fault)) return silence(s);
    s->last_poll = now;
    if (t <= STOP) return silence(s);
    uint64_t at = t >> 8;
    // If the producer published after this poll started, defer one turn.
    if (at > now) return true;
    uint8_t gain = s->calibration.gains[(uint8_t)t];
    uint64_t deadline = at + MADRID_HAPTIC_PERIOD;
    if (t == s->consumed) return now >= deadline ? silence(s) : true;
    if (!gain || deadline - s->calibration.pulse_frames < now) {
        s->consumed = t;
        return silence(s);
    }
    if (now < s->next_start) return true;
    if (READ(s->ticket) != t) return READ(s->ticket) == STOP ? silence(s) : true;
    const struct MadridPulse pulse = {deadline, s->span, s->calibration.waveform, gain};
    s->consumed = t;
    s->next_start = now + MADRID_HAPTIC_PERIOD;
    s->playing = true;
    if (!s->submit(s->context, s->calibration.generation, &pulse)) fail(s);
    uint64_t after = READ(s->ticket);
    if (after <= STOP || !s->calibration.gains[(uint8_t)after] || READ(s->fault)) return silence(s);
    return true;
}

bool madrid_haptic_pump(struct MadridHaptic *s, uint64_t generation)
{
    if (!s || !generation || generation != s->calibration.generation || s->busy) return false;
    s->busy = true;
    bool ok = service(s, s->clock(s->context));
    s->busy = false;
    return ok;
}

bool madrid_haptic_close(struct MadridHaptic *s, uint64_t generation, bool drained)
{
    if (!s || !generation || generation != s->calibration.generation || !drained || s->busy) return false;
    s->busy = true;
    cancel(s);
    (void)silence(s);
    s->busy = false;
    if (s->playing) return false;
    *s = (struct MadridHaptic){0};
    return true;
}

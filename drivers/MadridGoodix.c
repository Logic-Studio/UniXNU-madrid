#include "Madrid.h"
#include "MadridWiring.inc"

struct MadridGoodixFile { uint32_t bytes; uint8_t digest[32]; };
static const struct MadridGoodixFile files[] = MADRID_GOODIX_FILES;
_Static_assert(sizeof(files) / sizeof(*files) == 6, "expected two sets of three files");

static const struct MadridGoodixFile *lookup(unsigned connector, unsigned chip, unsigned type, size_t bytes)
{
    const struct MadridPanel *panel = madrid_panel(connector);
    if (!panel || chip != panel->chip || type > MADRID_THP) return NULL;
    const struct MadridGoodixFile *file = &files[(connector - 1) * 3 + type];
    return bytes == file->bytes ? file : NULL;
}

bool madrid_touch_identity(unsigned connector, unsigned chip, unsigned type, size_t bytes,
                           const uint8_t digest[32])
{
    const struct MadridGoodixFile *file = lookup(connector, chip, type, bytes);
    if (!file || !digest) return false;
    for (size_t i = 0; i < sizeof(file->digest); ++i)
        if (file->digest[i] != digest[i]) return false;
    return true;
}

#ifdef MADRID_KERNEL
/* XNU EXTERNAL_HEADERS/corecrypto/ccsha2.h and ccdigest.h. Use the linked
 * provider after crypto initialization. The caller owns a stable buffer
 * throughout the check. This routine never initiates a firmware transfer. */
struct ccdigest_info;
extern const struct ccdigest_info *ccsha256_di(void);
extern void ccdigest(const struct ccdigest_info *, size_t, const void *, void *);

bool madrid_goodix_check(unsigned connector, unsigned chip, unsigned type, const void *data, size_t bytes)
{
    if (!data || !lookup(connector, chip, type, bytes)) return false;
    const struct ccdigest_info *algorithm = ccsha256_di();
    if (!algorithm) return false;
    uint8_t digest[32];
    ccdigest(algorithm, bytes, data, digest);
    return madrid_touch_identity(connector, chip, type, bytes, digest);
}
#endif

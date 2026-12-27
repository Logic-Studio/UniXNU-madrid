#include "Madrid.h"
#include "MadridWiring.inc"
#include "MadridFirmware.h"

static const struct MadridFile files[] = MADRID_GOODIX_FILES;
_Static_assert(sizeof(files) / sizeof(*files) == 6, "expected two sets of three files");

static const struct MadridFile *lookup(unsigned connector, unsigned chip, unsigned type, size_t bytes)
{
    const struct MadridPanel *panel = madrid_panel(connector);
    if (!panel || chip != panel->chip || type > MADRID_THP) return NULL;
    const struct MadridFile *file = &files[(connector - 1) * 3 + type];
    return bytes == file->bytes ? file : NULL;
}

bool madrid_touch_identity(unsigned connector, unsigned chip, unsigned type, size_t bytes,
                           const uint8_t digest[32])
{
    return madrid_file_identity(lookup(connector, chip, type, bytes), bytes, digest);
}

#ifdef MADRID_KERNEL
bool madrid_goodix_check(unsigned connector, unsigned chip, unsigned type, const void *data, size_t bytes)
{
    return madrid_file_check(lookup(connector, chip, type, bytes), data, bytes);
}
#endif

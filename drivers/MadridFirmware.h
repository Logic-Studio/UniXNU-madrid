#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct MadridFile { uint32_t bytes; uint8_t digest[32]; };

static inline bool madrid_file_identity(const struct MadridFile *file, size_t bytes, const uint8_t digest[32])
{
    if (!file || bytes != file->bytes || !digest) return false;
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

static inline bool madrid_file_check(const struct MadridFile *file, const void *data, size_t bytes)
{
    if (!file || !data || bytes != file->bytes) return false;
    const struct ccdigest_info *algorithm = ccsha256_di();
    if (!algorithm) return false;
    uint8_t digest[32];
    ccdigest(algorithm, bytes, data, digest);
    return madrid_file_identity(file, bytes, digest);
}
#endif

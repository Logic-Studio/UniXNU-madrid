// Standalone EL1 adapter for the selected XNU source's incremental digest API.
// XNU itself supplies ccdigest through its registered provider.
#include <corecrypto/ccdigest.h>

// This guest has no loader tree and therefore no root file.
int SecureDTLookupEntry(const void *from, const char *path, const void **entry)
{
    (void)from;
    *entry = path;
    return 1;
}

int SecureDTGetProperty(const void *entry, const char *name, const void **value, unsigned int *bytes)
{
    (void)entry;
    (void)name;
    (void)value;
    (void)bytes;
    return 0;
}

void ccdigest(const struct ccdigest_info *di, size_t length, const void *bytes, void *result)
{
    if (!di || di->output_size != 32) __builtin_trap();
    ccdigest_di_decl(di, context);
    ccdigest_init(di, context);
    ccdigest_update(di, context, length, bytes);
    ccdigest_final(di, context, result);
    ccdigest_di_clear(di, context);
}

// Standalone EL1 adapter for the selected XNU source's incremental digest API.
// XNU itself supplies ccdigest through its registered provider.
#include <corecrypto/ccdigest.h>

void ccdigest(const struct ccdigest_info *di, size_t length, const void *bytes, void *result)
{
    if (!di || di->output_size != 32) __builtin_trap();
    ccdigest_di_decl(di, context);
    ccdigest_init(di, context);
    ccdigest_update(di, context, length, bytes);
    ccdigest_final(di, context, result);
    ccdigest_di_clear(di, context);
}

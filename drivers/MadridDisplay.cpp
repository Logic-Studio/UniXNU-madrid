#include "Madrid.h"
#include "NativeGOPWire.h"

extern "C" bool madrid_gop_accept(unsigned connector, const NGPMode *mode, unsigned hz)
{
    const auto *p = madrid_panel(connector);
    if (!p || !mode || mode->version != NGP_VERSION || mode->format != NGP_BGRX8888 ||
        mode->width != p->width || mode->height != p->height ||
        mode->stride < mode->width * 4 || mode->stride % 4 ||
        mode->stride > mode->bytes / mode->height) return false;
    return hz == 24 || hz == 30 || hz == 60 || hz == 90 || hz == 120;
}

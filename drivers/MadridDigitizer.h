#pragma once
#include "MadridHid.h"

class IOService;
class MadridDigitizer;

// One provider-owned reference per connector, used only from the provider's
// serialized work loop. Mask the IRQ before entering and keep SPI alive until
// close succeeds. Timestamps are mach_absolute_time() ticks, including lift.
// No personality is installed until the target IOHIDFamily ABI is qualified.
extern "C" {
MadridDigitizer *madrid_digitizer_open(IOService *provider, const MadridIrqProfile *profile, geni_spi *spi);
MadridIrqResult madrid_digitizer_irq(MadridDigitizer *owner, uint64_t generation, uint64_t ticks);
MadridIrqResult madrid_digitizer_retry(MadridDigitizer *owner, uint64_t generation);
bool madrid_digitizer_close(MadridDigitizer **owner, uint64_t generation, uint64_t ticks);
}

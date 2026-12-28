#pragma once
#include "MadridHid.h"

class IOService;
class MadridDigitizer;

// Hold one provider-owned reference per connector. With the IRQ masked,
// capture only latches the edge. Schedule a work-loop drain on true. All
// other calls are serialized. Synchronize and detach the interrupt source
// before close, keeping SPI alive until close succeeds. Time is in Mach ticks.
// No personality is installed until the target IOHIDFamily ABI is qualified.
extern "C" {
MadridDigitizer *madrid_digitizer_open(IOService *provider, const MadridIrqProfile *profile, geni_spi *spi);
bool madrid_digitizer_capture(MadridDigitizer *owner, uint64_t generation, uint32_t irq, uint64_t ticks);
MadridIrqResult madrid_digitizer_drain(MadridDigitizer *owner, uint64_t generation);
// Combined capture and drain for an already deferred notification only.
MadridIrqResult madrid_digitizer_irq(MadridDigitizer *owner, uint64_t generation, uint64_t ticks);
MadridIrqResult madrid_digitizer_retry(MadridDigitizer *owner, uint64_t generation);
bool madrid_digitizer_close(MadridDigitizer **owner, uint64_t generation, uint64_t ticks);
}

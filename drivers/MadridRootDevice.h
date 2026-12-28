#pragma once
#include "MadridStorage.h"

class IOService;
class MadridRootPair;

// The transport owns the validated volume exclusively until close has drained
// in-flight reads. Never attach a provisional GPT, unverified media or an
// unsigned replacement. Normal XNU root selection and policy still apply.
// Open/close must be serialized by the controller, outside the I/O callback.
extern "C" MadridRootPair *madrid_roots_open(IOService *controller, MadridScsiVolume *volume,
                                            uint64_t generation);
extern "C" bool madrid_roots_close(MadridRootPair **owner, uint64_t generation);

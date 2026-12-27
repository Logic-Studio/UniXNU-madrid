// Board inventory on the real ArmDTPlatform provider. No device access at match time.
#include <IOKit/IOService.h>
#include <libkern/c++/OSData.h>
#include "MadridPlatform.h"

class MadridBoard : public IOService {
    OSDeclareDefaultStructors(MadridBoard)
public:
    IOService *probe(IOService *provider, SInt32 *score) override;
    bool start(IOService *provider) override;
};

OSDefineMetaClassAndStructors(MadridBoard, IOService)

static bool matchesBoard(IOService *platform)
{
    IOService *root = platform ? platform->getProvider() : nullptr;
    if (!root) return false;
    OSData *data = OSDynamicCast(OSData, root->getProperty("compatible"));
    return data && madrid_board_matches(data->getBytesNoCopy(), data->getLength());
}

IOService *MadridBoard::probe(IOService *provider, SInt32 *score)
{
    return matchesBoard(provider) ? IOService::probe(provider, score) : nullptr;
}

static bool publishNumber(void *context, const char *name, uint32_t value)
{
    return static_cast<MadridBoard *>(context)->setProperty(name, static_cast<unsigned long long>(value), 32);
}

bool MadridBoard::start(IOService *provider)
{
    if (!matchesBoard(provider) || !IOService::start(provider)) return false;
    if (!madrid_board_properties(publishNumber, this) || !setProperty("Board", "xiaomi,madrid") ||
        !setProperty("HardwareActivated", false)) {
        IOService::stop(provider);
        return false;
    }
    registerService();
    return true;
}

// Compiled separately from board inventory. The V57AP link check is offline.
#include <IOKit/hid/IOHIDDevice.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include "MadridDigitizer.h"

#if defined(__arm64e__)
static_assert(sizeof(IOHIDDevice) == 208 && alignof(IOHIDDevice) == 8, "V57AP IOHIDDevice layout");
#endif

class MadridDigitizer : public IOHIDDevice {
    OSDeclareDefaultStructors(MadridDigitizer)
    MadridHid stream{};
    MadridIrqGate gate{};
    // IOHIDFamily may request these outside the IRQ work loop, including
    // during start. Never read mutable contact state in those callbacks.
    uint8_t descriptor[MADRID_HID_DESCRIPTOR_CAPACITY]{};
    uint8_t feature[2]{};
    size_t length = 0;
    unsigned connector = 0;
    uint32_t location = 0;
    uint64_t generation = 0;
    bool closing = false;
    bool terminating = false;

    static bool submit(void *context, unsigned port, uint64_t ticks, const uint8_t *packet, size_t bytes);
    static MadridIrqResult process(void *context, uint64_t epoch, uint64_t ticks, bool retry);
public:
    using IOHIDDevice::getReport;
    IOReturn newReportDescriptor(IOMemoryDescriptor **out) const override;
    IOReturn getReport(IOMemoryDescriptor *out, IOHIDReportType type, IOOptionBits options) override;
    OSString *newTransportString() const override;
    OSString *newManufacturerString() const override;
    OSString *newProductString() const override;
    OSNumber *newLocationIDNumber() const override;

    bool prepareStream(const MadridIrqProfile *profile, geni_spi *spi);
    bool capture(uint64_t epoch, uint32_t irq, uint64_t ticks);
    MadridIrqResult drain(uint64_t epoch, bool retry);
    MadridIrqResult deferred(uint64_t epoch, uint64_t ticks);
    bool shutdownStream(uint64_t epoch, uint64_t ticks);
};

OSDefineMetaClassAndStructors(MadridDigitizer, IOHIDDevice)

bool MadridDigitizer::prepareStream(const MadridIrqProfile *profile, geni_spi *spi)
{
    if (!madrid_hid_irq_open(&stream, profile, spi, submit, this)) return false;
    connector = stream.irq.connector;
    location = stream.irq.controller;
    generation = stream.irq.generation;
    length = madrid_hid_descriptor(&stream, descriptor, sizeof(descriptor));
    return length && madrid_irq_arm(&gate, generation, stream.irq.irq)
        && madrid_hid_feature(&stream, MADRID_HID_MAX_ID, feature, sizeof(feature)) == sizeof(feature)
        && IOService::setProperty("Built-In", true)
        && IOService::setProperty("MadridConnector", static_cast<unsigned long long>(connector), 32);
}

IOReturn MadridDigitizer::newReportDescriptor(IOMemoryDescriptor **out) const
{
    if (!out) return kIOReturnBadArgument;
    *out = nullptr;
    if (!length) return kIOReturnNotReady;
    *out = IOBufferMemoryDescriptor::withBytes(descriptor, length, kIODirectionIn);
    return *out ? kIOReturnSuccess : kIOReturnNoMemory;
}

IOReturn MadridDigitizer::getReport(IOMemoryDescriptor *out, IOHIDReportType type, IOOptionBits options)
{
    if (type != kIOHIDReportTypeFeature || (options & 0xff) != MADRID_HID_MAX_ID)
        return kIOReturnUnsupported;
    if (!out || out->getLength() < sizeof(feature)) return kIOReturnBadArgument;
    if (!length || isInactive()) return kIOReturnNotReady;
    if (out->writeBytes(0, feature, sizeof(feature)) != sizeof(feature)) return kIOReturnIOError;
    if (auto *buffer = OSDynamicCast(IOBufferMemoryDescriptor, out)) buffer->setLength(sizeof(feature));
    return kIOReturnSuccess;
}

OSString *MadridDigitizer::newTransportString() const { return OSString::withCString("SPI"); }
OSString *MadridDigitizer::newManufacturerString() const { return OSString::withCString("Goodix"); }
OSString *MadridDigitizer::newProductString() const
{
    return OSString::withCString(connector == MADRID_DSI1 ? "Goodix GT9926" : "Goodix GT9615");
}
OSNumber *MadridDigitizer::newLocationIDNumber() const
{
    return OSNumber::withNumber(static_cast<unsigned long long>(location), 32);
}

bool MadridDigitizer::submit(void *context, unsigned port, uint64_t ticks, const uint8_t *packet, size_t bytes)
{
    auto *device = static_cast<MadridDigitizer *>(context);
    if (!device || device->isInactive() || device->connector != port || !ticks || !packet ||
        bytes != MADRID_HID_INPUT_BYTES || packet[0] != MADRID_HID_INPUT_ID) return false;
    // withBytes copies the stack report. The family owns any additional
    // lifetime beyond this synchronous call.
    auto *report = IOBufferMemoryDescriptor::withBytes(packet, bytes, kIODirectionIn);
    if (!report) return false;
    IOReturn result = device->handleReportWithTime(ticks, report, kIOHIDReportTypeInput, 0);
    report->release();
    return result == kIOReturnSuccess;
}

bool MadridDigitizer::capture(uint64_t epoch, uint32_t irq, uint64_t ticks)
{
    // No IOKit calls, allocation or SPI access on the interrupt stack.
    return madrid_irq_capture(&gate, epoch, irq, ticks);
}

MadridIrqResult MadridDigitizer::process(void *context, uint64_t epoch, uint64_t ticks, bool retry)
{
    auto *device = static_cast<MadridDigitizer *>(context);
    if (device->closing || device->isInactive()) return MADRID_IRQ_REJECTED;
    return retry ? madrid_hid_retry(&device->stream, epoch) : madrid_hid_irq(&device->stream, epoch, ticks);
}

MadridIrqResult MadridDigitizer::drain(uint64_t epoch, bool retry)
{
    return madrid_irq_drain(&gate, epoch, retry, process, this);
}

MadridIrqResult MadridDigitizer::deferred(uint64_t epoch, uint64_t ticks)
{
    if (closing || isInactive()) return MADRID_IRQ_REJECTED;
    return capture(epoch, gate.source, ticks) ? drain(epoch, false) : MADRID_IRQ_REJECTED;
}

bool MadridDigitizer::shutdownStream(uint64_t epoch, uint64_t ticks)
{
    if (epoch != generation || stream.busy || terminating || !madrid_irq_stop(&gate, epoch, ticks)) return false;
    if (isInactive()) return true; // removal already stopped this consumer
    if (!closing) {
        if (!madrid_hid_close(&stream, ticks)) return false;
        closing = true;
    }
    // No IRQ callbacks after the lift. Let IOKit finish detach outside the
    // provider work loop. A rejected terminate can be retried without SPI.
    terminating = true;
    if (terminate()) return true;
    terminating = false;
    return false;
}

extern "C" MadridDigitizer *madrid_digitizer_open(IOService *provider, const MadridIrqProfile *profile, geni_spi *spi)
{
    if (!provider || provider->isInactive() || !profile || !spi) return nullptr;
    auto *device = new MadridDigitizer;
    if (!device) return nullptr;
    if (device->init() && device->prepareStream(profile, spi) && device->attach(provider)) {
        // IOHIDDevice::start publishes the service and unwinds failed starts.
        if (device->start(provider)) return device;
        device->detach(provider);
    }
    device->release();
    return nullptr;
}

extern "C" bool madrid_digitizer_capture(MadridDigitizer *owner, uint64_t generation, uint32_t irq, uint64_t ticks)
{
    return owner && owner->capture(generation, irq, ticks);
}

extern "C" MadridIrqResult madrid_digitizer_drain(MadridDigitizer *owner, uint64_t generation)
{
    return owner ? owner->drain(generation, false) : MADRID_IRQ_REJECTED;
}

extern "C" MadridIrqResult madrid_digitizer_irq(MadridDigitizer *owner, uint64_t generation, uint64_t ticks)
{
    return owner ? owner->deferred(generation, ticks) : MADRID_IRQ_REJECTED;
}

extern "C" MadridIrqResult madrid_digitizer_retry(MadridDigitizer *owner, uint64_t generation)
{
    return owner ? owner->drain(generation, true) : MADRID_IRQ_REJECTED;
}

extern "C" bool madrid_digitizer_close(MadridDigitizer **owner, uint64_t generation, uint64_t ticks)
{
    if (!owner || !*owner || !(*owner)->shutdownStream(generation, ticks)) return false;
    auto *device = *owner;
    *owner = nullptr;
    device->release();
    return true;
}

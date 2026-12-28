// Standalone source-interface client. No IOService personality or direct
// user-client transport is installed. The verified SSC provider owns demand.
#include <IOKit/hid/IOHIDDevice.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include "MadridQshDevice.h"

#if defined(__arm64e__)
static_assert(sizeof(IOHIDDevice) == 208 && alignof(IOHIDDevice) == 8, "V57AP IOHIDDevice layout");
#endif

class MadridQshDevice : public IOHIDDevice {
    OSDeclareDefaultStructors(MadridQshDevice)
    MadridSensorQueue stream{};
    const uint8_t *descriptor = nullptr;
    const SnsHidKind *spec = nullptr;
    uint32_t length = 0;
    unsigned kind = 0;
    uint32_t generation = 0;
    // HID interval is a 31-bit value. Reserve the top bit to reject any
    // in-flight setReport when the serialized owner starts teardown.
    static constexpr uint32_t stopped = 0x80000000u;
    uint32_t request = 0, applied = 0;
    bool terminating = false;

    static bool sendPacket(void *context, const MadridSensorPacket *packet);
    bool active(uint32_t epoch) const;
public:
    using IOHIDDevice::getReport;
    using IOHIDDevice::setReport;
    OSString *newTransportString() const override;
    OSString *newProductString() const override;
    OSNumber *newLocationIDNumber() const override;
    IOReturn newReportDescriptor(IOMemoryDescriptor **out) const override;
    IOReturn getReport(IOMemoryDescriptor *out, IOHIDReportType type, IOOptionBits options) override;
    IOReturn setReport(IOMemoryDescriptor *in, IOHIDReportType type, IOOptionBits options) override;
    bool prepareStream(MadridSensors *hub, uint32_t epoch, unsigned index, const SscSuid *id,
                       const MadridSscSource *wiring);
    bool updateStream(uint32_t epoch, bool detect);
    MadridSensorResult offer(uint32_t epoch, const SnsSample *sample, uint64_t absolute);
    MadridSensorResult drain(uint32_t epoch);
    bool shutdownStream(uint32_t epoch);
};

OSDefineMetaClassAndStructors(MadridQshDevice, IOHIDDevice)

bool MadridQshDevice::prepareStream(MadridSensors *hub, uint32_t epoch, unsigned index, const SscSuid *id,
                                    const MadridSscSource *wiring)
{
    if (!madrid_sensor_hid_bind(&stream.binding, hub, epoch, index, id, wiring)) return false;
    kind = index;
    generation = epoch;
    descriptor = madrid_sensor_hid_descriptor(&stream.binding, &length);
    spec = sns_hid_kind(kind);
    if (!descriptor || !length || !spec || hub->core.sensor[kind].demand_us) return false;
    return IOService::setProperty("Built-In", true) && IOService::setProperty("HIDDefaultBehavior", true) &&
           IOService::setProperty("PrimaryUsagePage", static_cast<unsigned long long>(spec->page), 32) &&
           IOService::setProperty("PrimaryUsage", static_cast<unsigned long long>(spec->usage), 32) &&
           (!spec->placement || IOService::setProperty("Placement", static_cast<unsigned long long>(spec->placement), 32)) &&
           (!spec->needs_host_state_false || IOService::setProperty("NeedsHostState", false));
}

OSString *MadridQshDevice::newTransportString() const { return OSString::withCString("QSH"); }
OSString *MadridQshDevice::newProductString() const { return spec ? OSString::withCString(spec->product) : nullptr; }
OSNumber *MadridQshDevice::newLocationIDNumber() const
{
    return OSNumber::withNumber(static_cast<unsigned long long>(0x51534800u + kind), 32);
}

IOReturn MadridQshDevice::newReportDescriptor(IOMemoryDescriptor **out) const
{
    if (!out) return kIOReturnBadArgument;
    *out = nullptr;
    if (!descriptor || !length) return kIOReturnNotReady;
    *out = IOBufferMemoryDescriptor::withBytes(descriptor, length, kIODirectionIn);
    return *out ? kIOReturnSuccess : kIOReturnNoMemory;
}

IOReturn MadridQshDevice::getReport(IOMemoryDescriptor *out, IOHIDReportType type, IOOptionBits options)
{
    uint8_t data[MADRID_SENSOR_FEATURE_BYTES];
    if (type != kIOHIDReportTypeFeature || (options & 255) != 1) return kIOReturnUnsupported;
    if (!out || out->getLength() < sizeof(data)) return kIOReturnBadArgument;
    const uint32_t value = __atomic_load_n(&request, __ATOMIC_ACQUIRE);
    if (isInactive() || !madrid_sensor_feature(kind, value, data, sizeof(data))) return kIOReturnNotReady;
    if (out->writeBytes(0, data, sizeof(data)) != sizeof(data)) return kIOReturnIOError;
    if (auto *buffer = OSDynamicCast(IOBufferMemoryDescriptor, out)) buffer->setLength(sizeof(data));
    return kIOReturnSuccess;
}

IOReturn MadridQshDevice::setReport(IOMemoryDescriptor *in, IOHIDReportType type, IOOptionBits options)
{
    if (type != kIOHIDReportTypeFeature || (options & 255) != 1 || kind > PaganiSensorMag)
        return kIOReturnUnsupported;
    uint8_t data[MADRID_SENSOR_FEATURE_BYTES];
    uint32_t us;
    if (!in || in->getLength() != sizeof(data)) return kIOReturnBadArgument;
    if (in->readBytes(0, data, sizeof(data)) != sizeof(data)) return kIOReturnIOError;
    if (!madrid_sensor_interval(kind, data, sizeof(data), &us)) return kIOReturnBadArgument;
    // Coalesce interval requests without entering QRTR on a HID call stack.
    uint32_t previous = __atomic_load_n(&request, __ATOMIC_ACQUIRE);
    do {
        if (previous == stopped || isInactive()) return kIOReturnNotReady;
    } while (!__atomic_compare_exchange_n(&request, &previous, us, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
    return kIOReturnSuccess;
}

bool MadridQshDevice::active(uint32_t epoch) const
{
    return epoch == generation && !stream.busy && !terminating && !isInactive() &&
           __atomic_load_n(&request, __ATOMIC_ACQUIRE) != stopped;
}

bool MadridQshDevice::updateStream(uint32_t epoch, bool detect)
{
    uint32_t n = 0;
    if (!active(epoch) || (detect && kind != PaganiSensorProximity) ||
        madrid_sensor_hid_descriptor(&stream.binding, &n) != descriptor || length != n) return false;
    if (kind == PaganiSensorLight) return true; // provider-owned on-change stream
    bool proximity = kind == PaganiSensorProximity;
    uint32_t value = proximity ? (uint32_t)detect : __atomic_load_n(&request, __ATOMIC_ACQUIRE);
    if (value == applied) return true;
    const unsigned key = proximity ? SNS_HID_KEY_DETECTION_MODE : SNS_HID_KEY_REPORT_INTERVAL;
    if (!madrid_sensor_hid_demand(&stream.binding, key, value)) return false;
    applied = value;
    if (!value) stream.first = stream.count = 0;
    return true;
}

bool MadridQshDevice::sendPacket(void *context, const MadridSensorPacket *packet)
{
    auto *device = static_cast<MadridQshDevice *>(context);
    if (!device || device->isInactive() || !packet || !packet->bytes || packet->bytes > sizeof(packet->data))
        return false;
    auto *report = IOBufferMemoryDescriptor::withBytes(packet->data, packet->bytes, kIODirectionIn);
    if (!report) return false;
    IOReturn rc = device->handleReportWithTime(packet->absolute, report, kIOHIDReportTypeInput, 0);
    report->release();
    return rc == kIOReturnSuccess;
}

MadridSensorResult MadridQshDevice::offer(uint32_t epoch, const SnsSample *sample, uint64_t absolute)
{
    return active(epoch) ? madrid_sensor_offer(&stream, epoch, sample, absolute) : MADRID_SENSOR_REJECTED;
}

MadridSensorResult MadridQshDevice::drain(uint32_t epoch)
{
    return active(epoch) ? madrid_sensor_drain(&stream, epoch, sendPacket, this) : MADRID_SENSOR_REJECTED;
}

bool MadridQshDevice::shutdownStream(uint32_t epoch)
{
    if (epoch != generation || stream.busy || terminating) return false;
    __atomic_store_n(&request, stopped, __ATOMIC_RELEASE);
    terminating = true;
    // The old binding rejects new generations. Never disable a replacement
    // service on behalf of a removed endpoint.
    if (applied) {
        unsigned key = kind == PaganiSensorProximity ? SNS_HID_KEY_DETECTION_MODE : SNS_HID_KEY_REPORT_INTERVAL;
        (void)madrid_sensor_hid_demand(&stream.binding, key, 0);
        applied = 0;
    }
    if (isInactive() || terminate()) return true;
    terminating = false;
    return false;
}

extern "C" MadridQshDevice *madrid_qsh_device_open(IOService *provider, MadridSensors *hub, uint32_t generation,
                                                    unsigned kind, const SscSuid *id, const MadridSscSource *wiring)
{
    if (!provider || provider->isInactive()) return nullptr;
    auto *device = new MadridQshDevice;
    if (!device) return nullptr;
    if (device->init() && device->prepareStream(hub, generation, kind, id, wiring) && device->attach(provider)) {
        if (device->start(provider)) return device;
        device->detach(provider);
    }
    device->release();
    return nullptr;
}

extern "C" bool madrid_qsh_device_update(MadridQshDevice *owner, uint32_t generation, bool proximityEnabled)
{
    return owner && owner->updateStream(generation, proximityEnabled);
}

extern "C" MadridSensorResult madrid_qsh_device_offer(MadridQshDevice *owner, uint32_t generation,
                                                       const SnsSample *sample, uint64_t absolute)
{
    return owner ? owner->offer(generation, sample, absolute) : MADRID_SENSOR_REJECTED;
}

extern "C" MadridSensorResult madrid_qsh_device_drain(MadridQshDevice *owner, uint32_t generation)
{
    return owner ? owner->drain(generation) : MADRID_SENSOR_REJECTED;
}

extern "C" bool madrid_qsh_device_close(MadridQshDevice **owner, uint32_t generation)
{
    if (!owner || !*owner || !(*owner)->shutdownStream(generation)) return false;
    auto *device = *owner;
    *owner = nullptr;
    device->release();
    return true;
}

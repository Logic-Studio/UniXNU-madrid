// Test double for lifecycle and report ownership in the host and synthetic
// EL1 tests only. No ABI or vtable is inferred from these types.
#pragma once
#include "MadridQshDevice.h"
#include "MadridDigitizer.h"
namespace hidtest {
enum Failure { None, Init, Property, Attach, Start, Allocate, Deliver, Terminate };
static Failure fail;
alignas(16) static uint8_t arena[2][4096];
static bool used[2], invalid, bufferHeld;
static MadridDigitizer **touchOwner;
static MadridQshDevice **sensorOwner;
static unsigned starts, attaches, detaches, releases, terminations;
// Little-endian location, time, length and payload. Capture only accepted
// reports, in receiver order. A failed delivery must not leave a trace.
static uint8_t accepted[512];
static size_t written;
static bool record(uint64_t location, uint64_t time, const uint8_t *bytes, size_t count) {
    if (!location || location > UINT32_MAX || !time || !bytes || !count || count > UINT8_MAX ||
        13 + count > sizeof(accepted) - written) return false;
    for (unsigned i = 0; i < 4; ++i) accepted[written++] = (uint8_t)(location >> (8*i));
    for (unsigned i = 0; i < 8; ++i) accepted[written++] = (uint8_t)(time >> (8*i));
    accepted[written++] = (uint8_t)count;
    for (size_t i = 0; i < count; ++i) accepted[written++] = bytes[i];
    return true;
}
static void dispose(void *object) {
    for (unsigned i = 0; i < 2; ++i) if (arena[i] == object && used[i]) {
        ++releases;
        used[i] = false;
        return;
    }
    invalid = true;
}
}
extern "C" size_t madrid_test_hid_trace(const uint8_t **data) {
    if (!data || hidtest::invalid || hidtest::bufferHeld || hidtest::used[0] || hidtest::used[1])
        return 0;
    *data = hidtest::accepted;
    return hidtest::written;
}
using IOReturn = int;
using IOOptionBits = unsigned;
enum IOHIDReportType { kIOHIDReportTypeInput, kIOHIDReportTypeFeature };
enum { kIOReturnSuccess, kIOReturnNoMemory, kIOReturnNotReady, kIOReturnIOError,
       kIOReturnBadArgument, kIOReturnUnsupported, kIODirectionIn };
#define OSDeclareDefaultStructors(type) public: void release() { this->type::~type(); hidtest::dispose(this); } private:
#define OSDefineMetaClassAndStructors(name, base)
#define OSDynamicCast(type, object) static_cast<type *>(object)
struct OSString {
    const char *text;
    static OSString *withCString(const char *v) { static OSString s; s.text = v; return &s; }
};
struct OSNumber {
    uint64_t value;
    static OSNumber *withNumber(unsigned long long n, unsigned bits) {
        static OSNumber s;
        s.value = n;
        return bits == 32 ? &s : nullptr;
    }
};
struct IOMemoryDescriptor {
    uint8_t data[MADRID_HID_DESCRIPTOR_CAPACITY];
    size_t size;
    bool shortWrite;
    size_t getLength() const { return size; }
    size_t readBytes(size_t offset, void *out, size_t length) const {
        if (offset || length > size || length > sizeof(data) || shortWrite) return 0;
        for (size_t i = 0; i < length; ++i) static_cast<uint8_t *>(out)[i] = data[i];
        return length;
    }
    size_t writeBytes(size_t offset, const void *bytes, size_t length) {
        if (offset || length > size || length > sizeof(data) || shortWrite) return 0;
        for (size_t i = 0; i < length; ++i) data[i] = static_cast<const uint8_t *>(bytes)[i];
        return length;
    }
    void release() {
        if (!hidtest::bufferHeld) hidtest::invalid = true;
        hidtest::bufferHeld = false;
    }
};
struct IOBufferMemoryDescriptor : IOMemoryDescriptor {
    void setLength(size_t bytes) { size = bytes; }
    static IOBufferMemoryDescriptor *withBytes(const void *bytes, size_t n, unsigned direction) {
        static IOBufferMemoryDescriptor buffer;
        if (hidtest::fail == hidtest::Allocate) return nullptr;
        if (hidtest::bufferHeld || direction != kIODirectionIn) hidtest::invalid = true;
        buffer.size = n;
        if (buffer.writeBytes(0, bytes, n) != n) return nullptr;
        hidtest::bufferHeld = true;
        return &buffer;
    }
};
class IOService {
public:
    bool inactive = false;
    bool isInactive() const { return inactive; }
    bool placed = false, hostState = true;
    bool setProperty(const char *key, bool value) {
        if (key[0] == 'N') hostState = value;
        else if (!value) return false;
        return hidtest::fail != hidtest::Property;
    }
    bool setProperty(const char *key, unsigned long long n, unsigned width) {
        if (key[0] == 'P' && key[1] == 'l') placed = n == 1;
        return n >= 1 && n <= (key[0] == 'M' ? 2u : 65535u) && width == 32;
    }
    bool init() { return hidtest::fail != hidtest::Init; }
    bool attach(IOService *) {
        if (hidtest::fail == hidtest::Attach) return false;
        ++hidtest::attaches;
        return true;
    }
    void detach(IOService *) { ++hidtest::detaches; }
    bool terminate() {
        ++hidtest::terminations;
        if (auto **handle = hidtest::touchOwner) {
            hidtest::touchOwner = nullptr;
            if (madrid_digitizer_close(handle, 19, UINT64_MAX)) hidtest::invalid = true;
        }
        if (auto **handle = hidtest::sensorOwner) {
            hidtest::sensorOwner = nullptr;
            if (madrid_qsh_device_close(handle, 3)) hidtest::invalid = true;
        }
        if (hidtest::fail == hidtest::Terminate) return false;
        inactive = true;
        return true;
    }
};
struct IOHIDDevice : IOService {
    static void *operator new(size_t n) noexcept {
        for (unsigned i = 0; i < 2; ++i) if (!hidtest::used[i] && n <= sizeof(hidtest::arena[i])) {
            hidtest::used[i] = true;
            return hidtest::arena[i];
        }
        return nullptr;
    }
    virtual IOReturn newReportDescriptor(IOMemoryDescriptor **) const = 0;
    virtual IOReturn getReport(IOMemoryDescriptor *, IOHIDReportType, IOOptionBits) = 0;
    virtual IOReturn setReport(IOMemoryDescriptor *, IOHIDReportType, IOOptionBits) { return kIOReturnUnsupported; }
    virtual OSString *newTransportString() const = 0;
    virtual OSString *newProductString() const = 0;
    virtual OSString *newManufacturerString() const { return nullptr; }
    virtual OSNumber *newLocationIDNumber() const = 0;
    bool start(IOService *) {
        ++hidtest::starts;
        IOMemoryDescriptor *d = nullptr;
        if (newReportDescriptor(&d)) return false;
        const bool touch = d->size == 595 && d->data[0] == 5;
        const bool qsh = d->size >= 50 && d->size <= 65 && d->data[0] == 6 && d->data[2] == 255;
        if ((!touch && !qsh) || d->data[d->size-1] != 0xc0) hidtest::invalid = true;
        d->release();
        return hidtest::fail != hidtest::Start;
    }
    uint64_t stamp = 0;
    uint8_t frame[MADRID_HID_INPUT_BYTES]{};
    unsigned delivered = 0, frameSize = 0;
    IOReturn handleReportWithTime(uint64_t t, IOMemoryDescriptor *d, IOHIDReportType type, IOOptionBits opts) {
        if (hidtest::fail == hidtest::Deliver) return kIOReturnNotReady;
        const bool touch = d->size == sizeof(frame) && d->data[0] == 1;
        const bool qsh = (d->size == 2 || d->size == 5 || d->size == 7) && d->data[0] == 2;
        if (!hidtest::bufferHeld || type != kIOHIDReportTypeInput || opts || (!touch && !qsh) ||
            t <= stamp) return kIOReturnBadArgument;
        const auto *location = newLocationIDNumber();
        if (!location || !hidtest::record(location->value, t, d->data, d->size)) {
            hidtest::invalid = true;
            return kIOReturnIOError;
        }
        stamp = t;
        ++delivered;
        frameSize = (unsigned)d->size;
        for (size_t i = 0; i < d->size; ++i) frame[i] = d->data[i];
        return kIOReturnSuccess;
    }
};
#include "../drivers/MadridDigitizer.cpp"
#include "../drivers/MadridQshDevice.cpp"
#undef OSDeclareDefaultStructors
#undef OSDefineMetaClassAndStructors
#undef OSDynamicCast

int qsh_fixture_start(MadridQshDevice **owner, const MadridSensorHid &b, const MadridSscSource &source) {
    using namespace hidtest;
    static IOService provider;
    auto open = [&](const MadridSscSource &verified) {
        return madrid_qsh_device_open(&provider, b.hub, b.generation, b.kind, &b.suid, &verified);
    };
    MadridSscSource wrong = source;
    ++wrong.irq;
    EXPECT(!*owner && !open(wrong));
    fail = Start;
    EXPECT(!open(source) && !bufferHeld);
    fail = None;
    auto *device = open(source);
    EXPECT(device && !invalid && device->newLocationIDNumber()->value == 0x51534800u+b.kind);
    *owner = device;
    const bool proximity = b.kind == PaganiSensorProximity;
    EXPECT(device->placed == (b.kind >= PaganiSensorLight) && device->hostState == !proximity);
    EXPECT(!madrid_qsh_device_update(device, 2, false));
    IOBufferMemoryDescriptor report{};
    report.size = MADRID_SENSOR_FEATURE_BYTES;
    EXPECT(!device->getReport(&report, kIOHIDReportTypeFeature, 1) && report.data[0] == 1);
    if (b.kind <= PaganiSensorMag) {
        EXPECT(!madrid_qsh_device_update(device, 3, true));
        EXPECT(madrid_sensor_feature(b.kind, 40000, report.data, sizeof(report.data)));
        EXPECT(!device->setReport(&report, kIOHIDReportTypeFeature, 1));
        EXPECT(madrid_sensor_feature(b.kind, 20000, report.data, sizeof(report.data)));
        report.data[5] = 1;
        EXPECT(device->setReport(&report, kIOHIDReportTypeFeature, 1) == kIOReturnBadArgument);
        report.data[5] = 0;
        EXPECT(!device->setReport(&report, kIOHIDReportTypeFeature, 1));
        EXPECT(!b.hub->core.sensor[b.kind].demand_us);
        report.size = 62;
        EXPECT(!device->getReport(&report, kIOHIDReportTypeFeature, 1) && report.size == 9 &&
               report.data[1] == 32 && report.data[2] == 78);
    } else EXPECT(device->setReport(&report, kIOHIDReportTypeFeature, 1) == kIOReturnUnsupported);
    EXPECT(madrid_qsh_device_update(device, 3, proximity));
    EXPECT(b.hub->core.sensor[b.kind].demand_us == (b.kind < 3 ? 20000u : (uint32_t)proximity));
    return 0;
}

int qsh_fixture_check(MadridQshDevice **owner, const MadridSensorPacket &packet, bool finish) {
    using namespace hidtest;
    auto *device = *owner;
    EXPECT(device && !madrid_qsh_device_close(owner, 4));
    EXPECT(madrid_qsh_device_drain(device, 4) == MADRID_SENSOR_REJECTED);
    fail = Deliver;
    EXPECT(madrid_qsh_device_drain(device, 3) == MADRID_SENSOR_RETRY && !bufferHeld);
    fail = None;
    EXPECT(madrid_qsh_device_drain(device, 3) == MADRID_SENSOR_DELIVERED && device->frameSize == packet.bytes &&
           device->stamp == packet.absolute && !bufferHeld && !invalid);
    for (unsigned i = 0; i < packet.bytes; ++i) EXPECT(device->frame[i] == packet.data[i]);
    if (!finish) return 0;
    fail = Terminate;
    sensorOwner = owner;
    EXPECT(!madrid_qsh_device_close(owner, 3) && *owner == device);
    EXPECT(!sensorOwner && !invalid);
    EXPECT(madrid_qsh_device_drain(device, 3) == MADRID_SENSOR_REJECTED);
    IOBufferMemoryDescriptor report{};
    report.size = 9;
    EXPECT(device->getReport(&report, kIOHIDReportTypeFeature, 1) == kIOReturnNotReady);
    fail = None;
    EXPECT(madrid_qsh_device_close(owner, 3) && !*owner && !used[0] && !used[1]);
    return 0;
}

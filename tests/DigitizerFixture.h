// Test double for lifecycle and report ownership only. This header appears
// only in the host touch test. No ABI or vtable is inferred from these types.
#pragma once
namespace hidtest {
enum Failure { None, Init, Property, Attach, Start, Allocate, Deliver, Terminate };
static Failure fail;
alignas(16) static uint8_t arena[2][4096];
static bool used[2], invalid, bufferHeld;
static unsigned starts, attaches, detaches, releases, terminations;
static void dispose(void *object) {
    for (unsigned i = 0; i < 2; ++i) if (arena[i] == object && used[i]) {
        ++releases;
        used[i] = false;
        return;
    }
    invalid = true;
}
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
    bool setProperty(const char *, bool builtIn) { return builtIn && hidtest::fail != hidtest::Property; }
    bool setProperty(const char *, unsigned long long n, unsigned width) {
        return n >= 1 && n <= 2 && width == 32;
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
    virtual OSString *newTransportString() const = 0;
    virtual OSString *newProductString() const = 0;
    virtual OSString *newManufacturerString() const = 0;
    virtual OSNumber *newLocationIDNumber() const = 0;
    bool start(IOService *) {
        ++hidtest::starts;
        IOMemoryDescriptor *d = nullptr;
        if (newReportDescriptor(&d)) return false;
        if (d->size != 595 || d->data[0] != 5 || d->data[594] != 0xc0) hidtest::invalid = true;
        d->release();
        return hidtest::fail != hidtest::Start;
    }
    uint64_t stamp = 0;
    uint8_t frame[MADRID_HID_INPUT_BYTES]{};
    unsigned delivered = 0;
    IOReturn handleReportWithTime(uint64_t t, IOMemoryDescriptor *d, IOHIDReportType type, IOOptionBits opts) {
        if (hidtest::fail == hidtest::Deliver) return kIOReturnNotReady;
        if (!hidtest::bufferHeld || type != kIOHIDReportTypeInput || opts || d->size != sizeof(frame) ||
            d->data[0] != 1 || t <= stamp) return kIOReturnBadArgument;
        stamp = t;
        ++delivered;
        for (size_t i = 0; i < sizeof(frame); ++i) frame[i] = d->data[i];
        return kIOReturnSuccess;
    }
};
#include "../drivers/MadridDigitizer.cpp"
#undef OSDeclareDefaultStructors
#undef OSDefineMetaClassAndStructors
#undef OSDynamicCast

// Small IOKit doubles for the same portable and EL1 requests. Class size
// and dispatch compatibility are checked independently in the arm64e build.
#pragma once
namespace rootfixture {
using IOReturn = int;
using UInt64 = uint64_t;
using UInt32 = uint32_t;
enum { kIOReturnSuccess, kIOReturnBadArgument, kIOReturnUnsupported, kIOReturnNotWritable,
       kIOReturnIOError, kIOReturnNoMedia, kIOReturnUnderrun, kIODirectionIn, kIODirectionOut };
enum { kIOMaximumBlockCountReadKey = 1, kIOMaximumByteCountReadKey = 2 };
enum { kIOMaximumBlockCountWriteKey = 3, kIOMaximumByteCountWriteKey = 4 };
enum Fault { OK, Lock, Memory, SecondObject, Property, Attach, Start, Terminate };
static Fault fault;
static unsigned nodes, attached, active, published;
static bool invalid, locked, lockUsed, allocated;
alignas(16) static uint8_t arena[3][256], io[2*MADRID_STORAGE_PAGE];
static bool used[3];
static void dispose(void *p)
{
    for (unsigned i = 0; i < 3; ++i) if (arena[i] == p && used[i]) {
        used[i] = false;
        --nodes;
        return;
    }
    invalid = true;
}
static bool idle()
{
    return !nodes && !attached && !active && !locked && !lockUsed && !allocated && !invalid;
}
struct IOLock {};
static IOLock lock;
static IOLock *IOLockAlloc() {
    if (fault == Lock) return nullptr;
    if (lockUsed) invalid = true;
    lockUsed = true;
    return &lock;
}
static void IOLockLock(IOLock *l) {
    if (l != &lock || !lockUsed || locked) invalid = true;
    locked = true;
}
static void IOLockUnlock(IOLock *l) {
    if (l != &lock || !lockUsed || !locked) invalid = true;
    locked = false;
}
static void IOLockFree(IOLock *l) {
    if (l != &lock || !lockUsed || locked) invalid = true;
    lockUsed = false;
}
static void *IOMallocData(size_t bytes) {
    if (fault == Memory) return nullptr;
    if (bytes != sizeof(io) || allocated) invalid = true;
    allocated = true;
    return io;
}
static void IOFreeData(void *p, size_t bytes) {
    if (bytes != sizeof(io) || !allocated || p != io || locked) invalid = true;
    for (auto v : io) if (v) invalid = true;
    allocated = false;
}
struct IOMemoryDescriptor {
    uint8_t *data;
    size_t length;
    int direction;
    bool shortWrite;
    int getDirection() { return direction; }
    UInt64 getLength() { return length; }
    UInt64 readBytes(UInt64 at, void *p, UInt64 bytes) {
        if (!locked || at || bytes != length || bytes > MADRID_STORAGE_PAGE) { invalid = true; return 0; }
        if (shortWrite) --bytes;
        for (size_t i = 0; i < bytes; ++i) static_cast<uint8_t *>(p)[i] = data[i];
        return bytes;
    }
    UInt64 writeBytes(UInt64 at, const void *p, UInt64 bytes) {
        if (!locked || at || bytes != length || bytes > MADRID_STORAGE_PAGE) { invalid = true; return 0; }
        if (shortWrite) --bytes;
        for (size_t i = 0; i < bytes; ++i) data[i] = static_cast<const uint8_t *>(p)[i];
        return bytes;
    }
};
struct IOStorageAttributes {};
struct IOStorageCompletion {
    void *target;
    void (*action)(void *, void *, IOReturn, UInt64);
    void *parameter;
};
struct OSObject {
    unsigned refs = 1;
    bool init() { return true; }
    virtual void free() {}
    void retain() { ++refs; }
    static void *operator new(size_t n) noexcept {
        if (fault == SecondObject && nodes == 2) return nullptr;
        for (unsigned i = 0; i < 3; ++i) if (n <= sizeof(arena[i]) && !used[i]) {
            used[i] = true;
            ++nodes;
            return arena[i];
        }
        invalid = true;
        return nullptr;
    }
};
#define OSDeclareDefaultStructors(type) public: void release() { if (!--refs) { free(); this->type::~type(); dispose(this); } } private:
#define OSDefineMetaClassAndStructors(name, base)
class IOService : public OSObject {};
struct IOBlockStorageDevice;
static IOBlockStorageDevice *clients[2];
struct IOBlockStorageDevice : IOService {
    bool properties[4]{};
    bool init(void *) { return true; }
    bool setProperty(unsigned key, UInt64 value, unsigned bits) {
        if (bits != 32 || !key || key > 4 || value != (key % 2 ? 32u : 16384u)) { invalid = true; return false; }
        properties[key-1] = true;
        return nodes != 3 || fault != Property;
    }
    bool attach(IOService *) {
        if (nodes == 3 && fault == Attach) return false;
        ++attached;
        return true;
    }
    void detach(IOService *) { --attached; }
    bool start(IOService *) {
        if (nodes == 3 && fault == Start) return false;
        ++active;
        return true;
    }
    void stop(IOService *) { --active; }
    void registerService() {
        if (active != 2 || attached != 2 || !properties[0] || !properties[1] || published >= 2)
            invalid = true;
        // Production publishes SystemOS before OS. Keep client access keyed
        // by the on-disk window number, independently checked by capacity.
        else {
            clients[published == 0 ? MADRID_ROOT_SYSTEM_OS : MADRID_ROOT_OS] = this;
            ++published;
        }
    }
    bool terminate() {
        if (locked) invalid = true;
        if (this == clients[0] && fault == Terminate) return false;
        stop(nullptr);
        detach(nullptr);
        return true;
    }
    virtual IOReturn doEjectMedia() { return -1; }
    virtual IOReturn doFormatMedia(UInt64) { return -1; }
    virtual UInt32 doGetFormatCapacities(UInt64 *, UInt32) const { return 1; }
    virtual char *getVendorString() { return nullptr; }
    virtual char *getProductString() { return nullptr; }
    virtual char *getRevisionString() { return nullptr; }
    virtual char *getAdditionalDeviceInfoString() { return nullptr; }
    virtual IOReturn reportBlockSize(UInt64 *) { return -1; }
    virtual IOReturn reportEjectability(bool *) { return -1; }
    virtual IOReturn reportRemovability(bool *) { return -1; }
    virtual IOReturn reportWriteProtection(bool *) { return -1; }
    virtual IOReturn reportMaxValidBlock(UInt64 *) { return -1; }
    virtual IOReturn reportMediaState(bool *, bool *) { return -1; }
    virtual IOReturn doAsyncReadWrite(IOMemoryDescriptor *, UInt64, UInt64,
                                     IOStorageAttributes *, IOStorageCompletion *) { return -1; }
};
#include "../drivers/MadridRootDevice.cpp"
#undef OSDeclareDefaultStructors
#undef OSDefineMetaClassAndStructors

struct Result { unsigned calls; IOReturn status; UInt64 actual; };
static void complete(void *context, void *parameter, IOReturn status, UInt64 bytes) {
    auto *r = static_cast<Result *>(context);
    if (locked || !r || parameter != io) { invalid = true; return; }
    for (auto v : io) if (v) invalid = true;
    ++r->calls;
    r->status = status;
    r->actual = bytes;
}
}

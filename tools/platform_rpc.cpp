// Minimal host wire fixture for the client in d93-platform-rpc.patch.
// Host tests do not provide a platform service to XNU.
using uint64_t = unsigned long long;
using kern_return_t = int;
constexpr int kIOReturnBadArgument = 2;
constexpr int kIOReturnIPCError = 3;
constexpr int kIOReturnSuccess = 0;
constexpr int kIORPCVersion190615 = 0x4da2b68c;
constexpr int MACH_MSG_OOL_DESCRIPTOR = 1, MACH_MSG_PORT_DESCRIPTOR = 0;
constexpr int MACH_MSG_VIRTUAL_COPY = 1;
struct IORPCMessage { uint64_t msgid, flags, objectRefs; };
struct IORPCMessageMach {
    struct { unsigned bits, msgh_size, ports[5], msgh_id; } msgh;
    struct { unsigned msgh_descriptor_count; } msgh_body;
};
struct mach_msg_port_descriptor_t { unsigned char reserved[11], type; unsigned pad_end; };
struct mach_msg_ool_descriptor_t {
    void *address;
    unsigned char deallocate, copy, pad, type;
    unsigned size;
};
struct mach_msg_max_trailer_t { unsigned words[17]; };
struct OSObject {
    bool dictionary = false;
    bool released = false;
    void release() { released = true; }
};
struct OSDictionary : OSObject { OSDictionary() { dictionary = true; } };
struct OSString : OSObject {};
using OSObjectRef = uint64_t;
struct IORPC {
    IORPCMessageMach *message, *reply;
    unsigned size, capacity;
    IORPCMessage *rpc;
};
struct IOService : OSObject { int Invoke(IORPC); };
using OSDispatchMethod = int (*)(IOService *, IORPC);
#define OSDynamicCast(T, object) ((object) && (object)->dictionary ? static_cast<T *>(object) : nullptr)

#include "rpc-client.inc"

static IOService provider;
static OSString functionName;
static OSDictionary input, output;
static int mode, invoked;

template <typename T> static T read(const unsigned char *p) {
    T value;
    __builtin_memcpy(&value, p, sizeof(value));
    return value;
}

static int route(IOService *service, IORPC packet) {
    const unsigned char *p = reinterpret_cast<const unsigned char *>(packet.message);
    if (service != &provider || packet.message != packet.reply || packet.size != 140 ||
        packet.capacity != 152 || read<unsigned>(p + 4) != 140 ||
        read<unsigned>(p + 28) != 0x4da2b68c || read<unsigned>(p + 32) != 3 ||
        read<uint64_t>(p + 52) != 32 || read<uint64_t>(p + 68) != 40 ||
        read<unsigned>(p + 60) != 0x01000100 || read<unsigned>(p + 76) != 0x01000100 ||
        p + 84 != reinterpret_cast<const unsigned char *>(packet.rpc) ||
        read<uint64_t>(p + 84) != 0xbf66f4287c60ef85ULL || read<uint64_t>(p + 92) != 0x100 ||
        read<uint64_t>(p + 100) != 3 || read<IOService *>(p + 108) != &provider ||
        read<OSString *>(p + 116) != &functionName || read<OSDictionary *>(p + 124) != &input ||
        p[132] != (mode == 0)) return 90;
    if (mode == 1) return 73;
    packet.reply->msgh.msgh_size = mode == 2 ? 83 : 84;
    packet.reply->msgh_body.msgh_descriptor_count = mode == 3 ? 2 : 1;
    IORPCMessage reply{mode == 4 ? 1ULL : 0xbf66f4287c60ef85ULL, 0, mode == 5 ? 2ULL : 1ULL};
    OSObject *value = &output;
    if (mode == 6) value = &functionName;
    if (mode == 7) value = nullptr;
    auto *out = reinterpret_cast<unsigned char *>(packet.reply);
    __builtin_memcpy(out + 52, &reply, sizeof(reply));
    __builtin_memcpy(out + 76, &value, sizeof(value));
    return 0;
}
int IOService::Invoke(IORPC packet) {
    ++invoked;
    return route(this, packet);
}

extern "C" int rpc_test() {
    invoked = 0;
    OSDictionary *result = nullptr;
    if (madrid_platform_rpc(nullptr, &functionName, true, &input, &result, route) != 2 ||
        madrid_platform_rpc(&provider, nullptr, true, &input, &result, route) != 2 ||
        madrid_platform_rpc(&provider, &functionName, true, &input, nullptr, route) != 2) return 1;
    for (mode = 0; mode <= 7; ++mode) {
        result = &input;
        int status = madrid_platform_rpc(&provider, &functionName, !mode, &input, &result,
                                         mode % 2 ? route : nullptr);
        const int expected[] = {0, 73, 3, 3, 3, 3, 2, 0};
        if (status != expected[mode] || result != (mode == 0 ? &output : mode == 7 ? nullptr : &input))
            return 10 + mode;
    }
    return (functionName.released && !output.released && invoked == 4) ? 0 : 99;
}

int main() { return rpc_test(); }

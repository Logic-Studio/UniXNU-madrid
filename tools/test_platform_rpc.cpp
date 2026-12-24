// Host-only wire and ownership tests of the exact code extracted from the XNU patch.
// Stand-ins model the arm64e kernel sizes. Native XNU static_asserts verify real headers.
#include <stdint.h>
#include <assert.h>
using kern_return_t = int;
using OSObjectRef = uint64_t;
enum { kIOReturnSuccess, kIOReturnBadArgument, kIOReturnIPCError, kIORPCVersion190615 = 42 };
enum { MACH_MSG_PORT_DESCRIPTOR, MACH_MSG_OOL_DESCRIPTOR, MACH_MSG_VIRTUAL_COPY = 8 };
#pragma pack(push, 4)
struct IORPCMessage { uint64_t msgid, flags, objectRefs; };
struct IORPCMessageMach {
    struct { uint32_t bits, msgh_size, ports[5], msgh_id; } msgh;
    struct { uint32_t msgh_descriptor_count; } msgh_body;
};
struct mach_msg_port_descriptor_t { uint8_t pad[15], type; };
struct mach_msg_ool_descriptor_t { void *address; uint32_t size; uint8_t deallocate, copy, pad, type; };
struct mach_msg_max_trailer_t { uint8_t bytes[68]; };
#pragma pack(pop)
struct IORPC {
    IORPCMessageMach *request, *reply;
    uint32_t sendSize, replySize;
    IORPCMessage *kernelContent;
};
struct OSObject {
    bool dictionary = false;
    unsigned releases = 0;
    void release() { ++releases; }
};
struct OSDictionary : OSObject { OSDictionary() { dictionary = true; } };
struct OSString : OSObject {};
struct IOService { int Invoke(IORPC); };
using OSDispatchMethod = int (*)(IOService *, IORPC);
#define OSDynamicCast(T, obj) ((obj)->dictionary ? static_cast<T *>(obj) : nullptr)
#include "rpc.inc"

static IOService provider;
static OSString selector;
static OSDictionary input, output;
static OSObject unexpected;
static int mode, invoked;
static bool block;
static int send(IOService *service, IORPC rpc)
{
    const auto &r = *reinterpret_cast<MadridPlatformRequest *>(rpc.request);
    assert(service == &provider && rpc.sendSize == 140 && rpc.replySize == 152);
    assert(rpc.kernelContent == &r.message && r.transport.msgh.msgh_size == 140);
    assert(r.transport.msgh.msgh_id == kIORPCVersion190615 && r.transport.msgh_body.msgh_descriptor_count == 3);
    assert(r.provider.type == MACH_MSG_PORT_DESCRIPTOR);
    for (unsigned i = 0; i < 2; ++i) {
        const auto &p = r.parameters[i];
        assert(p.type == MACH_MSG_OOL_DESCRIPTOR && p.copy == MACH_MSG_VIRTUAL_COPY);
        assert(!p.size && !p.deallocate && uintptr_t(p.address) == 32 + i * 8);
    }
    assert(r.message.msgid == 0xbf66f4287c60ef85ULL && r.message.flags == 0x100 && r.message.objectRefs == 3);
    assert(r.objects[0] == uintptr_t(service) && r.objects[1] == uintptr_t(&selector));
    assert(r.objects[2] == uintptr_t(&input) && r.wait == block);
    for (auto byte : r.padding) assert(!byte);
    if (mode == 1) return -17;
    auto &reply = *reinterpret_cast<MadridPlatformReply *>(rpc.reply);
    reply = {};
    reply.transport.msgh.msgh_size = mode == 2 ? 83 : 84;
    reply.transport.msgh_body.msgh_descriptor_count = mode == 3 ? 2 : 1;
    reply.message.msgid = mode == 4 ? 0 : 0xbf66f4287c60ef85ULL;
    reply.message.objectRefs = mode == 5 ? 0 : 1;
    reply.value = mode == 6 ? nullptr : mode == 7 ? &unexpected : &output;
    return kIOReturnSuccess;
}
int IOService::Invoke(IORPC rpc)
{
    ++invoked;
    return send(this, rpc);
}
int main()
{
    OSDictionary *result = &input;
    assert(madrid_platform_rpc(nullptr, &selector, false, &input, &result, send) == kIOReturnBadArgument);
    assert(result == &input); // Invalid call, no transfer of the caller's reference.
    assert(madrid_platform_rpc(&provider, &selector, false, &input, nullptr, send) == kIOReturnBadArgument);
    const int expected[] = {0, -17, 2, 2, 2, 2, 0, 1};
    for (mode = 0; mode < 8; ++mode) {
        block = (mode % 2) == 0;
        result = &input;
        int status = madrid_platform_rpc(&provider, &selector, block, &input, &result, block ? send : nullptr);
        assert(status == expected[mode]);
        assert(result == (mode == 0 ? &output : nullptr));
    }
    assert(invoked == 4 && unexpected.releases == 1 && output.releases == 0 && input.releases == 0);
    return 0;
}

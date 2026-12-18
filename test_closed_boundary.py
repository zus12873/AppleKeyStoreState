"""Compile the actual service against a narrow host lifecycle test double.

Checks the open/answer boundaries, not real IOKit registration. Without aks every open is refused (closed boundary);
with it the user client also wraps and unwraps keys (10, 11) in a form checked against hashlib here, answers the
handshake/bookkeeping selectors, get_system (14), lock state (7) and device state (17, 35; decoded below the way
libaks decodes it, with macOS-gated kIOReturnNotFound on per-user bag handles < -3 except -6 systemKeychain), forwards detail telemetry, and
rejects unsupported selectors.
"""
from pathlib import Path
import hashlib
import subprocess
import tempfile

root = Path(__file__).resolve().parent
# The on-disk blob format: existing keychain items depend on it, so the test pins it independently of the C++ code.
identity = bytes(range(1, 9))
device_key = hashlib.sha256(b"UniXNU AppleKeyStore v1" + identity).digest()
plain_key = bytes(range(40))
tag = hashlib.sha256(device_key + b"T" + plain_key).digest()[:8]
stream = b"".join(hashlib.sha256(device_key + b"S" + tag + i.to_bytes(4, "little")).digest() for i in range(2))
expected_blob = (tag + bytes(a ^ b for a, b in zip(plain_key, stream))).hex()
expected_uuid = hashlib.sha256(device_key + b"U").hexdigest()[:32]
expected_guuid = hashlib.sha256(device_key + b"G").hexdigest()[:32]

with tempfile.TemporaryDirectory() as directory:
    work = Path(directory)
    (work / "IOKit").mkdir()
    (work / "IOKit/IOService.h").write_text(r'''
#pragma once
#include <cassert>
#include <cstdint>
#include <cstddef>
using UInt32 = uint32_t;
using task_t = void *;
using IOReturn = int;
constexpr IOReturn kIOReturnSuccess = 0;
constexpr IOReturn kIOReturnNotReady = -7;
constexpr IOReturn kIOReturnBadArgument = -8;
constexpr IOReturn kIOReturnNoSpace = -9;
constexpr IOReturn kIOReturnNoMemory = -10;
constexpr IOReturn kIOReturnError = -11;
constexpr IOReturn kIOReturnVMError = -12;
class OSDictionary {};
class OSObject { public: virtual ~OSObject() = default; void release() { delete this; } };
class IOMemoryDescriptor {
public:
    uint8_t bytes[512]; size_t length = 512;
    int wireCount = 0; unsigned prepares = 0, completes = 0;
    IOReturn prepareResult = kIOReturnSuccess;
    size_t maxWrite = 512;
    size_t getLength() const { return length; }
    IOReturn prepare() {
        if (prepareResult != kIOReturnSuccess) return prepareResult;
        ++wireCount; ++prepares; return kIOReturnSuccess;
    }
    IOReturn complete() { assert(wireCount > 0); --wireCount; ++completes; return kIOReturnSuccess; }
    size_t writeBytes(size_t offset, const void *p, size_t n) {
        assert(wireCount > 0);
        size_t take = n < maxWrite ? n : maxWrite;
        for (size_t i = 0; i < take; ++i) bytes[offset + i] = ((const uint8_t *)p)[i];
        return take;
    }
};
struct IOExternalMethodArguments {
    const uint64_t *scalarInput; uint32_t scalarInputCount; uint64_t *scalarOutput; uint32_t scalarOutputCount;
    void *structureOutput; uint32_t structureOutputSize;
    IOMemoryDescriptor *structureOutputDescriptor = nullptr; uint32_t structureOutputDescriptorSize = 0;
    const void *structureInput = nullptr; uint32_t structureInputSize = 0;
};
struct IOExternalMethodDispatch {};
class IOService;
class IOUserClient : public OSObject {
public:
    bool terminated = false, started = false;
    virtual bool initWithTask(task_t, void *, UInt32, OSDictionary *) { return true; }
    bool attach(IOService *) { return true; }
    void detach(IOService *) {}
    virtual bool start(IOService *) { started = true; return true; }
    void terminate() { terminated = true; }
    virtual IOReturn clientClose() { return kIOReturnSuccess; }
    virtual IOReturn externalMethod(uint32_t, IOExternalMethodArguments *, IOExternalMethodDispatch * = nullptr,
                                    OSObject * = nullptr, void * = nullptr) = 0;
};
#define OSDeclareDefaultStructors(name)
#define OSDefineMetaClassAndStructors(name, base)
class IOService : public OSObject {
public:
    bool baseOK = true;
    unsigned properties = 0, failProperty = 0, publications = 0, stops = 0;
    virtual bool start(IOService *) { return baseOK; }
    virtual void stop(IOService *) { ++stops; }
    void setName(const char *) {}
    bool setProperty(const char *, bool) { return ++properties != failProperty; }
    void registerService() { ++publications; }
    virtual IOReturn newUserClient(task_t, void *, UInt32, OSDictionary *, IOUserClient **) = 0;
    virtual IOReturn newUserClient(task_t, void *, UInt32, IOUserClient **) = 0;
};
''')
    (work / "IOKit/IOUserClient.h").write_text("#pragma once\n#include <IOKit/IOService.h>\n")

    (work / "test_state.h").write_text(r'''
#pragma once
#include <cstddef>
#include <cstdint>
struct DetailEvent {
    uint32_t selector;
    uint32_t scalarInCount;
    uint64_t scalarIn0;
    int32_t result;
};
extern bool g_enabled;
extern bool g_haveIdentity;
extern unsigned g_refused, g_opened, g_calls, g_detailCalls;
extern uint32_t g_lockState;
extern int g_perUserNotFoundMode;
extern int g_softScreenLockMode;
extern DetailEvent g_lastDetail;
''')

    (work / "callbacks_full.cpp").write_text(r'''
#include <cassert>
#include "test_state.h"
bool g_enabled = false;
bool g_haveIdentity = true;
unsigned g_refused = 0, g_opened = 0, g_calls = 0, g_detailCalls = 0;
uint32_t g_lockState = 0;
int g_perUserNotFoundMode = -1;
int g_softScreenLockMode = -1;
DetailEvent g_lastDetail = {};

extern "C" bool native_aks_state_enabled(void) { return g_enabled; }
extern "C" uint32_t native_aks_lock_state(void) { return g_lockState; }
extern "C" void native_keyevents_open_refused(void) { ++g_refused; }
extern "C" void native_aks_opened(void) { ++g_opened; }
extern "C" void native_aks_call(uint32_t, int32_t) { ++g_calls; }
extern "C" int native_aks_per_user_not_found(void) { return g_perUserNotFoundMode; }
extern "C" int native_aks_soft_screen_lock(void) { return g_softScreenLockMode; }
extern "C" void native_aks_call_detail(uint32_t sel, uint32_t inCount, uint64_t in0, int32_t rc) {
    ++g_detailCalls;
    g_lastDetail = {sel, inCount, in0, rc};
}
extern "C" size_t native_aks_device_id(uint8_t *out, size_t capacity) {
    assert(capacity >= 8);
    if (!g_haveIdentity) return 0;
    for (unsigned i = 0; i < 8; ++i) out[i] = (uint8_t)(i + 1);
    return 8;
}
''')

    (work / "callbacks_minimal.cpp").write_text(r'''
#include <cassert>
#include "test_state.h"
bool g_enabled = true;
bool g_haveIdentity = true;
unsigned g_refused = 0, g_opened = 0, g_calls = 0, g_detailCalls = 0;
uint32_t g_lockState = 3;
int g_perUserNotFoundMode = -1;
DetailEvent g_lastDetail = {};

extern "C" bool native_aks_state_enabled(void) { return g_enabled; }
extern "C" uint32_t native_aks_lock_state(void) { return g_lockState; }
extern "C" void native_keyevents_open_refused(void) { ++g_refused; }
extern "C" void native_aks_opened(void) { ++g_opened; }
extern "C" void native_aks_call(uint32_t, int32_t) { ++g_calls; }
extern "C" size_t native_aks_device_id(uint8_t *out, size_t capacity) {
    assert(capacity >= 8);
    for (unsigned i = 0; i < 8; ++i) out[i] = (uint8_t)(i + 1);
    return 8;
}
''')

    (work / "test_full.cpp").write_text((r'''
#include <cassert>
#include <climits>
#include <cstring>
#include <initializer_list>
#include <map>
#include <string>
#include "test_state.h"

static std::string hex(const uint8_t *p, size_t n) {
    static const char digits[] = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) { s += digits[p[i] >> 4]; s += digits[p[i] & 15]; }
    return s;
}
#include "NativeKeyStoreEvents.cpp"

// The decoder libaks uses (_der_dict_iterate/_der_get_number): SET { SEQUENCE { UTF8String key, INTEGER|OCTET } ... }.
static bool decode_any(const uint8_t *p, size_t n, std::map<std::string, int64_t> &ints,
                       std::map<std::string, std::string> *octets = nullptr) {
    size_t i = 0;
    auto len = [&](size_t &l) { if (i >= n) return false; uint8_t b = p[i++]; if (b < 0x80) { l = b; return true; }
        if (b != 0x81 || i >= n) return false; l = p[i++]; return true; };
    if (n < 2 || p[i++] != 0x31) return false;
    size_t total; if (!len(total) || i + total != n) return false;
    while (i < n) {
        if (p[i++] != 0x30) return false;
        size_t sl; if (!len(sl) || i + sl > n) return false;
        size_t end = i + sl;
        if (p[i++] != 0x0c) return false;
        size_t kl; if (!len(kl) || i + kl > end) return false;
        std::string key((const char *)p + i, kl); i += kl;
        if (i >= end) return false;
        uint8_t tag = p[i++];
        size_t vl; if (!len(vl) || i + vl != end) return false;
        if (tag == 0x02) {
            if (vl == 0 || vl > 8) return false;
            int64_t v = (int8_t)p[i]; for (size_t k = 1; k < vl; ++k) v = (v << 8) | p[i + k];
            ints[key] = v;
        } else if (tag == 0x04 && octets) {
            (*octets)[key] = hex(p + i, vl);
        } else {
            return false;
        }
        i = end;
    }
    return true;
}
static bool decode(const uint8_t *p, size_t n, std::map<std::string, int64_t> &out) {
    return decode_any(p, n, out, nullptr);
}

int main() {
    auto *device = static_cast<AppleKeyStore *>(native_keyevents_allocate());
    IOService *base = device;
    assert(base->start(nullptr) && device->publications == 1);
    struct Probe : IOUserClient { IOReturn externalMethod(uint32_t, IOExternalMethodArguments *, IOExternalMethodDispatch *, OSObject *, void *) override { return 0; } };
    Probe sentinel;
    // Closed boundary (default): every open is refused and clears the output.
    for (UInt32 type : {0u, 1u, 7u, 0xffffffffu}) {
        IOUserClient *out = &sentinel;
        assert(base->newUserClient(nullptr, nullptr, type, nullptr, &out) == kIOReturnNotReady && !out);
        out = &sentinel;
        assert(base->newUserClient(nullptr, nullptr, type, &out) == kIOReturnNotReady && !out);
        assert(base->newUserClient(nullptr, nullptr, type, nullptr, nullptr) == kIOReturnNotReady);
    }
    assert(g_refused == 12 && !g_opened);
    // State mode: the client opens and answers only the state queries.
    g_enabled = true;
    IOUserClient *client = nullptr;
    assert(base->newUserClient(nullptr, nullptr, 0, nullptr, &client) == kIOReturnSuccess && client && client->started);
    assert(g_opened == 1);
    uint64_t in[1] = {0}, outScalar[1] = {0};
    IOExternalMethodArguments a{in, 1, outScalar, 1, nullptr, 0};
    assert(client->externalMethod(7, &a) == kIOReturnSuccess && outScalar[0] == 4);
    a.scalarInputCount = 2; assert(client->externalMethod(7, &a) == kIOReturnBadArgument);
    // get_system hands out the system bag handle 0; handshake and bookkeeping selectors succeed without outputs.
    outScalar[0] = 99; IOExternalMethodArguments sys{in, 0, outScalar, 1, nullptr, 0};
    assert(client->externalMethod(14, &sys) == kIOReturnSuccess && outScalar[0] == 0 && sys.scalarOutputCount == 1);
    IOExternalMethodArguments nosys{in, 0, nullptr, 0, nullptr, 0};
    assert(client->externalMethod(14, &nosys) == kIOReturnBadArgument);
    for (uint32_t sel : {0u, 4u, 5u, 9u, 12u, 13u, 26u, 27u, 55u, 101u, 102u}) {
        IOExternalMethodArguments h{nullptr, 0, nullptr, 0, nullptr, 0};
        assert(client->externalMethod(sel, &h) == kIOReturnSuccess);
    }
    uint8_t buffer[0x1000];
    for (uint32_t want : {0u, 3u}) {
        g_lockState = want;
        for (uint32_t sel : {17u, 35u}) {
            // Device/system handles (-6 systemKeychain, -3..1; both 64-bit sign-extended and 32-bit zero-extended for -6) answer with the DER device state.
            for (uint64_t devBagIn : {
                     static_cast<uint64_t>(static_cast<int64_t>(-6)),
                     static_cast<uint64_t>(static_cast<uint32_t>(-6)),
                     static_cast<uint64_t>(static_cast<int64_t>(-3)),
                     static_cast<uint64_t>(static_cast<int64_t>(-2)),
                     static_cast<uint64_t>(static_cast<int64_t>(-1)),
                     static_cast<uint64_t>(static_cast<int64_t>(0)),
                     static_cast<uint64_t>(static_cast<int64_t>(1))}) {
                uint64_t bagIn[1] = {devBagIn};
                IOExternalMethodArguments s{bagIn, 1, nullptr, 0, buffer, sizeof buffer};
                assert(client->externalMethod(sel, &s) == kIOReturnSuccess && s.structureOutputSize > 20 && s.structureOutputSize < 200);
                std::map<std::string, int64_t> state;
                assert(decode(buffer, s.structureOutputSize, state));
                assert(state.size() == 10 && state["sls"] == want && state["ss"] == 4 && state["bh"] == 0 && state.count("sgpe") && state.count("srcd"));
                assert(g_lastDetail.selector == sel && g_lastDetail.scalarInCount == 1 &&
                       g_lastDetail.scalarIn0 == bagIn[0] && g_lastDetail.result == kIOReturnSuccess);
            }
            // Per-user/non-existent bag handles (< -3 except -6, both 64-bit sign-extended and 32-bit zero-extended) return kIOReturnNotFound on macOS.
            for (uint64_t userBag : {
                     static_cast<uint64_t>(static_cast<int64_t>(-4)),
                     static_cast<uint64_t>(static_cast<int64_t>(-5)),
                     static_cast<uint64_t>(static_cast<int64_t>(-7)),
                     static_cast<uint64_t>(static_cast<int64_t>(-501)),
                     static_cast<uint64_t>(static_cast<uint32_t>(-501)),
                     static_cast<uint64_t>(static_cast<int64_t>(INT32_MIN)),
                     static_cast<uint64_t>(static_cast<uint32_t>(INT32_MIN))}) {
                uint64_t bagIn[1] = {userBag};
                memset(buffer, 0xa5, 32);
                IOExternalMethodArguments u{bagIn, 1, nullptr, 0, buffer, sizeof buffer};
                assert(client->externalMethod(sel, &u) == (IOReturn)0xe00002f0);
                assert(buffer[0] == 0xa5);
                assert(g_lastDetail.selector == sel && g_lastDetail.scalarInCount == 1 &&
                       g_lastDetail.scalarIn0 == userBag && g_lastDetail.result == (int32_t)0xe00002f0);
            }
            // Runtime board override (aks-user-notfound=0) restores legacy device-state answers for -501.
            g_perUserNotFoundMode = 0;
            {
                uint64_t bagIn[1] = {static_cast<uint64_t>(static_cast<int64_t>(-501))};
                IOExternalMethodArguments u{bagIn, 1, nullptr, 0, buffer, sizeof buffer};
                assert(client->externalMethod(sel, &u) == kIOReturnSuccess);
                std::map<std::string, int64_t> state;
                assert(decode(buffer, u.structureOutputSize, state) && state["sls"] == want);
            }
            g_perUserNotFoundMode = -1;

            // Null scalarInput pointer when scalarInputCount == 1 is rejected as BadArgument without dereferencing.
            IOExternalMethodArguments nullIn{nullptr, 1, nullptr, 0, buffer, sizeof buffer};
            assert(client->externalMethod(sel, &nullIn) == kIOReturnBadArgument);
            assert(g_lastDetail.selector == sel && g_lastDetail.scalarInCount == 0 &&
                   g_lastDetail.scalarIn0 == 0 && g_lastDetail.result == kIOReturnBadArgument);

            // Large outputs come through an unprepared IOGeneralMemoryDescriptor that must be prepared/completed.
            IOMemoryDescriptor descriptor;
            IOExternalMethodArguments d{in, 1, nullptr, 0, nullptr, 0, &descriptor, 0};
            assert(client->externalMethod(sel, &d) == kIOReturnSuccess);
            assert(descriptor.prepares == 1 && descriptor.completes == 1 && descriptor.wireCount == 0);
            std::map<std::string, int64_t> viaDescriptor;
            assert(decode(descriptor.bytes, d.structureOutputDescriptorSize, viaDescriptor) && viaDescriptor["sls"] == want);
            IOMemoryDescriptor tiny; tiny.length = 10;
            IOExternalMethodArguments td{in, 1, nullptr, 0, nullptr, 0, &tiny, 0};
            assert(client->externalMethod(sel, &td) == kIOReturnNoSpace);
            assert(tiny.prepares == 0 && tiny.completes == 0 && tiny.wireCount == 0);
            IOExternalMethodArguments none{nullptr, 0, nullptr, 0, buffer, sizeof buffer};
            assert(client->externalMethod(sel, &none) == kIOReturnSuccess);
            IOExternalMethodArguments small{in, 1, nullptr, 0, buffer, 10};
            assert(client->externalMethod(sel, &small) == kIOReturnNoSpace);
            IOExternalMethodArguments bad{in, 1, outScalar, 1, buffer, sizeof buffer};
            assert(client->externalMethod(sel, &bad) == kIOReturnBadArgument);
            // Device handle (-3) returns device state; per-user session handles (< -3, e.g. -501) do not exist.
            uint64_t devBag[1] = {(uint64_t)(uint32_t)-3}, userBag[1] = {(uint64_t)(uint32_t)-501};
            IOExternalMethodArguments devReq{devBag, 1, nullptr, 0, buffer, sizeof buffer};
            assert(client->externalMethod(sel, &devReq) == kIOReturnSuccess);
            IOExternalMethodArguments userReq{userBag, 1, nullptr, 0, buffer, sizeof buffer};
            assert(client->externalMethod(sel, &userReq) == (IOReturn)0xe00002f0);
        }
    }
    // Soft screen-lock (selectors 8, 32, 9) on macOS: unlocked at boot -> sel 8/32 latches lock on device handle
    // -> null-passcode sel 9 returns kIOReturnNotPermitted (0xe00002e2) -> non-empty passcode sel 9 clears latch.
    {
        uint64_t devBag[1] = {static_cast<uint64_t>(static_cast<int64_t>(-3))};
        uint64_t userBag[1] = {static_cast<uint64_t>(static_cast<int64_t>(-501))};
        uint64_t nullUnlock[4] = {static_cast<uint64_t>(static_cast<int64_t>(-3)), 0, 0, 0};
        uint64_t pwdUnlock[4] = {static_cast<uint64_t>(static_cast<int64_t>(-3)), 0x1000, 8, 0};
        IOExternalMethodArguments nu{nullUnlock, 4, nullptr, 0, nullptr, 0};
        assert(client->externalMethod(9, &nu) == kIOReturnSuccess);
        for (uint32_t lockSel : {8u, 32u}) {
            IOExternalMethodArguments badLock{devBag, 1, outScalar, 1, nullptr, 0};
            assert(client->externalMethod(lockSel, &badLock) == kIOReturnBadArgument);
            IOExternalMethodArguments nullLock{nullptr, 1, nullptr, 0, nullptr, 0};
            assert(client->externalMethod(lockSel, &nullLock) == kIOReturnBadArgument);
            IOExternalMethodArguments userLock{userBag, 1, nullptr, 0, nullptr, 0};
            assert(client->externalMethod(lockSel, &userLock) == (IOReturn)0xe00002f0);
            IOExternalMethodArguments devLock{devBag, 1, nullptr, 0, nullptr, 0};
            assert(client->externalMethod(lockSel, &devLock) == kIOReturnSuccess);
            assert(client->externalMethod(9, &nu) == (IOReturn)0xe00002e2);
            // Device state & lock-state queries remain unlocked while soft screen-lock is latched.
            outScalar[0] = 0;
            IOExternalMethodArguments ls{devBag, 1, outScalar, 1, nullptr, 0};
            assert(client->externalMethod(7, &ls) == kIOReturnSuccess && outScalar[0] == 4);
            IOExternalMethodArguments ds{devBag, 1, nullptr, 0, buffer, sizeof buffer};
            assert(client->externalMethod(17, &ds) == kIOReturnSuccess);
            // Non-empty passcode clears latch and succeeds.
            IOExternalMethodArguments pu{pwdUnlock, 4, nullptr, 0, nullptr, 0};
            assert(client->externalMethod(9, &pu) == kIOReturnSuccess);
            assert(client->externalMethod(9, &nu) == kIOReturnSuccess);
        }
        // Structure-input passcode also clears latch.
        IOExternalMethodArguments devLock{devBag, 1, nullptr, 0, nullptr, 0};
        assert(client->externalMethod(8, &devLock) == kIOReturnSuccess);
        assert(client->externalMethod(9, &nu) == (IOReturn)0xe00002e2);
        const uint8_t pw[4] = {'p', 'a', 's', 's'};
        IOExternalMethodArguments spu{devBag, 1, nullptr, 0, nullptr, 0, nullptr, 0, pw, sizeof pw};
        assert(client->externalMethod(9, &spu) == kIOReturnSuccess);
        assert(client->externalMethod(9, &nu) == kIOReturnSuccess);
        // Runtime override (aks-screen-lock=0) restores legacy unsupported 8/32 and permissive 9.
        assert(client->externalMethod(8, &devLock) == kIOReturnSuccess);
        g_softScreenLockMode = 0;
        assert(client->externalMethod(8, &devLock) == (IOReturn)0xe00002c7);
        assert(client->externalMethod(32, &devLock) == (IOReturn)0xe00002c7);
        assert(client->externalMethod(9, &nu) == kIOReturnSuccess);
        g_softScreenLockMode = -1;
        // Clear latch left from prior lock before continuing.
        IOExternalMethodArguments pu{pwdUnlock, 4, nullptr, 0, nullptr, 0};
        assert(client->externalMethod(9, &pu) == kIOReturnSuccess);
    }
    // Everything else is unsupported (including 42 verify_session, 87/93 persona, 105 volume bag); missing args is an error.
    for (uint32_t sel : {1u, 2u, 3u, 6u, 15u, 16u, 18u, 36u, 42u, 43u, 73u, 87u, 93u, 105u, 1000u}) {
        IOExternalMethodArguments x{in, 1, outScalar, 1, buffer, sizeof buffer};
        assert(client->externalMethod(sel, &x) == (IOReturn)0xe00002c7);
    }
    assert(client->externalMethod(7, nullptr) == (IOReturn)0xe00002bc);
    // Without an identity no key is derived, and wrapping reports the plain AKS error (must run before first key/uuid derivation).
    {
        g_haveIdentity = false;
        uint64_t wrapIn[2] = {0, 7}, wrapOut[1] = {0};
        uint8_t key[40], blob[64];
        for (unsigned i = 0; i < sizeof key; ++i) key[i] = (uint8_t)i;
        IOExternalMethodArguments w{wrapIn, 2, wrapOut, 1, blob, sizeof blob, nullptr, 0, key, sizeof key};
        assert(client->externalMethod(10, &w) == (IOReturn)0xe00002bc);
        // aks_get_configuration (selector 31) still answers integer config (including gp=0) even without identity.
        {
            uint64_t devBag[1] = {static_cast<uint64_t>(static_cast<int64_t>(-3))};
            IOExternalMethodArguments cfg{devBag, 1, nullptr, 0, buffer, sizeof buffer};
            assert(client->externalMethod(31, &cfg) == kIOReturnSuccess && cfg.structureOutputSize == 73);
            std::map<std::string, int64_t> ints;
            std::map<std::string, std::string> octs;
            assert(decode_any(buffer, cfg.structureOutputSize, ints, &octs));
            assert(ints.size() == 7 && octs.empty());
            assert(ints["gp"] == 0 && ints["cpg"] == 0 && ints["etp"] == 172800 && ints["epp"] == 604800 &&
                   ints["mua"] == 10 && ints["cf"] == 1 && ints["bd"] == 5);
        }
        g_haveIdentity = true;
        // The blob matches the independently computed format and the class comes back unchanged.
        w = IOExternalMethodArguments{wrapIn, 2, wrapOut, 1, blob, sizeof blob, nullptr, 0, key, sizeof key};
        assert(client->externalMethod(10, &w) == kIOReturnSuccess && w.structureOutputSize == 48 && wrapOut[0] == 7);
        assert(hex(blob, 48) == EXPECTED_BLOB);
        uint8_t opened_key[64] = {};
        IOExternalMethodArguments u{wrapIn, 2, nullptr, 0, opened_key, sizeof opened_key, nullptr, 0, blob, 48};
        assert(client->externalMethod(11, &u) == kIOReturnSuccess && u.structureOutputSize == 40 && !memcmp(opened_key, key, 40));
        // A different stored class opens the same key; the class is not part of the blob.
        uint64_t otherClass[2] = {0, 11};
        IOExternalMethodArguments v{otherClass, 2, nullptr, 0, opened_key, sizeof opened_key, nullptr, 0, blob, 48};
        assert(client->externalMethod(11, &v) == kIOReturnSuccess);
        // Every changed byte is refused, in the tag and in the ciphertext.
        for (unsigned at : {0u, 7u, 8u, 47u}) {
            blob[at] ^= 1;
            IOExternalMethodArguments bad{wrapIn, 2, nullptr, 0, opened_key, sizeof opened_key, nullptr, 0, blob, 48};
            assert(client->externalMethod(11, &bad) == (IOReturn)0xe00002bc);
            blob[at] ^= 1;
        }
        // Sizes and layouts: 1 and 256 bytes round trip, the rest is refused before any output.
        static uint8_t big[257], wrapped[300], back[300];
        for (size_t n : {size_t(1), size_t(33), size_t(256)}) {
            for (size_t i = 0; i < n; ++i) big[i] = (uint8_t)(i * 3);
            IOExternalMethodArguments r{wrapIn, 2, wrapOut, 1, wrapped, sizeof wrapped, nullptr, 0, big, (uint32_t)n};
            assert(client->externalMethod(10, &r) == kIOReturnSuccess && r.structureOutputSize == n + 8);
            IOExternalMethodArguments q{wrapIn, 2, nullptr, 0, back, sizeof back, nullptr, 0, wrapped, r.structureOutputSize};
            assert(client->externalMethod(11, &q) == kIOReturnSuccess && q.structureOutputSize == n && !memcmp(back, big, n));
        }
        IOExternalMethodArguments tooBig{wrapIn, 2, wrapOut, 1, wrapped, sizeof wrapped, nullptr, 0, big, 257};
        assert(client->externalMethod(10, &tooBig) == kIOReturnBadArgument);
        IOExternalMethodArguments empty{wrapIn, 2, wrapOut, 1, wrapped, sizeof wrapped, nullptr, 0, big, 0};
        assert(client->externalMethod(10, &empty) == kIOReturnBadArgument);
        IOExternalMethodArguments noScalar{wrapIn, 1, wrapOut, 1, wrapped, sizeof wrapped, nullptr, 0, big, 32};
        assert(client->externalMethod(10, &noScalar) == kIOReturnBadArgument);
        IOExternalMethodArguments shortOut{wrapIn, 2, wrapOut, 1, wrapped, 39, nullptr, 0, big, 32};
        assert(client->externalMethod(10, &shortOut) == kIOReturnNoSpace);
        IOExternalMethodArguments shortBlob{wrapIn, 2, nullptr, 0, back, sizeof back, nullptr, 0, wrapped, 8};
        assert(client->externalMethod(11, &shortBlob) == kIOReturnBadArgument);
        // The bag identifier is stable and the bookkeeping selectors succeed.
        uint8_t uuid[16];
        uint64_t bag[1] = {0};
        IOExternalMethodArguments id{bag, 1, nullptr, 0, uuid, sizeof uuid};
        assert(client->externalMethod(23, &id) == kIOReturnSuccess && id.structureOutputSize == 16 && hex(uuid, 16) == EXPECTED_UUID);
        uint64_t generation[1] = {9};
        IOExternalMethodArguments gen{wrapIn, 2, generation, 1, nullptr, 0};
        assert(client->externalMethod(40, &gen) == kIOReturnSuccess && generation[0] == 0);
        IOExternalMethodArguments flow{bag, 1, nullptr, 0, nullptr, 0};
        assert(client->externalMethod(160, &flow) == kIOReturnSuccess);
        // Pin -501 behavior on other supported selectors (7, 10/11, 12, 23, 40) so cross-selector semantics stay explicit.
        uint64_t user501[2] = {static_cast<uint64_t>(static_cast<int64_t>(-501)), 7};
        outScalar[0] = 0;
        IOExternalMethodArguments lock501{user501, 1, outScalar, 1, nullptr, 0};
        assert(client->externalMethod(7, &lock501) == kIOReturnSuccess && outScalar[0] == 4);
        IOExternalMethodArguments unlock501{user501, 1, nullptr, 0, nullptr, 0};
        assert(client->externalMethod(12, &unlock501) == kIOReturnSuccess);
        uint8_t uuid501[16] = {};
        IOExternalMethodArguments bag501{user501, 1, nullptr, 0, uuid501, sizeof uuid501};
        assert(client->externalMethod(23, &bag501) == kIOReturnSuccess && hex(uuid501, 16) == EXPECTED_UUID);
        uint64_t genOut[1] = {77};
        IOExternalMethodArguments gen501{user501, 2, genOut, 1, nullptr, 0};
        assert(client->externalMethod(40, &gen501) == kIOReturnSuccess && genOut[0] == 0);
        IOExternalMethodArguments wrap501{user501, 2, wrapOut, 1, blob, sizeof blob, nullptr, 0, key, sizeof key};
        assert(client->externalMethod(10, &wrap501) == kIOReturnSuccess && hex(blob, 48) == EXPECTED_BLOB);
        // aks_get_configuration (selector 31) with identity: exact 127-byte macOS DER SET (7 ints + guuid + uuuid).
        {
            uint64_t devBag[1] = {static_cast<uint64_t>(static_cast<int64_t>(-3))};
            IOExternalMethodArguments cfg{devBag, 1, nullptr, 0, buffer, sizeof buffer};
            assert(client->externalMethod(31, &cfg) == kIOReturnSuccess && cfg.structureOutputSize == 127);
            std::map<std::string, int64_t> ints;
            std::map<std::string, std::string> octs;
            assert(decode_any(buffer, cfg.structureOutputSize, ints, &octs));
            assert(ints.size() == 7 && octs.size() == 2);
            assert(ints["gp"] == 0 && ints["cpg"] == 0 && ints["etp"] == 172800 && ints["epp"] == 604800 &&
                   ints["mua"] == 10 && ints["cf"] == 1 && ints["bd"] == 5);
            assert(octs["guuid"] == EXPECTED_GUUID && octs["uuuid"] == EXPECTED_UUID);
            // Large output descriptor path (libaks passes 0x8000-byte outBuf -> unprepared IOKit IOMemoryDescriptor).
            IOMemoryDescriptor desc;
            IOExternalMethodArguments cfgD{devBag, 1, nullptr, 0, nullptr, 0, &desc, 0};
            assert(client->externalMethod(31, &cfgD) == kIOReturnSuccess && cfgD.structureOutputDescriptorSize == 127);
            assert(desc.prepares == 1 && desc.completes == 1 && desc.wireCount == 0);
            // Descriptor prepare() failure and short writeBytes() must fail cleanly without leaking a wire.
            IOMemoryDescriptor prepFail; prepFail.prepareResult = kIOReturnVMError;
            IOExternalMethodArguments cfgPF{devBag, 1, nullptr, 0, nullptr, 0, &prepFail, 0};
            assert(client->externalMethod(31, &cfgPF) == kIOReturnVMError);
            assert(prepFail.prepares == 0 && prepFail.completes == 0 && prepFail.wireCount == 0);
            IOMemoryDescriptor shortWr; shortWr.maxWrite = 16;
            IOExternalMethodArguments cfgSW{devBag, 1, nullptr, 0, nullptr, 0, &shortWr, 0};
            assert(client->externalMethod(31, &cfgSW) == kIOReturnVMError);
            assert(shortWr.prepares == 1 && shortWr.completes == 1 && shortWr.wireCount == 0);
            // Per-user bag returns kIOReturnNotFound on macOS; bad args / small buffer rejected cleanly.
            IOExternalMethodArguments cfg501{user501, 1, nullptr, 0, buffer, sizeof buffer};
            assert(client->externalMethod(31, &cfg501) == (IOReturn)0xe00002f0);
            IOExternalMethodArguments cfgNull{nullptr, 1, nullptr, 0, buffer, sizeof buffer};
            assert(client->externalMethod(31, &cfgNull) == kIOReturnBadArgument);
            IOExternalMethodArguments cfgBadOut{devBag, 1, outScalar, 1, buffer, sizeof buffer};
            assert(client->externalMethod(31, &cfgBadOut) == kIOReturnBadArgument);
            IOExternalMethodArguments cfgSmall{devBag, 1, nullptr, 0, buffer, 32};
            assert(client->externalMethod(31, &cfgSmall) == kIOReturnNoSpace);
        }
    }
    assert(client->clientClose() == kIOReturnSuccess && static_cast<IOUserClient *>(client)->terminated);
    assert(g_calls > 10 && g_detailCalls == g_calls);
    client->release();
    delete device;
    AppleKeyStore failed;
    failed.baseOK = false;
    assert(!failed.start(nullptr) && !failed.publications && !failed.properties);
    for (unsigned which : {1u, 2u}) {
        AppleKeyStore propertyFailure;
        propertyFailure.failProperty = which;
        assert(!propertyFailure.start(nullptr));
        assert(!propertyFailure.publications && propertyFailure.stops == 1);
    }
}
''').replace('EXPECTED_BLOB', '"' + expected_blob + '"').replace('EXPECTED_UUID', '"' + expected_uuid + '"').replace('EXPECTED_GUUID', '"' + expected_guuid + '"'))

    # Minimal-callback check: verifies weak_import absence on both macOS (default NotFound) and iPadOS (default Success).
    (work / "test_minimal.cpp").write_text(r'''
#include <cassert>
#include <initializer_list>
#include "test_state.h"
#include "NativeKeyStoreEvents.cpp"

int main() {
    auto *device = static_cast<AppleKeyStore *>(native_keyevents_allocate());
    assert(device->start(nullptr));
    IOUserClient *client = nullptr;
    assert(device->newUserClient(nullptr, nullptr, 0, nullptr, &client) == kIOReturnSuccess && client);
    uint8_t buffer[256];
    uint64_t devBag[1] = {static_cast<uint64_t>(static_cast<int64_t>(-3))};
    uint64_t sysKeychainBag[1] = {static_cast<uint64_t>(static_cast<int64_t>(-6))};
    uint64_t userBag[1] = {static_cast<uint64_t>(static_cast<int64_t>(-501))};
    for (uint32_t sel : {17u, 31u, 35u}) {
        IOExternalMethodArguments d{devBag, 1, nullptr, 0, buffer, sizeof buffer};
        assert(client->externalMethod(sel, &d) == kIOReturnSuccess);
        IOExternalMethodArguments sk{sysKeychainBag, 1, nullptr, 0, buffer, sizeof buffer};
        assert(client->externalMethod(sel, &sk) == kIOReturnSuccess);
        IOExternalMethodArguments u{userBag, 1, nullptr, 0, buffer, sizeof buffer};
#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
        assert(client->externalMethod(sel, &u) == (IOReturn)0xe00002f0);
#else
        assert(client->externalMethod(sel, &u) == kIOReturnSuccess);
#endif
    }
    uint64_t nullUnlock[4] = {static_cast<uint64_t>(static_cast<int64_t>(-3)), 0, 0, 0};
    IOExternalMethodArguments devLock{devBag, 1, nullptr, 0, nullptr, 0};
    IOExternalMethodArguments nu{nullUnlock, 4, nullptr, 0, nullptr, 0};
#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
    assert(client->externalMethod(8, &devLock) == kIOReturnSuccess);
    assert(client->externalMethod(9, &nu) == (IOReturn)0xe00002e2);
#else
    assert(client->externalMethod(8, &devLock) == (IOReturn)0xe00002c7);
    assert(client->externalMethod(9, &nu) == kIOReturnSuccess);
#endif
    assert(g_calls == 11 && g_detailCalls == 0);
    assert(client->clientClose() == kIOReturnSuccess);
    client->release();
    delete device;
}
''')

    common_flags = ["c++", "-std=c++17", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=address,undefined", "-I", str(work), "-I", str(root)]
    subprocess.run([*common_flags, "-DXNU_TARGET_OS_OSX=1",
                    str(work / "test_full.cpp"), str(work / "callbacks_full.cpp"),
                    "-o", str(work / "test_full")], check=True)
    subprocess.run([str(work / "test_full")], check=True)

    weak_flags = ["-Wl,-U,_native_aks_per_user_not_found", "-Wl,-U,_native_aks_soft_screen_lock",
                  "-Wl,-U,_native_aks_call_detail"]
    for osx in (1, 0):
        out_bin = work / f"test_minimal_{osx}"
        subprocess.run([*common_flags, f"-DXNU_TARGET_OS_OSX={osx}", *weak_flags,
                        str(work / "test_minimal.cpp"), str(work / "callbacks_minimal.cpp"),
                        "-o", str(out_bin)], check=True)
        subprocess.run([str(out_bin)], check=True)

print("PASS: closed boundary by default; state mode answers state and bookkeeping, gates per-user NotFound to macOS, wraps and unwraps keys, and rejects every other selector")

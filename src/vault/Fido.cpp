// FIDO2 on the YubiKeys (M15 CP4, s020). See include/vault/Fido.hpp.
// libfido2's types are opaque pointers, so no header is needed: the few
// entry points are declared here and found with dlsym.
#include "vault/Fido.hpp"
#include "vault/Error.hpp"

#include <dlfcn.h>

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <type_traits>

namespace samson::vault::fido {

namespace {
// libfido2's numbers (fido/err.h) -- stable ABI.
constexpr int kOk = 0x00;
constexpr int kNoCredentials = 0x2e;
constexpr int kPinInvalid = 0x31;
constexpr int kPinBlocked = 0x32;
constexpr int kPinAuthBlocked = 0x34;
constexpr int kPinNotSet = 0x35;
constexpr int kPinRequired = 0x36;
constexpr int kPinPolicy = 0x37;
constexpr int kTimeout = 0x3a;
constexpr int kUnsupported = 0x2b;
constexpr int kInvalidCommand = 0x01;
constexpr std::size_t kMaxDevices = 16;
}  // namespace

std::string default_library() {
    if (const char* e = std::getenv("SAMSON_FIDO2"); e && *e) return e;
    for (const char* p : {"/usr/lib64/libfido2.so.1", "/usr/lib/aarch64-linux-gnu/libfido2.so.1",
                          "/usr/lib/x86_64-linux-gnu/libfido2.so.1", "/usr/local/lib/libfido2.so.1",
                          "/usr/local/lib64/libfido2.so.1"}) {
        std::error_code ec;
        if (std::filesystem::exists(p, ec)) return p;
    }
    return "libfido2.so.1";
}

std::string words(int e) {
    switch (e) {
        case kOk: return "fine";
        case kPinInvalid: return "that FIDO2 PIN was not accepted";
        case kPinBlocked: return "the FIDO2 PIN is blocked (too many wrong tries) -- only a FIDO2 reset (which wipes its passkeys) frees it";
        case kPinAuthBlocked: return "three wrong FIDO2 PINs in a row -- unplug the YubiKey and plug it in again, then try once more";
        case kPinNotSet: return "this YubiKey has no FIDO2 PIN yet";
        case kPinRequired: return "the FIDO2 PIN is needed for that";
        case kPinPolicy: return "the YubiKey refused that PIN (4 to 63 characters; it may also refuse an easy one)";
        case kTimeout: return "the YubiKey waited for a touch that did not come";
        case kUnsupported:
        case kInvalidCommand: return "this YubiKey cannot do that (its firmware is too old for it)";
        case -1: return "could not talk to the YubiKey (sending)";
        case -2: return "could not talk to the YubiKey (receiving) -- was it unplugged?";
        default: return "the YubiKey said no (FIDO error " + std::to_string(e) + ")";
    }
}

struct Library::Impl {
    void* dl = nullptr;
    // opaque libfido2 types
    using dev_t = void;
    using info_t = void;
    using cbor_t = void;
    using meta_t = void;
    using rp_t = void;
    void (*init)(int) = nullptr;
    info_t* (*info_new)(std::size_t) = nullptr;
    void (*info_free)(info_t**, std::size_t) = nullptr;
    int (*manifest)(info_t*, std::size_t, std::size_t*) = nullptr;
    const info_t* (*info_ptr)(const info_t*, std::size_t) = nullptr;
    const char* (*info_path)(const info_t*) = nullptr;
    const char* (*info_product)(const info_t*) = nullptr;
    dev_t* (*dev_new)() = nullptr;
    void (*dev_free)(dev_t**) = nullptr;
    int (*dev_open)(dev_t*, const char*) = nullptr;
    int (*dev_close)(dev_t*) = nullptr;
    bool (*is_fido2)(const dev_t*) = nullptr;
    bool (*has_pin)(const dev_t*) = nullptr;
    std::uint8_t (*major)(const dev_t*) = nullptr;
    std::uint8_t (*minor)(const dev_t*) = nullptr;
    std::uint8_t (*build)(const dev_t*) = nullptr;
    int (*retry_count)(dev_t*, int*) = nullptr;
    cbor_t* (*cbor_new)() = nullptr;
    void (*cbor_free)(cbor_t**) = nullptr;
    int (*get_cbor)(dev_t*, cbor_t*) = nullptr;
    std::int64_t (*rk_remaining)(const cbor_t*) = nullptr;      // libfido2 1.13+; optional
    meta_t* (*meta_new)() = nullptr;
    void (*meta_free)(meta_t**) = nullptr;
    int (*get_meta)(dev_t*, meta_t*, const char*) = nullptr;
    std::uint64_t (*rk_existing)(const meta_t*) = nullptr;
    std::uint64_t (*rk_left)(const meta_t*) = nullptr;
    rp_t* (*rp_new)() = nullptr;
    void (*rp_free)(rp_t**) = nullptr;
    int (*get_rp)(dev_t*, rp_t*, const char*) = nullptr;
    std::size_t (*rp_count)(const rp_t*) = nullptr;
    const char* (*rp_id)(const rp_t*, std::size_t) = nullptr;
    const char* (*rp_name)(const rp_t*, std::size_t) = nullptr;
    int (*set_pin)(dev_t*, const char*, const char*) = nullptr;

    // One device, opened for the length of a call.
    struct Open {
        Impl* m;
        dev_t* d = nullptr;
        Open(Impl* impl, const std::string& path) : m(impl) {
            d = m->dev_new();
            if (!d) throw Error(Errc::Token, "fido: out of memory");
            if (const int r = m->dev_open(d, path.c_str()); r != kOk) {
                m->dev_free(&d);
                throw Error(Errc::Token, "the YubiKey could not be opened for FIDO2 (" + words(r) + ")");
            }
        }
        ~Open() { if (d) { m->dev_close(d); m->dev_free(&d); } }
        Open(const Open&) = delete;
        Open& operator=(const Open&) = delete;
    };

    [[noreturn]] void pin_error(dev_t* d, int r) {
        if (r == kPinInvalid) {
            int left = -1;
            retry_count(d, &left);
            throw Error(Errc::Pin, "that FIDO2 PIN was not accepted -- " +
                                       (left >= 0 ? std::to_string(left) + (left == 1 ? " try" : " tries") + " left" : std::string("tries left unknown")));
        }
        if (r == kPinBlocked || r == kPinAuthBlocked || r == kPinNotSet || r == kPinRequired) throw Error(Errc::Pin, words(r));
        throw Error(Errc::Token, words(r));
    }
};

std::shared_ptr<Library> Library::load(const std::string& path) {
    void* dl = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!dl) throw Error(Errc::Token, "libfido2 is not installed (" + path + ") -- on Fedora: sudo dnf install libfido2");
    std::shared_ptr<Library> lib(new Library());
    lib->m = std::make_unique<Impl>();
    auto& m = *lib->m;
    m.dl = dl;
    auto need = [&](auto& fn, const char* name) {
        fn = reinterpret_cast<std::remove_reference_t<decltype(fn)>>(dlsym(dl, name));
        if (!fn) throw Error(Errc::Token, std::string("libfido2 is too old: no ") + name);
    };
    need(m.init, "fido_init");
    need(m.info_new, "fido_dev_info_new");
    need(m.info_free, "fido_dev_info_free");
    need(m.manifest, "fido_dev_info_manifest");
    need(m.info_ptr, "fido_dev_info_ptr");
    need(m.info_path, "fido_dev_info_path");
    need(m.info_product, "fido_dev_info_product_string");
    need(m.dev_new, "fido_dev_new");
    need(m.dev_free, "fido_dev_free");
    need(m.dev_open, "fido_dev_open");
    need(m.dev_close, "fido_dev_close");
    need(m.is_fido2, "fido_dev_is_fido2");
    need(m.has_pin, "fido_dev_has_pin");
    need(m.major, "fido_dev_major");
    need(m.minor, "fido_dev_minor");
    need(m.build, "fido_dev_build");
    need(m.retry_count, "fido_dev_get_retry_count");
    need(m.cbor_new, "fido_cbor_info_new");
    need(m.cbor_free, "fido_cbor_info_free");
    need(m.get_cbor, "fido_dev_get_cbor_info");
    m.rk_remaining = reinterpret_cast<decltype(m.rk_remaining)>(dlsym(dl, "fido_cbor_info_rk_remaining"));
    need(m.meta_new, "fido_credman_metadata_new");
    need(m.meta_free, "fido_credman_metadata_free");
    need(m.get_meta, "fido_credman_get_dev_metadata");
    need(m.rk_existing, "fido_credman_rk_existing");
    need(m.rk_left, "fido_credman_rk_remaining");
    need(m.rp_new, "fido_credman_rp_new");
    need(m.rp_free, "fido_credman_rp_free");
    need(m.get_rp, "fido_credman_get_dev_rp");
    need(m.rp_count, "fido_credman_rp_count");
    need(m.rp_id, "fido_credman_rp_id");
    need(m.rp_name, "fido_credman_rp_name");
    need(m.set_pin, "fido_dev_set_pin");
    m.init(0);
    return lib;
}

Library::~Library() {
    if (m && m->dl) dlclose(m->dl);
}

std::vector<Device> Library::devices() {
    auto& i = *m;
    std::vector<Device> out;
    void* list = i.info_new(kMaxDevices);
    if (!list) return out;
    std::size_t n = 0;
    if (i.manifest(list, kMaxDevices, &n) != kOk) n = 0;
    for (std::size_t k = 0; k < n; ++k) {
        const void* di = i.info_ptr(list, k);
        Device d;
        d.path = i.info_path(di) ? i.info_path(di) : "";
        d.product = i.info_product(di) ? i.info_product(di) : "";
        try {
            Impl::Open o(&i, d.path);
            d.fido2 = i.is_fido2(o.d);
            d.firmware = std::to_string(i.major(o.d)) + "." + std::to_string(i.minor(o.d)) + "." + std::to_string(i.build(o.d));
            if (d.fido2) {
                d.pin_set = i.has_pin(o.d);
                if (d.pin_set) { int left = -1; if (i.retry_count(o.d, &left) == kOk) d.retries = left; }
                if (i.rk_remaining) {
                    void* ci = i.cbor_new();
                    if (ci && i.get_cbor(o.d, ci) == kOk) {
                        const std::int64_t r = i.rk_remaining(ci);
                        if (r >= 0) d.passkeys_free = r;
                    }
                    if (ci) i.cbor_free(&ci);
                }
            }
        } catch (const Error&) {
            d.firmware.clear();       // seen, not opened (busy?) -- listed all the same
        }
        out.push_back(std::move(d));
    }
    i.info_free(&list, kMaxDevices);
    return out;
}

Passkeys Library::passkeys(const std::string& path, const Secret& pin_in) {
    auto& i = *m;
    std::string pin(reinterpret_cast<const char*>(pin_in.data()), pin_in.size());
    auto wipe = [&] { std::memset(pin.data(), 0, pin.size()); };
    Passkeys out;
    try {
        Impl::Open o(&i, path);
        if (!i.is_fido2(o.d)) throw Error(Errc::Token, "this key is not a FIDO2 key -- it cannot hold passkeys");
        void* meta = i.meta_new();
        int r = i.get_meta(o.d, meta, pin.c_str());
        if (r == kOk) { out.used = i.rk_existing(meta); out.free = i.rk_left(meta); }
        i.meta_free(&meta);
        if (r != kOk) i.pin_error(o.d, r);
        if (out.used > 0) {
            void* rp = i.rp_new();
            r = i.get_rp(o.d, rp, pin.c_str());
            if (r == kOk)
                for (std::size_t k = 0; k < i.rp_count(rp); ++k) {
                    const char* id = i.rp_id(rp, k);
                    const char* nm = i.rp_name(rp, k);
                    out.sites.push_back({id ? id : "", nm ? nm : ""});
                }
            i.rp_free(&rp);
            if (r != kOk && r != kNoCredentials) i.pin_error(o.d, r);
        }
    } catch (...) {
        wipe();
        throw;
    }
    wipe();
    return out;
}

void Library::set_pin(const std::string& path, const Secret& pin_in) {
    auto& i = *m;
    if (pin_in.size() < 4 || pin_in.size() > 63) throw Error(Errc::Pin, "a FIDO2 PIN is 4 to 63 characters");
    std::string pin(reinterpret_cast<const char*>(pin_in.data()), pin_in.size());
    try {
        Impl::Open o(&i, path);
        if (!i.is_fido2(o.d)) throw Error(Errc::Token, "this key is not a FIDO2 key");
        if (i.has_pin(o.d)) throw Error(Errc::Pin, "this YubiKey has a FIDO2 PIN already -- Samson only sets a first one");
        if (const int r = i.set_pin(o.d, pin.c_str(), nullptr); r != kOk) i.pin_error(o.d, r);
    } catch (...) {
        std::memset(pin.data(), 0, pin.size());
        throw;
    }
    std::memset(pin.data(), 0, pin.size());
}

}  // namespace samson::vault::fido

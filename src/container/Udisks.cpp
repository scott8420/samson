// Containers, the udisks half: the system bus through GDBus (glib's gio, no
// GTK). udisks + polkit let the person at the desk attach a file as a loop
// disk, unlock it, format and mount it -- no root, no sudo.
//
// The sandbox has no udisks, so this half is proven only on Scott's Fedora
// (HANDOFF W-steps). Every udisks error is turned into a plain sentence.

#include "container/Container.hpp"

#include <gio/gio.h>
#include <gio/gunixfdlist.h>

#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <chrono>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <vector>
#include <thread>

namespace samson::container {

namespace fs = std::filesystem;
namespace v = samson::vault;

namespace {

constexpr const char* kBus     = "org.freedesktop.UDisks2";
constexpr const char* kRoot    = "/org/freedesktop/UDisks2";
constexpr const char* kManager = "/org/freedesktop/UDisks2/Manager";
constexpr const char* kIfMgr   = "org.freedesktop.UDisks2.Manager";
constexpr const char* kIfBlock = "org.freedesktop.UDisks2.Block";
constexpr const char* kIfLoop  = "org.freedesktop.UDisks2.Loop";
constexpr const char* kIfEnc   = "org.freedesktop.UDisks2.Encrypted";
constexpr const char* kIfFs    = "org.freedesktop.UDisks2.Filesystem";
constexpr int kTimeoutMs = 10 * 60 * 1000;                   // mkfs on a big container takes a while

// What udisks said, in words Scott can act on.
[[noreturn]] void raise(GError* e, const std::string& doing) {
    std::string remote;
    if (g_dbus_error_is_remote_error(e)) {
        gchar* r = g_dbus_error_get_remote_error(e);
        remote = r ? r : "";
        g_free(r);
        g_dbus_error_strip_remote_error(e);
    }
    std::string msg = e->message ? e->message : "unknown error";
    g_error_free(e);
    if (remote.find("DeviceBusy") != std::string::npos || msg.find("target is busy") != std::string::npos)
        throw Error(Error::Kind::Busy, doing + ": something still has files open in it -- close them (and any "
                                              "terminal sitting in it), then Lock again");
    if (remote.find("NotAuthorized") != std::string::npos)
        throw Error(Error::Kind::NotAuthorized, doing + ": the system did not allow it (polkit): " + msg);
    if (remote.find("ServiceUnknown") != std::string::npos)
        throw Error(Error::Kind::NoBus, "udisks is not running (sudo systemctl start udisks2)");
    throw Error(Error::Kind::Udisks, doing + ": " + msg);
}

struct Var {                                                  // owns a GVariant ref
    GVariant* v = nullptr;
    Var() = default;
    explicit Var(GVariant* x) : v(x) {}
    ~Var() { if (v) g_variant_unref(v); }
    Var(const Var&) = delete;
    Var& operator=(const Var&) = delete;
};

// SAMSON_NO_PROMPT=1 (diagnosis, s007): never allow a password window --
// whatever would ask fails instead, and the error names the step.
bool no_prompt() {
    const char* e = std::getenv("SAMSON_NO_PROMPT");
    return e && *e && *e != '0';
}
GVariant* quiet_opts();
GVariant* no_opts() { return no_prompt() ? quiet_opts() : g_variant_new("a{sv}", nullptr); }
// udisks decides about password prompts from THIS option, not from the D-Bus
// call flag (s007: cleanup still prompted "delete the loop device").
GVariant* quiet_opts() {
    GVariantBuilder b;
    g_variant_builder_init(&b, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&b, "{sv}", "auth.no_user_interaction", g_variant_new_boolean(TRUE));
    return g_variant_builder_end(&b);
}
GVariant* opts(bool ask) { return ask ? no_opts() : quiet_opts(); }

std::string bytestring(GVariant* ay) {                        // 'ay' with a trailing NUL
    gsize n = 0;
    const char* p = static_cast<const char*>(g_variant_get_fixed_array(ay, &n, 1));
    std::string s(p ? p : "", n);
    while (!s.empty() && s.back() == '\0') s.pop_back();
    return s;
}

// One snapshot of everything udisks knows: path -> interface -> props.
struct Props { std::map<std::string, GVariant*> p; };
struct Object { std::map<std::string, Props> ifs; };

struct Snapshot {
    // Every value the maps point at is held here (GVariant children are
    // made on demand, so each needs its own ref).
    std::vector<std::shared_ptr<GVariant>> keep;
    GVariant* hold(GVariant* x) { keep.emplace_back(x, g_variant_unref); return x; }
    std::map<std::string, Object> objs;
    GVariant* prop(const std::string& obj, const char* iface, const char* name) const {
        auto o = objs.find(obj);
        if (o == objs.end()) return nullptr;
        auto i = o->second.ifs.find(iface);
        if (i == o->second.ifs.end()) return nullptr;
        auto p = i->second.p.find(name);
        return p == i->second.p.end() ? nullptr : p->second;
    }
    bool has(const std::string& obj, const char* iface) const {
        auto o = objs.find(obj);
        return o != objs.end() && o->second.ifs.count(iface);
    }
};

}  // namespace

struct Udisks::Impl {
    GDBusConnection* bus = nullptr;

    GVariant* call(const std::string& obj, const char* iface, const char* method, GVariant* args,
                   const GVariantType* reply, const std::string& doing, GUnixFDList* fds = nullptr,
                   bool interactive = true) {
        GError* e = nullptr;
        // Cleanup after a failure is never interactive: a password prompt
        // there is confusing (s007: Scott got "delete the loop device").
        const GDBusCallFlags fl = interactive && !no_prompt() ? G_DBUS_CALL_FLAGS_ALLOW_INTERACTIVE_AUTHORIZATION
                                                              : G_DBUS_CALL_FLAGS_NONE;
        GVariant* r = fds
            ? g_dbus_connection_call_with_unix_fd_list_sync(bus, kBus, obj.c_str(), iface, method, args, reply,
                                                            fl, kTimeoutMs, fds, nullptr, nullptr, &e)
            : g_dbus_connection_call_sync(bus, kBus, obj.c_str(), iface, method, args, reply,
                                          fl, kTimeoutMs, nullptr, &e);
        if (!r) raise(e, doing);
        return r;
    }

    Snapshot snapshot() {
        Snapshot s;
        GVariant* raw = s.hold(call(kRoot, "org.freedesktop.DBus.ObjectManager", "GetManagedObjects", nullptr,
                       G_VARIANT_TYPE("(a{oa{sa{sv}}})"), "asking udisks for the disks"));
        GVariant* objs = s.hold(g_variant_get_child_value(raw, 0));
        GVariantIter oi;
        g_variant_iter_init(&oi, objs);
        const gchar* path;
        GVariant* ifaces;
        while (g_variant_iter_next(&oi, "{&o@a{sa{sv}}}", &path, &ifaces)) {
            Object& o = s.objs[path];
            GVariantIter ii;
            g_variant_iter_init(&ii, ifaces);
            const gchar* iname;
            GVariant* props;
            while (g_variant_iter_next(&ii, "{&s@a{sv}}", &iname, &props)) {
                Props& pp = o.ifs[iname];
                GVariantIter pi;
                g_variant_iter_init(&pi, props);
                const gchar* pname;
                GVariant* val;
                while (g_variant_iter_next(&pi, "{&sv}", &pname, &val))
                    pp.p[pname] = s.hold(val);
                s.hold(props);
            }
            s.hold(ifaces);
        }
        return s;
    }

    // /sys/block/loopN/loop/backing_file ends " (deleted)" when the file the
    // loop holds was deleted. Readable without root. No sysfs (the sandbox's
    // fake udisks): false.
    static bool backing_deleted(const std::string& obj) {
        const auto slash = obj.rfind('/');
        const std::string dev = obj.substr(slash == std::string::npos ? 0 : slash + 1);   // "loop1"
        std::ifstream in("/sys/block/" + dev + "/loop/backing_file");
        std::string line;
        if (!in || !std::getline(in, line)) return false;
        return line.size() >= 10 && line.compare(line.size() - 10, 10, " (deleted)") == 0;
    }

    State find(const fs::path& file) {
        State st;
        std::error_code ec;
        const fs::path want = fs::weakly_canonical(file, ec);
        Snapshot s = snapshot();
        for (const auto& [obj, o] : s.objs) {
            GVariant* bf = s.prop(obj, kIfLoop, "BackingFile");
            if (!bf) continue;
            const std::string b = bytestring(bf);
            if (b.empty()) continue;
            std::error_code e2;
            if (fs::weakly_canonical(b, e2) != want) continue;
            // Same NAME is not the same FILE (s007, Scott's Fedora): a loop
            // left over from a deleted Test.samson still reports that path,
            // and unlocking it with the new key fails "Incorrect passphrase".
            // The kernel marks such a backing file "(deleted)" in sysfs.
            if (backing_deleted(obj)) continue;
            st.attached = true;
            st.loop = obj;
            break;
        }
        if (!st.attached) return st;
        for (const auto& [obj, o] : s.objs) {
            GVariant* cb = s.prop(obj, kIfBlock, "CryptoBackingDevice");
            if (!cb || st.loop != g_variant_get_string(cb, nullptr)) continue;
            st.unlocked = true;
            st.cleartext = obj;
            if (GVariant* dev = s.prop(obj, kIfBlock, "PreferredDevice")) st.device = bytestring(dev);
            if (GVariant* mp = s.prop(obj, kIfFs, "MountPoints")) {
                GVariantIter it;
                g_variant_iter_init(&it, mp);
                GVariant* one;
                while (g_variant_iter_next(&it, "@ay", &one)) {
                    if (st.mount.empty()) st.mount = bytestring(one);
                    g_variant_unref(one);
                }
            }
            break;
        }
        return st;
    }

    // A new loop disk is probed (udev + blkid) AFTER LoopSetup returns; its
    // Encrypted interface appears a moment later. Wait for it (s007: Scott's
    // Fedora said "No such interface ...Encrypted" when we did not).
    void wait_encrypted(const std::string& loop, const std::string& name) {
        for (int i = 0; i < 100; ++i) {                       // up to 10 s
            Snapshot s = snapshot();
            if (s.has(loop, kIfEnc)) return;
            if (GVariant* t = s.prop(loop, kIfBlock, "IdType")) {
                const std::string type = g_variant_get_string(t, nullptr);
                if (!type.empty() && type != "crypto_LUKS")
                    throw Error(Error::Kind::NotContainer, name + " is not seen as LUKS by the system (it says " + type + ")");
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        // Log mode (s007, Scott's Fedora): say exactly what udisks DID report.
        Snapshot s = snapshot();
        std::string seen;
        auto it = s.objs.find(loop);
        if (it == s.objs.end()) seen = "the loop object is gone";
        else {
            for (const auto& [iface, props] : it->second.ifs) {
                const auto dot = iface.rfind('.');
                seen += (seen.empty() ? "" : ", ") + iface.substr(dot == std::string::npos ? 0 : dot + 1);
            }
            for (const char* k : {"IdType", "IdUsage", "IdVersion", "HintIgnore", "HintSystem"}) {
                GVariant* v = s.prop(loop, kIfBlock, k);
                if (!v) continue;
                gchar* t = g_variant_print(v, FALSE);
                seen += std::string("; ") + k + "=" + t;
                g_free(t);
            }
            if (GVariant* d = s.prop(loop, kIfBlock, "PreferredDevice")) seen += "; device=" + bytestring(d);
        }
        throw Error(Error::Kind::Udisks, "udisks did not recognise " + name + " as encrypted within 10 seconds [" +
                                             loop + ": " + seen + "]");
    }

    void detach_quietly(const std::string& loop) {
        try { Var x(call(loop, kIfLoop, "Delete", g_variant_new("(@a{sv})", quiet_opts()), nullptr, "detach", nullptr, false)); }
        catch (...) {}
    }

    // udisks fills in interfaces a moment after a call returns (uevents).
    // Wait briefly for the cleartext disk / the filesystem to appear.
    State settle(const fs::path& file, bool need_fs) {
        State st;
        for (int i = 0; i < 50; ++i) {
            st = find(file);
            if (st.unlocked && (!need_fs || snapshot().has(st.cleartext, kIfFs))) return st;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        return st;
    }
};

Udisks::Udisks() : m(new Impl) {
    GError* e = nullptr;
    m->bus = g_bus_get_sync(G_BUS_TYPE_SYSTEM, nullptr, &e);
    if (!m->bus) {
        std::string msg = e ? e->message : "unknown";
        if (e) g_error_free(e);
        delete m;
        throw Error(Error::Kind::NoBus, "cannot reach the system bus: " + msg);
    }
}

Udisks::~Udisks() {
    if (m->bus) g_object_unref(m->bus);
    delete m;
}

State Udisks::state(const fs::path& file) { return m->find(file); }

State Udisks::open(const fs::path& file, const v::Secret& key, bool mount) {
    State st = m->find(file);
    const std::string name = file.filename().string();
    if (!st.attached) {
        const int fd = ::open(file.c_str(), O_RDWR | O_CLOEXEC);
        if (fd < 0) throw Error(Error::Kind::Io, "open " + name + ": " + std::strerror(errno));
        GUnixFDList* fds = g_unix_fd_list_new();
        GError* e = nullptr;
        const int idx = g_unix_fd_list_append(fds, fd, &e);
        ::close(fd);                                          // the list holds its own dup
        if (idx < 0) { g_object_unref(fds); raise(e, "attaching " + name); }
        GVariant* r = nullptr;
        try {
            r = m->call(kManager, kIfMgr, "LoopSetup", g_variant_new("(h@a{sv})", idx, no_opts()),
                        G_VARIANT_TYPE("(o)"), "attaching " + name, fds);
        } catch (...) { g_object_unref(fds); throw; }
        g_object_unref(fds);
        const gchar* loop = nullptr;
        g_variant_get(r, "(&o)", &loop);
        st.loop = loop;
        st.attached = true;
        g_variant_unref(r);
        // No Loop.SetAutoclear (s007, proven on Scott's Fedora): on a loop
        // nothing holds open yet, setting autoclear detaches it AT ONCE --
        // BackingFile went empty and the LUKS probe never happened. lock()
        // detaches the loop itself instead, as udisksctl does.
    }
    if (!st.unlocked) {
        try { m->wait_encrypted(st.loop, name); }
        catch (...) { m->detach_quietly(st.loop); throw; }
        // The key goes as keyfile_contents (binary); the passphrase is unused.
        GVariantBuilder b;
        g_variant_builder_init(&b, G_VARIANT_TYPE("a{sv}"));
        if (no_prompt()) g_variant_builder_add(&b, "{sv}", "auth.no_user_interaction", g_variant_new_boolean(TRUE));
        g_variant_builder_add(&b, "{sv}", "keyfile_contents",
                              g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, key.data(), key.size(), 1));
        GVariant* r = nullptr;
        try {
            r = m->call(st.loop, kIfEnc, "Unlock", g_variant_new("(s@a{sv})", "", g_variant_builder_end(&b)),
                        G_VARIANT_TYPE("(o)"), "unlocking " + name);
        } catch (...) {
            // Leave nothing attached that we attached.
            m->detach_quietly(st.loop);
            throw;
        }
        const gchar* clear = nullptr;
        g_variant_get(r, "(&o)", &clear);
        st.cleartext = clear;
        st.unlocked = true;
        g_variant_unref(r);
        // NOW autoclear is safe: the unlocked disk holds the loop open, so the
        // kernel lets the loop go only when Lock closes it -- no Loop.Delete,
        // which asked Scott for a password on every lock (s007). (Before the
        // unlock it detached the loop at once: never set it earlier.) Quiet:
        // if the system refuses, lock() falls back to Delete.
        try { Var x(m->call(st.loop, kIfLoop, "SetAutoclear", g_variant_new("(b@a{sv})", TRUE, quiet_opts()),
                            nullptr, "autoclear", nullptr, false)); }
        catch (const Error&) {}
    }
    if (mount && st.mount.empty()) {
        st = m->settle(file, true);
        if (!st.unlocked) throw Error(Error::Kind::Udisks, "unlocked " + name + " but udisks lost track of it");
        if (!m->snapshot().has(st.cleartext, kIfFs))
            throw Error(Error::Kind::Udisks, name + " is unlocked but has no filesystem udisks can mount "
                                                    "(was its creation interrupted?)");
        // GNOME (gvfs) automounts a newly unlocked disk itself, often a
        // moment before we ask (s007, Scott's Fedora: "already mounted at
        // /run/media/user/Test"). Already mounted is success: use it.
        // Right after Unlock, udisks may not yet count the disk as unlocked BY
        // US, and asks for a password to mount it (s007, Scott's Fedora:
        // "Authentication is required to mount /dev/mapper/samson" -- the
        // udev rule proved it was not GNOME). Scott: "wait a bit". So: ask
        // quietly, and on NotAuthorized wait and ask again, up to ~5 s; only
        // the last try may show a password window.
        for (int attempt = 1;; ++attempt) {
            const bool last = attempt >= 20;
            try {
                Var r(m->call(st.cleartext, kIfFs, "Mount", g_variant_new("(@a{sv})", last ? no_opts() : quiet_opts()),
                              G_VARIANT_TYPE("(s)"), "mounting " + name, nullptr, last));
                const gchar* where = nullptr;
                g_variant_get(r.v, "(&s)", &where);
                st.mount = where ? where : "";
                st.mount_tries = attempt;
                break;
            } catch (const Error& e) {
                const State now = m->find(file);
                if (!now.mount.empty()) { st = now; st.mount_tries = attempt; break; }   // GNOME (or anyone) got there first
                if (e.kind() == Error::Kind::NotAuthorized && !last) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(250));
                    continue;
                }
                throw;
            }
        }
    }
    if (st.device.empty()) st = m->find(file);
    return st;
}

void Udisks::format(const State& s, const std::string& label) {
    if (!s.unlocked) throw Error(Error::Kind::Udisks, "format: the container is not unlocked");
    GVariantBuilder b;
    g_variant_builder_init(&b, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&b, "{sv}", "label", g_variant_new_string(label.c_str()));
    g_variant_builder_add(&b, "{sv}", "take-ownership", g_variant_new_boolean(TRUE));
    if (no_prompt()) g_variant_builder_add(&b, "{sv}", "auth.no_user_interaction", g_variant_new_boolean(TRUE));
    g_variant_builder_add(&b, "{sv}", "update-partition-type", g_variant_new_boolean(FALSE));
    Var r(m->call(s.cleartext, kIfBlock, "Format", g_variant_new("(s@a{sv})", "ext4", g_variant_builder_end(&b)),
                  nullptr, "making the ext4 filesystem"));
}

bool Udisks::grow_filesystem(const State& s) {
    if (!s.unlocked || s.mount.empty()) return false;
    Snapshot snap = m->snapshot();
    GVariant* bs = snap.prop(s.cleartext, kIfBlock, "Size");
    GVariant* fsz = snap.prop(s.cleartext, kIfFs, "Size");      // udisks 2.10+
    if (!bs) return false;
    const std::uint64_t block = g_variant_get_uint64(bs);
    if (fsz) {
        const std::uint64_t f = g_variant_get_uint64(fsz);
        if (f != 0 && f + 16 * kMiB >= block) return false;      // already fills it (a no-op resize is harmless)
    } else {
        // Older udisks has no Filesystem.Size: compare with what statvfs-ish
        // tools would see is not possible here, so grow only on request.
        return false;
    }
    Var r(m->call(s.cleartext, kIfFs, "Resize", g_variant_new("(t@a{sv})", static_cast<guint64>(0), no_opts()),
                  nullptr, "growing the filesystem"));
    return true;
}

void Udisks::lock(const fs::path& file, bool quiet) {
    State st = m->find(file);
    const std::string name = file.filename().string();
    if (!st.attached) return;
    const bool ask = !quiet;      // cleanup after a failure never prompts for a password
    if (st.unlocked) {
        if (!st.mount.empty()) {
            Var r(m->call(st.cleartext, kIfFs, "Unmount", g_variant_new("(@a{sv})", opts(ask)), nullptr,
                          "locking " + name, nullptr, ask));
        }
        Var r(m->call(st.loop, kIfEnc, "Lock", g_variant_new("(@a{sv})", opts(ask)), nullptr, "locking " + name,
                      nullptr, ask));
    }
    // Autoclear (set after the unlock) normally takes the loop as Lock closes
    // the disk; give the kernel a moment. Delete only if it is still there.
    State after = m->find(file);
    for (int i = 0; i < 10 && after.attached; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        after = m->find(file);
    }
    if (after.attached) {
        try { Var r(m->call(after.loop, kIfLoop, "Delete", g_variant_new("(@a{sv})", opts(ask)), nullptr,
                            "detaching " + name, nullptr, ask)); }
        catch (const Error&) {
            if (m->find(file).attached) throw;
        }
    }
}

}  // namespace samson::container

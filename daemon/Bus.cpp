#include "Bus.hpp"

#include "catalog/Catalog.hpp"
#include "passwords/Passwords.hpp"

#include <ctime>
#include "container/Container.hpp"

#include <gio/gio.h>

#include <ctime>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <thread>
#include <tuple>
#include <vector>

namespace samsond {

namespace fs = std::filesystem;
namespace box = samson::container;

namespace {

constexpr const char* kName  = "io.github.example.Samson.Daemon";
constexpr const char* kPath  = "/io/github/example/Samson/Daemon";
constexpr const char* kIface = "io.github.example.Samson.Daemon1";

constexpr const char* kXml = R"XML(
<node>
  <interface name="io.github.example.Samson.Daemon1">
    <property name="KeysReady"  type="b" access="read"/>
    <property name="KeysNote"   type="s" access="read"/>
    <property name="HotWaiting" type="u" access="read"/>
    <property name="Sealing"    type="b" access="read"/>
    <property name="LastSeal"   type="s" access="read"/>
    <property name="Containers" type="a(ssssb)" access="read"/>
    <property name="AnyOpen"    type="b" access="read"/>
    <property name="Passwords"  type="s" access="read"/>
    <method name="Lock"><arg name="file" type="s" direction="in"/></method>
    <method name="LockAll"><arg name="failed" type="as" direction="out"/></method>
    <method name="Refresh"/>
  </interface>
</node>)XML";

void log(const std::string& s) { std::cerr << "samsond: " << s << std::endl; }

struct Box {
    std::string file, name, state, mount;
    bool is_default = false;
    bool operator==(const Box&) const = default;
};

}  // namespace

struct Bus::Impl {
    std::function<void(const std::string&, const std::string&)> notify;
    std::thread thread;
    GMainContext* ctx = nullptr;
    GMainLoop* loop = nullptr;
    GDBusConnection* conn = nullptr;
    GDBusNodeInfo* info = nullptr;
    guint owner = 0, reg = 0;

    std::mutex mx;
    HotStatus hot, hot_sent;              // hot: from the main thread
    bool hot_dirty = false;

    // bus-thread only
    std::unique_ptr<box::Udisks> udisks;
    bool udisks_tried = false;
    std::vector<Box> boxes;
    bool any_open = false;
    std::string passwords;                // s020: "" | "locked" | "until HH:MM"

    std::string passwords_now() {
        const auto p = samson::passwords::default_paths();
        if (!samson::passwords::has_key(p)) return "";
        try {
            const auto st = samson::passwords::lease::status(samson::passwords::load_key(p));
            if (!st.held) return "locked";
            std::time_t t = static_cast<std::time_t>(st.expires);
            std::tm tm{};
            localtime_r(&t, &tm);
            char b[16];
            std::strftime(b, sizeof b, "%H:%M", &tm);
            return std::string("until ") + b;
        } catch (const std::exception&) { return "locked"; }
    }

    box::Udisks* ud() {
        if (!udisks && !udisks_tried) {
            udisks_tried = true;
            try { udisks = std::make_unique<box::Udisks>(); }
            catch (const std::exception& e) { log(std::string("containers: no udisks (") + e.what() + ")"); }
        }
        return udisks.get();
    }

    std::vector<Box> scan() {
        std::vector<Box> out;
        box::List l;
        try { l = box::List::load(box::List::default_path()); }
        catch (const std::exception&) { return out; }
        for (const auto& f : l.files()) {
            Box b;
            b.file = f.string();
            b.name = f.stem().string();
            b.is_default = l.is_default(f);
            std::error_code ec;
            if (!fs::exists(f, ec)) b.state = "missing";
            else if (auto* u = ud()) {
                try {
                    const auto st = u->state(f);
                    b.mount = st.mount;
                    b.state = !st.mount.empty() ? "open" : st.attached ? "unlocked" : "locked";
                } catch (const std::exception&) { b.state = "unknown"; }
            } else b.state = "unknown";
            out.push_back(std::move(b));
        }
        return out;
    }

    GVariant* boxes_variant() const {
        GVariantBuilder b;
        g_variant_builder_init(&b, G_VARIANT_TYPE("a(ssssb)"));
        for (const auto& x : boxes)
            g_variant_builder_add(&b, "(ssssb)", x.file.c_str(), x.name.c_str(), x.state.c_str(),
                                  x.mount.c_str(), x.is_default);
        return g_variant_builder_end(&b);
    }

    GVariant* prop(const char* name) {
        HotStatus h;
        { std::lock_guard<std::mutex> g(mx); h = hot; }
        const std::string n = name;
        if (n == "KeysReady") return g_variant_new_boolean(h.keys_ready);
        if (n == "KeysNote") return g_variant_new_string(h.keys_note.c_str());
        if (n == "HotWaiting") return g_variant_new_uint32(h.waiting);
        if (n == "Sealing") return g_variant_new_boolean(h.sealing);
        if (n == "LastSeal") return g_variant_new_string(h.last_seal.c_str());
        if (n == "Containers") return boxes_variant();
        if (n == "AnyOpen") return g_variant_new_boolean(any_open);
        if (n == "Passwords") return g_variant_new_string(passwords.c_str());
        return nullptr;
    }

    void emit(const std::vector<const char*>& names) {
        if (!conn || names.empty()) return;
        GVariantBuilder ch, inv;
        g_variant_builder_init(&ch, G_VARIANT_TYPE("a{sv}"));
        g_variant_builder_init(&inv, G_VARIANT_TYPE("as"));
        for (const char* n : names) g_variant_builder_add(&ch, "{sv}", n, prop(n));
        g_dbus_connection_emit_signal(conn, nullptr, kPath, "org.freedesktop.DBus.Properties", "PropertiesChanged",
                                      g_variant_new("(sa{sv}as)", kIface, &ch, &inv), nullptr);
    }

    void refresh_boxes() {
        auto now = scan();
        bool open = false;
        for (const auto& b : now) if (b.state == "open" || b.state == "unlocked") open = true;
        std::vector<const char*> ch;
        if (now != boxes) { boxes = std::move(now); ch.push_back("Containers"); }
        if (open != any_open) { any_open = open; ch.push_back("AnyOpen"); }
        if (auto pw = passwords_now(); pw != passwords) { passwords = std::move(pw); ch.push_back("Passwords"); }
        emit(ch);
    }

    void refresh_hot() {
        HotStatus h, was;
        {
            std::lock_guard<std::mutex> g(mx);
            if (!hot_dirty) return;
            hot_dirty = false;
            h = hot; was = hot_sent; hot_sent = hot;
        }
        std::vector<const char*> ch;
        if (h.keys_ready != was.keys_ready) ch.push_back("KeysReady");
        if (h.keys_note != was.keys_note) ch.push_back("KeysNote");
        if (h.waiting != was.waiting) ch.push_back("HotWaiting");
        if (h.sealing != was.sealing) ch.push_back("Sealing");
        if (h.last_seal != was.last_seal) ch.push_back("LastSeal");
        emit(ch);
    }

    // Lock one; "" on success, else the plain words.
    std::string lock_one(const std::string& file) {
        auto* u = ud();
        if (!u) return "udisks is not reachable";
        try { u->lock(file, /*quiet=*/true); return ""; }      // quiet: never a password window from a service
        catch (const std::exception& e) { return e.what(); }
    }

    void method(const gchar* name, GVariant* params, GDBusMethodInvocation* inv) {
        const std::string n = name;
        if (n == "Refresh") {
            refresh_boxes();
            g_dbus_method_invocation_return_value(inv, nullptr);
        } else if (n == "Lock") {
            const gchar* file = nullptr;
            g_variant_get(params, "(&s)", &file);
            // Only a container in Samson's list -- the tile cannot be used
            // to lock an arbitrary disk.
            box::List l;
            try { l = box::List::load(box::List::default_path()); } catch (const std::exception&) {}
            if (l.index_of(file) == static_cast<std::size_t>(-1)) {
                g_dbus_method_invocation_return_dbus_error(inv, "io.github.example.Samson.Daemon1.Error.NotListed",
                                                           "not one of Samson's containers");
                return;
            }
            const std::string why = lock_one(file);
            refresh_boxes();
            if (why.empty()) {
                log("container locked (tile)");
                g_dbus_method_invocation_return_value(inv, nullptr);
            } else {
                log("container would not lock (tile)");
                notify("Could not lock " + fs::path(file).stem().string(), why);
                g_dbus_method_invocation_return_dbus_error(inv, "io.github.example.Samson.Daemon1.Error.Busy", why.c_str());
            }
        } else if (n == "LockAll") {
            refresh_boxes();
            GVariantBuilder failed;
            g_variant_builder_init(&failed, G_VARIANT_TYPE("as"));
            std::string body;
            int locked = 0, bad = 0;
            for (const auto& b : boxes) {
                if (b.state != "open" && b.state != "unlocked") continue;
                const std::string why = lock_one(b.file);
                if (why.empty()) { ++locked; continue; }
                ++bad;
                const std::string line = b.name + ": " + why;
                g_variant_builder_add(&failed, "s", line.c_str());
                body += (body.empty() ? "" : "\n") + line;
            }
            refresh_boxes();
            // s012 (M8): Lock All also ends the catalog lease (ARC: "dropped at
            // timeout and Lock All"). Screen lock does not.
            const bool lease = samson::catalog::lease::end();
            const bool pw = samson::passwords::lease::end();     // s020: passwords too
            refresh_boxes();
            log("lock all (tile): " + std::to_string(locked) + " locked, " + std::to_string(bad) + " would not" +
                (lease ? "; catalog lease ended" : "") + (pw ? "; passwords locked" : ""));
            if (bad) notify(bad == 1 ? "1 container is still open" : std::to_string(bad) + " containers are still open", body);
            g_dbus_method_invocation_return_value(inv, g_variant_new("(as)", &failed));
        } else {
            g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.UnknownMethod", name);
        }
    }

    static void on_method(GDBusConnection*, const gchar*, const gchar*, const gchar*, const gchar* name,
                          GVariant* params, GDBusMethodInvocation* inv, gpointer self) {
        static_cast<Impl*>(self)->method(name, params, inv);
    }
    static GVariant* on_get(GDBusConnection*, const gchar*, const gchar*, const gchar*, const gchar* name,
                            GError**, gpointer self) {
        return static_cast<Impl*>(self)->prop(name);
    }
    static void on_bus(GDBusConnection* c, const gchar*, gpointer self) {
        auto* m = static_cast<Impl*>(self);
        m->conn = c;
        static const GDBusInterfaceVTable vt = {on_method, on_get, nullptr, {nullptr}};
        GError* e = nullptr;
        m->reg = g_dbus_connection_register_object(c, kPath, m->info->interfaces[0], &vt, m, nullptr, &e);
        if (!m->reg) { log(std::string("D-Bus: cannot register the tile's object: ") + (e ? e->message : "?")); g_clear_error(&e); }
    }
    static void on_name(GDBusConnection*, const gchar*, gpointer) { log("D-Bus: the tile can reach samsond"); }
    static void on_lost(GDBusConnection* c, const gchar*, gpointer) {
        log(c ? "D-Bus: another samsond owns the name -- the tile talks to that one"
              : "D-Bus: no session bus -- no tile status");
    }

    void run() {
        g_main_context_push_thread_default(ctx);
        owner = g_bus_own_name(G_BUS_TYPE_SESSION, kName, G_BUS_NAME_OWNER_FLAGS_NONE,
                               on_bus, on_name, on_lost, this, nullptr);
        refresh_boxes();
        // Hot-folder numbers: looked at twice a second (cheap, a mutex).
        // Containers: every 3 s -- udisks has no "a disk changed" we could
        // trust for a file-backed loop without walking its objects anyway.
        GSource* fast = g_timeout_source_new(500);
        g_source_set_callback(fast, [](gpointer p) -> gboolean { static_cast<Impl*>(p)->refresh_hot(); return G_SOURCE_CONTINUE; }, this, nullptr);
        g_source_attach(fast, ctx);
        GSource* slow = g_timeout_source_new_seconds(3);
        g_source_set_callback(slow, [](gpointer p) -> gboolean { static_cast<Impl*>(p)->refresh_boxes(); return G_SOURCE_CONTINUE; }, this, nullptr);
        g_source_attach(slow, ctx);
        g_main_loop_run(loop);
        g_source_destroy(fast); g_source_unref(fast);
        g_source_destroy(slow); g_source_unref(slow);
        if (reg && conn) g_dbus_connection_unregister_object(conn, reg);
        if (owner) g_bus_unown_name(owner);
        g_main_context_pop_thread_default(ctx);
    }
};

Bus::Bus(std::function<void(const std::string&, const std::string&)> notify) : m(new Impl) {
    m->notify = std::move(notify);
    m->info = g_dbus_node_info_new_for_xml(kXml, nullptr);
    m->ctx = g_main_context_new();
    m->loop = g_main_loop_new(m->ctx, FALSE);
}

Bus::~Bus() {
    if (m->thread.joinable()) {
        // Quit from INSIDE the loop's context: a quit sent before the thread
        // reached g_main_loop_run would be lost and the join would hang.
        GSource* q = g_idle_source_new();
        g_source_set_callback(q, [](gpointer l) -> gboolean { g_main_loop_quit(static_cast<GMainLoop*>(l)); return G_SOURCE_REMOVE; }, m->loop, nullptr);
        g_source_attach(q, m->ctx);
        g_source_unref(q);
        m->thread.join();
    }
    g_main_loop_unref(m->loop);
    g_main_context_unref(m->ctx);
    g_dbus_node_info_unref(m->info);
}

void Bus::start() { m->thread = std::thread([this] { m->run(); }); }

void Bus::set_hot(const HotStatus& s) {
    std::lock_guard<std::mutex> g(m->mx);
    if (m->hot == s) return;
    m->hot = s;
    m->hot_dirty = true;
}

}  // namespace samsond

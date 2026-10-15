#include "prefs/Settings.hpp"

#include "json.hpp"

#include <cctype>
#include <cstdlib>
#include <fstream>
#include <stdexcept>

namespace samson::prefs {

namespace {

using json = nlohmann::json;

std::string env(const char* k) {
    const char* v = std::getenv(k);
    return v && *v ? std::string(v) : std::string();
}

json read_raw() {
    std::ifstream in(file());
    if (!in) return json::object();
    try {
        auto j = json::parse(in);
        return j.is_object() ? j : json::object();
    } catch (...) {
        return json::object();
    }
}

template <class T>
void get(const json& j, const char* k, T& out) {
    auto it = j.find(k);
    if (it == j.end()) return;
    try { out = it->get<T>(); } catch (...) {}   // the wrong type: keep the default
}

int clamp(int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; }

}  // namespace

fs::path file() {
    const std::string x = env("XDG_CONFIG_HOME");
    if (!x.empty()) return fs::path(x) / "samson" / "settings.json";
    return home_dir() / ".config" / "samson" / "settings.json";
}

Settings defaults() { return Settings{}; }

Settings load() {
    Settings s;
    const json j = read_raw();
    get(j, "samson_dir", s.samson_dir);
    get(j, "catalog_dir", s.catalog_dir);
    get(j, "containers_dir", s.containers_dir);
    get(j, "outbox_dir", s.outbox_dir);
    get(j, "second_home", s.second_home);
    get(j, "prove_window_seals", s.prove_window_seals);
    get(j, "settle_seconds", s.settle_seconds);
    get(j, "notify", s.notify);
    get(j, "notify_names", s.notify_names);
    get(j, "lock_on_quit", s.lock_on_quit);
    get(j, "lock_on_screen_lock", s.lock_on_screen_lock);
    get(j, "lease", s.lease);
    get(j, "due_days", s.due_days);
    get(j, "spot_days", s.spot_days);
    get(j, "spot_count", s.spot_count);
    get(j, "auto_trash", s.auto_trash);
    get(j, "empty_trash_days", s.empty_trash_days);
    get(j, "mirror_after_seal", s.mirror_after_seal);
    get(j, "originals_container", s.originals_container);
    get(j, "style", s.style);
    get(j, "accent", s.accent);
    get(j, "tiles", s.tiles);
    get(j, "dot_on", s.dot_on);
    get(j, "dot_warn", s.dot_warn);
    get(j, "dot_bad", s.dot_bad);
    get(j, "cards", s.cards);
    // Sanity: a hand-edited file never makes Samson misbehave.
    const Settings d;
    s.settle_seconds = clamp(s.settle_seconds, 1, 600);
    s.due_days = clamp(s.due_days, 1, 3650);
    s.spot_days = clamp(s.spot_days, 0, 3650);
    s.spot_count = clamp(s.spot_count, 1, 50);
    s.empty_trash_days = clamp(s.empty_trash_days, 0, 3650);
    if (s.lease != "day" && s.lease != "week" && s.lease != "month") s.lease = d.lease;
    if (s.style != "system" && s.style != "light" && s.style != "dark") s.style = d.style;
    if (s.cards != "roomy" && s.cards != "compact") s.cards = d.cards;
    if (!s.accent.empty() && !is_colour(s.accent)) s.accent.clear();
    for (auto it = s.tiles.begin(); it != s.tiles.end();)
        it = (!tile_kinds().count(it->first) || !is_colour(it->second)) ? s.tiles.erase(it) : std::next(it);
    if (!is_colour(s.dot_on)) s.dot_on = d.dot_on;
    if (!is_colour(s.dot_warn)) s.dot_warn = d.dot_warn;
    if (!is_colour(s.dot_bad)) s.dot_bad = d.dot_bad;
    for (std::string* p : {&s.samson_dir, &s.catalog_dir, &s.containers_dir, &s.outbox_dir, &s.second_home, &s.originals_container})
        if (!p->empty() && !fs::path(*p).is_absolute()) p->clear();
    return s;
}

void save(const Settings& s) {
    json j = read_raw();   // keep keys this build does not know
    j["samson_dir"] = s.samson_dir;
    j["catalog_dir"] = s.catalog_dir;
    j["containers_dir"] = s.containers_dir;
    j["outbox_dir"] = s.outbox_dir;
    j["second_home"] = s.second_home;
    j["prove_window_seals"] = s.prove_window_seals;
    j["settle_seconds"] = s.settle_seconds;
    j["notify"] = s.notify;
    j["notify_names"] = s.notify_names;
    j["lock_on_quit"] = s.lock_on_quit;
    j["lock_on_screen_lock"] = s.lock_on_screen_lock;
    j["lease"] = s.lease;
    j["due_days"] = s.due_days;
    j["spot_days"] = s.spot_days;
    j["spot_count"] = s.spot_count;
    j["auto_trash"] = s.auto_trash;
    j["empty_trash_days"] = s.empty_trash_days;
    j["mirror_after_seal"] = s.mirror_after_seal;
    j["originals_container"] = s.originals_container;
    j["style"] = s.style;
    j["accent"] = s.accent;
    j["tiles"] = s.tiles;
    j["dot_on"] = s.dot_on;
    j["dot_warn"] = s.dot_warn;
    j["dot_bad"] = s.dot_bad;
    j["cards"] = s.cards;
    const fs::path f = file();
    std::error_code ec;
    fs::create_directories(f.parent_path(), ec);
    const fs::path tmp = f.string() + ".part";
    {
        std::ofstream o(tmp, std::ios::trunc);
        o << j.dump(2) << "\n";
        if (!o) throw std::runtime_error("cannot write " + tmp.string());
    }
    fs::rename(tmp, f, ec);
    if (ec) throw std::runtime_error("cannot write " + f.string() + ": " + ec.message());
}

fs::path home_dir() {
    const std::string h = env("HOME");
    return h.empty() ? fs::path("/") : fs::path(h);
}

fs::path default_samson_dir() { return home_dir() / "Samson"; }

fs::path default_catalog_dir() {
    const std::string x = env("XDG_DATA_HOME");
    return (x.empty() ? home_dir() / ".local" / "share" : fs::path(x)) / "samson" / "catalog";
}

fs::path samson_dir() {
    if (auto e = env("SAMSON_HOT_DIR"); !e.empty()) return e;
    const auto s = load();
    return s.samson_dir.empty() ? default_samson_dir() : fs::path(s.samson_dir);
}

fs::path catalog_dir() {
    if (auto e = env("SAMSON_CATALOG_DIR"); !e.empty()) return e;
    const auto s = load();
    return s.catalog_dir.empty() ? default_catalog_dir() : fs::path(s.catalog_dir);
}

fs::path containers_dir() {
    const auto s = load();
    return s.containers_dir.empty() ? home_dir() : fs::path(s.containers_dir);
}

fs::path outbox_dir() {
    const auto s = load();
    return s.outbox_dir.empty() ? samson_dir() / "outbox" : fs::path(s.outbox_dir);
}

bool is_colour(const std::string& s) {
    if (s.size() != 7 || s[0] != '#') return false;
    for (std::size_t i = 1; i < 7; ++i)
        if (!std::isxdigit(static_cast<unsigned char>(s[i]))) return false;
    return true;
}

const std::map<std::string, std::string>& tile_kinds() {
    static const std::map<std::string, std::string> k = {
        {"container", "Containers"}, {"key", "Keys"},         {"file", "Files"},
        {"folder", "Folders"},       {"archive", "Archives"}, {"sidebar", "Sidebar icons"}};
    return k;
}

}  // namespace samson::prefs

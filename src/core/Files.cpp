#include "core/Files.hpp"

#include <algorithm>
#include <filesystem>

namespace samson::core {

namespace fs = std::filesystem;

std::optional<FileItem> Files::get(const Id& id) const {
    const auto it = m_items.find(id);
    if (it == m_items.end()) return std::nullopt;
    return it->second;
}

void Files::put(const Id& id, const std::optional<FileItem>& v) {
    if (m_door && !m_door()) ++m_strays;
    if (v) m_items[id] = *v;
    else   m_items.erase(id);
    if (m_changed) m_changed();
}

std::vector<Files::Id> Files::ids() const {
    std::vector<Id> out;
    for (const auto& [id, f] : m_items) out.push_back(id);
    std::stable_sort(out.begin(), out.end(),
                     [this](const Id& a, const Id& b) { return m_items.at(a).pos < m_items.at(b).pos; });
    return out;
}

Files::Id Files::fresh_id() { return "f" + std::to_string(m_next++); }

double Files::pos_end() const {
    double m = 0;
    for (const auto& [id, f] : m_items) m = std::max(m, f.pos);
    return m + 1.0;
}

bool Files::has_path(const std::string& p) const {
    for (const auto& [id, f] : m_items) if (f.path == p) return true;
    return false;
}

namespace files {

Kind kind_of(const std::string& path) {
    return fs::path(path).extension() == ".smsn" ? Kind::Open : Kind::Seal;
}

std::vector<std::string> expand(const std::vector<std::string>& paths) {
    std::vector<std::string> out;
    for (const auto& p : paths) {
        std::error_code ec;
        const auto st = fs::symlink_status(p, ec);
        if (ec) continue;
        if (fs::is_regular_file(st)) { out.push_back(p); continue; }
        if (!fs::is_directory(st)) continue;
        std::vector<std::string> inside;
        for (fs::recursive_directory_iterator it(p, fs::directory_options::skip_permission_denied, ec), end;
             !ec && it != end; it.increment(ec)) {
            const auto s = it->symlink_status(ec);
            if (!ec && fs::is_regular_file(s) && it->path().extension() != ".part")
                inside.push_back(it->path().string());
        }
        std::sort(inside.begin(), inside.end());
        out.insert(out.end(), inside.begin(), inside.end());
    }
    return out;
}

namespace {
std::string count_label(const char* verb, std::size_t n, const std::string& one) {
    if (n == 1) return std::string(verb) + " “" + fs::path(one).filename().string() + "”";
    return std::string(verb) + " " + std::to_string(n) + " files";
}
}  // namespace

std::vector<Files::Id> add(FilesJournal& j, Files& f, const std::vector<std::string>& paths) {
    std::vector<std::string> fresh;
    for (const auto& p : paths)
        if (!f.has_path(p) && std::find(fresh.begin(), fresh.end(), p) == fresh.end()) fresh.push_back(p);
    if (fresh.empty()) return {};
    std::vector<Files::Id> made;
    j.run(count_label("Add", fresh.size(), fresh.front()), {}, [&] {
        double pos = f.pos_end();
        for (const auto& p : fresh) {
            const auto id = f.fresh_id();
            f.put(id, FileItem{p, pos});
            pos += 1.0;
            made.push_back(id);
        }
        return made;
    });
    return made;
}

bool remove(FilesJournal& j, Files& f, const std::vector<Files::Id>& ids) {
    std::vector<Files::Id> live;
    for (const auto& id : ids) if (f.get(id)) live.push_back(id);
    if (live.empty()) return false;
    return j.run(count_label("Remove", live.size(), f.get(live.front())->path), live,
                 [&] { for (const auto& id : live) f.put(id, std::nullopt); });
}

bool clear(FilesJournal& j, Files& f) {
    const auto all = f.ids();
    if (all.empty()) return false;
    return j.run("Clear the list", all, [&] { for (const auto& id : all) f.put(id, std::nullopt); });
}

const std::vector<Verb>& verbs() {
    static const std::vector<Verb> v = {
        {"add", [](FilesJournal& j, Files& f, const Files::Id&) { add(j, f, {"/tmp/new-a.pdf", "/tmp/new-b.smsn"}); }},
        {"remove", [](FilesJournal& j, Files& f, const Files::Id& first) { remove(j, f, {first}); }},
        {"clear", [](FilesJournal& j, Files& f, const Files::Id&) { clear(j, f); }},
    };
    return v;
}

}  // namespace files
}  // namespace samson::core

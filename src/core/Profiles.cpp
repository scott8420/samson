#include "core/Profiles.hpp"

#include <algorithm>
#include <cctype>
#include <system_error>

namespace samson::core {

namespace fs = std::filesystem;

void Profiles::load() {
    m_items.clear();
    m_load_errors.clear();
    std::error_code ec;
    for (fs::directory_iterator it(m_dir, ec), end; !ec && it != end; it.increment(ec)) {
        if (it->path().extension() != ".json") continue;
        try {
            auto pr = archive::Profile::load(it->path());
            // The file's own name is the id; a profile renamed inside the
            // file would otherwise be written to a second file.
            pr.name = it->path().stem().string();
            m_items[pr.name] = std::move(pr);
        } catch (const std::exception& e) {
            m_load_errors.push_back(it->path().filename().string() + ": " + e.what());
        }
    }
    if (m_changed) m_changed();
}

std::optional<archive::Profile> Profiles::get(const Id& id) const {
    auto it = m_items.find(id);
    if (it == m_items.end()) return std::nullopt;
    return it->second;
}

void Profiles::put(const Id& id, const std::optional<Value>& v) {
    if (m_door && !m_door()) ++m_strays;
    m_error.clear();
    try {
        if (v) {
            m_items[id] = *v;
            v->save(file_of(id));
        } else {
            m_items.erase(id);
            std::error_code ec;
            fs::remove(file_of(id), ec);
            if (ec) m_error = "could not remove " + file_of(id).string() + ": " + ec.message();
        }
    } catch (const std::exception& e) {
        m_error = e.what();
    }
    if (m_changed) m_changed();
}

std::vector<Profiles::Id> Profiles::ids() const {
    std::vector<Id> v;
    for (const auto& [k, _] : m_items) v.push_back(k);
    return v;
}

namespace profiles {

namespace {
std::string q(const std::string& s) { return "“" + s + "”"; }
std::string leaf(const fs::path& p) {
    fs::path n = p.lexically_normal();
    if (n.filename().empty()) n = n.parent_path();
    return n.filename().string();
}
// One step on one profile: copy it, let `edit` change the copy, put it back.
template <class Edit>
bool edit(ProfilesJournal& j, Profiles& p, const std::string& name, const std::string& label, Edit&& fn) {
    auto cur = p.get(name);
    if (!cur) return false;
    archive::Profile next = *cur;
    fn(next);
    if (next == *cur) return false;
    return j.run(label, {name}, [&] { p.put(name, next); });
}
}  // namespace

std::string name_problem(const std::string& name) {
    if (name.empty()) return "a profile needs a name";
    if (name.size() > 64) return "at most 64 characters";
    if (name[0] == '.') return "it cannot start with a dot";
    for (unsigned char c : name)
        if (!(std::isalnum(c) || c == '-' || c == '_' || c == '.'))
            return "letters, digits, '-', '_' and '.' only";
    return {};
}

bool create(ProfilesJournal& j, Profiles& p, const std::string& name, const fs::path& outbox) {
    if (!name_problem(name).empty() || p.get(name)) return false;
    archive::Profile pr;
    pr.name = name;
    pr.outbox = outbox;
    pr.excludes = archive::Profile::default_excludes();
    return j.run("New profile " + q(name), {name}, [&] { p.put(name, pr); });
}

bool remove(ProfilesJournal& j, Profiles& p, const std::string& name) {
    if (!p.get(name)) return false;
    return j.run("Delete profile " + q(name), {name}, [&] { p.put(name, std::nullopt); });
}

bool add_sources(ProfilesJournal& j, Profiles& p, const std::string& name, const std::vector<fs::path>& dirs) {
    const auto cur = p.get(name);
    if (!cur) return false;
    std::vector<fs::path> added;   // new ones only: the label names what really changes
    for (const auto& d : dirs) {
        const fs::path n = d.lexically_normal();
        if (std::find(cur->sources.begin(), cur->sources.end(), n) == cur->sources.end() &&
            std::find(added.begin(), added.end(), n) == added.end())
            added.push_back(n);
    }
    if (added.empty()) return false;
    const std::string label = added.size() == 1 ? "Add " + q(leaf(added[0])) : "Add " + std::to_string(added.size()) + " folders";
    return edit(j, p, name, label, [&](archive::Profile& pr) {
        for (const auto& n : added) pr.sources.push_back(n);
    });
}

bool remove_sources(ProfilesJournal& j, Profiles& p, const std::string& name, const std::vector<fs::path>& dirs) {
    const std::string label = dirs.size() == 1 ? "Remove " + q(leaf(dirs[0])) : "Remove " + std::to_string(dirs.size()) + " folders";
    return edit(j, p, name, label, [&](archive::Profile& pr) {
        std::erase_if(pr.sources, [&](const fs::path& s) { return std::find(dirs.begin(), dirs.end(), s) != dirs.end(); });
    });
}

bool add_exclude(ProfilesJournal& j, Profiles& p, const std::string& name, const std::string& pattern) {
    std::string pat = pattern;
    while (!pat.empty() && std::isspace(static_cast<unsigned char>(pat.back()))) pat.pop_back();
    while (!pat.empty() && std::isspace(static_cast<unsigned char>(pat.front()))) pat.erase(0, 1);
    if (pat.empty()) return false;
    return edit(j, p, name, "Leave out " + q(pat), [&](archive::Profile& pr) {
        if (std::find(pr.excludes.begin(), pr.excludes.end(), pat) == pr.excludes.end()) pr.excludes.push_back(pat);
    });
}

bool remove_excludes(ProfilesJournal& j, Profiles& p, const std::string& name, const std::vector<std::string>& pats) {
    const std::string label = pats.size() == 1 ? "Stop leaving out " + q(pats[0])
                                               : "Stop leaving out " + std::to_string(pats.size()) + " patterns";
    return edit(j, p, name, label, [&](archive::Profile& pr) {
        std::erase_if(pr.excludes, [&](const std::string& e) { return std::find(pats.begin(), pats.end(), e) != pats.end(); });
    });
}

bool set_outbox(ProfilesJournal& j, Profiles& p, const std::string& name, const fs::path& outbox) {
    return edit(j, p, name, "Outbox " + q(outbox.string()),
                [&](archive::Profile& pr) { pr.outbox = outbox.lexically_normal(); });
}

bool set_part_size(ProfilesJournal& j, Profiles& p, const std::string& name, std::uint64_t bytes) {
    if (bytes == 0) return false;
    return edit(j, p, name, "Part size " + archive::format_size(bytes),
                [&](archive::Profile& pr) { pr.part_size = bytes; });
}

const std::vector<std::uint64_t>& part_sizes() {
    static const std::vector<std::uint64_t> v = {512ull << 20, 1ull << 30, 2ull << 30, 4ull << 30};
    return v;
}

const std::vector<Verb>& verbs() {
    static const std::vector<Verb> v = {
        {"create", [](ProfilesJournal& j, Profiles& p, const std::string&) { create(j, p, "fresh", "/tmp/outbox"); }},
        {"remove", [](ProfilesJournal& j, Profiles& p, const std::string& n) { remove(j, p, n); }},
        {"add_sources", [](ProfilesJournal& j, Profiles& p, const std::string& n) { add_sources(j, p, n, {"/home/s/Music"}); }},
        {"remove_sources", [](ProfilesJournal& j, Profiles& p, const std::string& n) {
             remove_sources(j, p, n, {p.get(n)->sources.front()}); }},
        {"add_exclude", [](ProfilesJournal& j, Profiles& p, const std::string& n) { add_exclude(j, p, n, "*.iso"); }},
        {"remove_excludes", [](ProfilesJournal& j, Profiles& p, const std::string& n) {
             remove_excludes(j, p, n, {p.get(n)->excludes.front()}); }},
        {"set_outbox", [](ProfilesJournal& j, Profiles& p, const std::string& n) { set_outbox(j, p, n, "/media/backup/outbox"); }},
        {"set_part_size", [](ProfilesJournal& j, Profiles& p, const std::string& n) { set_part_size(j, p, n, 1ull << 30); }},
    };
    return v;
}

}  // namespace profiles
}  // namespace samson::core

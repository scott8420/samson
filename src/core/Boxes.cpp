#include "core/Boxes.hpp"

namespace samson::core {

namespace fs = std::filesystem;
namespace c = samson::container;

void Boxes::load() {
    m_load_error.clear();
    try { m_list = c::List::load(m_file); }
    catch (const std::exception& e) { m_list = c::List(); m_load_error = e.what(); }
}

std::optional<Boxes::Value> Boxes::get(const Id& id) const {
    const std::size_t i = m_list.index_of(id);
    if (i == static_cast<std::size_t>(-1)) return std::nullopt;
    return Value{i, m_list.is_default(id)};
}

void Boxes::put(const Id& id, const std::optional<Value>& v) {
    if (m_door && !m_door()) ++m_strays;
    m_list.remove(id);                      // clears the default if it was this one
    if (v) {
        m_list.insert(v->order, id);
        if (v->is_default) m_list.set_default(id);
    }
    save();
}

void Boxes::save() {
    m_error.clear();
    try { m_list.save(m_file); }
    catch (const std::exception& e) { m_error = e.what(); }
}

std::vector<Boxes::Id> Boxes::ids() const {
    std::vector<Id> out;
    for (const auto& f : m_list.files()) out.push_back(f.string());
    return out;
}

Boxes::Id Boxes::default_id() const { return m_list.default_file().string(); }

std::vector<Boxes::Id> Boxes::snapshot() const {
    std::vector<Id> out;
    for (const auto& f : m_list.files()) out.push_back((m_list.is_default(f) ? "*" : "") + f.string());
    return out;
}

namespace boxes {

namespace {
std::string q(const fs::path& p) { return "“" + p.filename().string() + "”"; }
}

bool add(BoxesJournal& j, Boxes& b, const fs::path& file) {
    std::error_code ec;
    fs::path abs = fs::absolute(file, ec);
    const std::string id = (ec ? file : abs.lexically_normal()).string();
    if (b.get(id)) return false;
    const std::size_t at = b.ids().size();
    return j.run("Add " + q(id), {id}, [&] { b.put(id, Boxes::Value{at}); });
}

bool remove(BoxesJournal& j, Boxes& b, const std::string& id) {
    if (!b.get(id)) return false;
    return j.run("Remove " + q(id) + " from the list", {id}, [&] { b.put(id, std::nullopt); });
}

bool toggle_default(BoxesJournal& j, Boxes& b, const std::string& id) {
    const auto v = b.get(id);
    if (!v) return false;
    if (v->is_default)
        return j.run("Clear the default container", {id}, [&] { b.put(id, Boxes::Value{v->order, false}); });
    const std::string old = b.default_id();
    std::vector<std::string> ids{id};
    if (!old.empty()) ids.insert(ids.begin(), old);
    return j.run("Make " + q(id) + " the default", ids, [&] {
        if (!old.empty()) if (auto o = b.get(old)) b.put(old, Boxes::Value{o->order, false});
        b.put(id, Boxes::Value{b.get(id)->order, true});
    });
}

const std::vector<Verb>& verbs() {
    static const std::vector<Verb> v = {
        {"add", [](BoxesJournal& j, Boxes& b, const std::string& first) {
             add(j, b, fs::path(first).parent_path() / "added-by-gate.samson");
         }},
        {"remove", [](BoxesJournal& j, Boxes& b, const std::string& first) { remove(j, b, first); }},
        {"toggle_default", [](BoxesJournal& j, Boxes& b, const std::string& first) { toggle_default(j, b, first); }},
    };
    return v;
}

}  // namespace boxes
}  // namespace samson::core

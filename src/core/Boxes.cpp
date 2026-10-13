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
    return Value{i};
}

void Boxes::put(const Id& id, const std::optional<Value>& v) {
    if (m_door && !m_door()) ++m_strays;
    m_list.remove(id);
    if (v) m_list.insert(v->order, id);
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

const std::vector<Verb>& verbs() {
    static const std::vector<Verb> v = {
        {"add", [](BoxesJournal& j, Boxes& b, const std::string& first) {
             add(j, b, fs::path(first).parent_path() / "added-by-gate.samson");
         }},
        {"remove", [](BoxesJournal& j, Boxes& b, const std::string& first) { remove(j, b, first); }},
    };
    return v;
}

}  // namespace boxes
}  // namespace samson::core

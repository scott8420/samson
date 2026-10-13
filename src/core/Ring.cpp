#include "core/Ring.hpp"

namespace samson::core {

namespace v = samson::vault;

void Ring::load() {
    m_load_error.clear();
    try { m_ring = v::Keyring::load(m_file); }
    catch (const std::exception& e) { m_ring = v::Keyring(); m_load_error = e.what(); }
}

std::optional<Ring::Value> Ring::get(const Id& id) const {
    const std::size_t i = m_ring.index_of(id);
    if (i == static_cast<std::size_t>(-1)) return std::nullopt;
    return Value{m_ring.entries()[i], i};
}

void Ring::put(const Id& id, const std::optional<Value>& val) {
    if (m_door && !m_door()) ++m_strays;
    m_ring.remove(id);
    if (val) m_ring.insert(val->order, val->entry);
    save();
}

void Ring::save() {
    m_error.clear();
    try { m_ring.save(m_file); }
    catch (const std::exception& e) { m_error = e.what(); }
}

std::vector<Ring::Id> Ring::ids() const {
    std::vector<Id> out;
    for (const auto& e : m_ring.entries()) out.push_back(e.key.fingerprint_hex());
    return out;
}

namespace ring {

std::string describe(const v::KeyEntry& e) {
    return e.kind == v::KeyKind::Piv ? "YubiKey " + e.label : "the paper key";
}

bool add(RingJournal& j, Ring& r, const v::KeyEntry& e) {
    const std::string id = e.key.fingerprint_hex();
    if (r.get(id)) return false;
    if (e.kind == v::KeyKind::Recovery)
        for (const auto& x : r.keyring().entries())
            if (x.kind == v::KeyKind::Recovery) return false;
    const std::size_t at = r.ids().size();
    return j.run("Add " + describe(e), {id}, [&] { r.put(id, Ring::Value{e, at}); });
}

bool remove(RingJournal& j, Ring& r, const std::string& fp) {
    auto cur = r.get(fp);
    if (!cur) return false;
    return j.run("Remove " + describe(cur->entry), {fp}, [&] { r.put(fp, std::nullopt); });
}

const std::vector<Verb>& verbs() {
    static const std::vector<Verb> vv = {
        {"add", [](RingJournal& j, Ring& r, const std::string&) {
             auto k = v::SoftwareKey::generate();
             add(j, r, v::KeyEntry{v::KeyKind::Piv, "gate", "1", k->public_key(), "2026-10-12"});
         }},
        {"remove", [](RingJournal& j, Ring& r, const std::string& first) { remove(j, r, first); }},
    };
    return vv;
}

}  // namespace ring
}  // namespace samson::core

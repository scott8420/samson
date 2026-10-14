// The containers Samson shows: ~/.config/samson/containers.json. Paths only;
// nothing secret. Removing one from the list never touches the file.

#include "container/Container.hpp"

#include <json.hpp>

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cstdlib>
#include <fstream>

namespace samson::container {

namespace fs = std::filesystem;
using nlohmann::ordered_json;

fs::path List::default_path() {
    if (const char* x = std::getenv("XDG_CONFIG_HOME"); x && *x) return fs::path(x) / "samson" / "containers.json";
    if (const char* h = std::getenv("HOME"); h && *h) return fs::path(h) / ".config" / "samson" / "containers.json";
    throw Error(Error::Kind::Io, "no HOME to find containers.json");
}

List List::load(const fs::path& p) {
    List l;
    std::ifstream in(p);
    if (!in) return l;
    ordered_json j = ordered_json::parse(in, nullptr, false);
    if (j.is_discarded() || !j.contains("containers") || !j["containers"].is_array())
        throw Error(Error::Kind::Io, p.string() + " is damaged");
    for (const auto& e : j["containers"])
        if (e.is_object() && e.contains("path") && e["path"].is_string()) l.add(e["path"].get<std::string>());
    if (j.contains("default") && j["default"].is_string()) l.set_default(j["default"].get<std::string>());
    return l;
}

void List::save(const fs::path& p) const {
    ordered_json j;
    j["containers"] = ordered_json::array();
    for (const auto& f : m_files) j["containers"].push_back({{"path", f.string()}});
    if (!m_default.empty()) j["default"] = m_default.string();
    fs::create_directories(p.parent_path());
    fs::path tmp = p;
    tmp += ".tmp";
    std::error_code ec;
    fs::remove(tmp, ec);
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) throw Error(Error::Kind::Io, "cannot write " + tmp.string());
    const std::string s = j.dump(2) + "\n";
    const bool ok = ::write(fd, s.data(), s.size()) == static_cast<ssize_t>(s.size()) && ::fsync(fd) == 0;
    ::close(fd);
    if (!ok) { fs::remove(tmp, ec); throw Error(Error::Kind::Io, "cannot write " + tmp.string()); }
    fs::rename(tmp, p);
}

std::size_t List::index_of(const fs::path& f) const {
    std::error_code ec;
    const fs::path want = fs::weakly_canonical(f, ec);
    for (std::size_t i = 0; i < m_files.size(); ++i) {
        std::error_code e2;
        if (fs::weakly_canonical(m_files[i], e2) == want) return i;
    }
    return static_cast<std::size_t>(-1);
}

bool List::add(const fs::path& f) {
    if (index_of(f) != static_cast<std::size_t>(-1)) return false;
    std::error_code ec;
    fs::path abs = fs::absolute(f, ec);
    m_files.push_back(ec ? f : abs.lexically_normal());
    return true;
}

bool List::remove(const fs::path& f) {
    const std::size_t i = index_of(f);
    if (i == static_cast<std::size_t>(-1)) return false;
    if (is_default(m_files[i])) m_default.clear();
    m_files.erase(m_files.begin() + static_cast<std::ptrdiff_t>(i));
    return true;
}

bool List::is_default(const fs::path& f) const {
    if (m_default.empty()) return false;
    const std::size_t i = index_of(f);
    return i != static_cast<std::size_t>(-1) && m_files[i] == m_default;
}

void List::set_default(const fs::path& f) {
    if (f.empty()) { m_default.clear(); return; }
    const std::size_t i = index_of(f);
    if (i != static_cast<std::size_t>(-1)) m_default = m_files[i];
}

void List::insert(std::size_t at, const fs::path& f) {
    if (index_of(f) != static_cast<std::size_t>(-1)) return;
    at = std::min(at, m_files.size());
    m_files.insert(m_files.begin() + static_cast<std::ptrdiff_t>(at), f);
}

}  // namespace samson::container

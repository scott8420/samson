#include "archive/Profile.hpp"
#include "vault/Error.hpp"
#include "vault/Keyring.hpp"

#include <json.hpp>

#include <fnmatch.h>

#include <fstream>

namespace samson::archive {

namespace fs = std::filesystem;
using vault::Errc;
using vault::Error;
using nlohmann::ordered_json;

fs::path Profile::dir() { return vault::Keyring::default_path().parent_path() / "archives"; }

std::vector<std::string> Profile::default_excludes() {
    return {".cache", "node_modules", "*.o", ".Trash-*", "*.part", ".samson-*"};
}

std::uint64_t parse_size(const std::string& s) {
    if (s.empty()) throw Error(Errc::BadHeader, "empty size");
    std::size_t i = 0;
    std::uint64_t n = 0;
    try { n = std::stoull(s, &i); } catch (...) { throw Error(Errc::BadHeader, "bad size: " + s); }
    std::string unit = s.substr(i);
    std::uint64_t mul = 1;
    if (unit == "" || unit == "B") mul = 1;
    else if (unit == "K") mul = 1ull << 10;
    else if (unit == "M") mul = 1ull << 20;
    else if (unit == "G") mul = 1ull << 30;
    else throw Error(Errc::BadHeader, "bad size unit: " + s + " (use K, M or G)");
    return n * mul;
}

std::string format_size(std::uint64_t n) {
    for (auto [u, m] : {std::pair{'G', 1ull << 30}, {'M', 1ull << 20}, {'K', 1ull << 10}})
        if (n >= m && n % m == 0) return std::to_string(n / m) + u;
    return std::to_string(n);
}

Profile Profile::load(const fs::path& p) {
    std::ifstream f(p);
    if (!f) throw Error(Errc::Io, "no archive profile at " + p.string());
    Profile pr;
    try {
        auto j = ordered_json::parse(f);
        if (j.at("v").get<int>() != 1) throw Error(Errc::BadVersion, "profile version not recognised");
        pr.name = j.at("name").get<std::string>();
        for (const auto& s : j.at("sources")) pr.sources.emplace_back(s.get<std::string>());
        for (const auto& e : j.value("excludes", ordered_json::array())) pr.excludes.push_back(e.get<std::string>());
        pr.outbox = j.at("outbox").get<std::string>();
        if (j.contains("part_size")) pr.part_size = parse_size(j["part_size"].get<std::string>());
        pr.zstd_level = j.value("zstd_level", 3);
    } catch (const Error&) {
        throw;
    } catch (const std::exception& e) {
        throw Error(Errc::BadHeader, "profile " + p.string() + ": " + e.what());
    }
    // No sources is a valid profile (just made in the window); create() refuses it.
    if (pr.part_size < (1ull << 20)) throw Error(Errc::BadHeader, "part_size must be at least 1M");
    if (pr.zstd_level < 1 || pr.zstd_level > 19) throw Error(Errc::BadHeader, "zstd_level must be 1..19");
    return pr;
}

void Profile::save(const fs::path& p) const {
    ordered_json j;
    j["v"] = 1;
    j["name"] = name;
    j["sources"] = ordered_json::array();
    for (const auto& s : sources) j["sources"].push_back(s.string());
    j["excludes"] = excludes;
    j["outbox"] = outbox.string();
    j["part_size"] = format_size(part_size);
    j["zstd_level"] = zstd_level;
    fs::create_directories(p.parent_path());
    std::ofstream f(p);
    f << j.dump(2) << "\n";
    if (!f) throw Error(Errc::Io, "cannot write " + p.string());
}

bool Profile::excluded(const fs::path& rel) const {
    const std::string full = rel.generic_string();
    const std::string name = rel.filename().string();
    for (const auto& pat : excludes) {
        if (pat.find('/') == std::string::npos) {
            if (fnmatch(pat.c_str(), name.c_str(), FNM_PERIOD) == 0) return true;
        } else if (fnmatch(pat.c_str(), full.c_str(), FNM_PATHNAME | FNM_PERIOD) == 0) {
            return true;
        }
    }
    return false;
}

}  // namespace samson::archive

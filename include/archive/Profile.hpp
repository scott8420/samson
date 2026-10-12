#pragma once
// An archive PROFILE: what the yearly archive gathers and where it goes.
// One JSON file per profile, ~/.config/samson/archives/<name>.json --
// Scott edits it by hand or with `samson-cli archive init`.
//
//   {"v":1, "name":"yearly",
//    "sources":["/home/user/Documents", "/home/user/Pictures"],
//    "excludes":[".cache", "node_modules", "*.o", ".Trash-*"],
//    "outbox":"/home/user/Samson/outbox",
//    "part_size":"2G", "zstd_level":3}
//
// Excludes: a pattern without '/' matches any file or folder NAME at any
// depth ("node_modules", "*.o"); a pattern with '/' matches the path
// relative to its source ("Projects/old/*"). Excluded folders are not
// entered.

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace samson::archive {

struct Profile {
    std::string name;
    std::vector<std::filesystem::path> sources;
    std::vector<std::string> excludes;
    std::filesystem::path outbox;
    std::uint64_t part_size = 2ull << 30;   // 2 GiB
    int zstd_level = 3;
    bool operator==(const Profile&) const = default;   // a whole-record undo step compares these

    static std::filesystem::path dir();                       // ~/.config/samson/archives
    static Profile load(const std::filesystem::path& p);
    void save(const std::filesystem::path& p) const;
    static std::vector<std::string> default_excludes();

    // "excluded?" for a path relative to its source root.
    bool excluded(const std::filesystem::path& rel) const;
};

std::uint64_t parse_size(const std::string& s);              // "2G", "512M", "1048576"
std::string   format_size(std::uint64_t n);                  // 2147483648 -> "2G"

}  // namespace samson::archive

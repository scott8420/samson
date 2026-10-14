#include "catalog/Record.hpp"

#include <sys/stat.h>

namespace samson::catalog {

namespace fs = std::filesystem;

namespace {
std::string abs_str(const fs::path& p) {
    std::error_code ec;
    const fs::path a = fs::absolute(p, ec);
    return (ec ? p : a).lexically_normal().string();
}
std::int64_t mtime_of(const fs::path& p) {
    struct stat st{};
    return ::lstat(p.c_str(), &st) == 0 ? static_cast<std::int64_t>(st.st_mtime) : 0;
}
std::uint64_t size_of(const fs::path& p) {
    std::error_code ec;
    const auto n = fs::file_size(p, ec);
    return ec ? 0 : n;
}
std::vector<Member> members(const std::vector<archive::IndexEntry>& es) {
    std::vector<Member> out;
    out.reserve(es.size());
    for (const auto& e : es) out.push_back({e.path, e.type, e.size, e.mtime});
    return out;
}
}  // namespace

Entry file_entry(const fs::path& src, const fs::path& sealed, const vault::SealInfo& info, const std::string& by) {
    Entry e;
    e.kind = "file";
    e.name = src.filename().string();
    e.source = abs_str(src);
    e.sealed = abs_str(sealed);
    e.size = info.bytes;
    e.sealed_size = size_of(sealed);
    e.mtime = mtime_of(src);
    e.sha256 = vault::hex_encode(info.sha256);
    e.by = by;
    e.files = 1;
    return e;
}

Entry folder_entry(const fs::path& src, const fs::path& sealed, const archive::BundleResult& made, const std::string& by) {
    Entry e;
    e.kind = "folder";
    e.name = src.filename().string();
    e.source = abs_str(src);
    e.sealed = abs_str(sealed);
    e.size = made.bytes;
    e.sealed_size = size_of(sealed);
    e.mtime = mtime_of(src);
    e.by = by;
    e.files = made.files;
    e.dirs = made.dirs;
    e.links = made.links;
    e.members = members(made.entries);
    return e;
}

Entry archive_entry(const archive::CreateResult& r, const std::vector<fs::path>& sources, const std::string& by) {
    Entry e;
    e.kind = "archive";
    e.name = r.name;
    for (const auto& s : sources) e.source += (e.source.empty() ? "" : "; ") + abs_str(s);
    e.sealed = abs_str(r.dir);
    e.size = r.bytes_in;
    e.sealed_size = r.bytes_out;
    e.by = by;
    e.files = r.files;
    e.dirs = r.dirs;
    e.links = r.links;
    e.members = members(r.entries);
    return e;
}

std::string note(const Entry& e, const std::vector<vault::Recipient>& rs) noexcept {
    try { return record_quietly(default_paths(), e, rs); }
    catch (...) { return "catalog folder unknown"; }
}

}  // namespace samson::catalog

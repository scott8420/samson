#include "catalog/Record.hpp"
#include "hot/Hot.hpp"
#include "vault/Error.hpp"
#include "vault/Seal.hpp"
#include "archive/Archive.hpp"

#include <algorithm>
#include <cstdlib>

namespace samson::hot {

Paths paths_at(const fs::path& root) {
    return {root, root / "seal", root / "sealed", root / "seal-done"};
}

Paths default_paths() {
    if (const char* d = std::getenv("SAMSON_HOT_DIR"); d && *d) return paths_at(d);
    const char* home = std::getenv("HOME");
    return paths_at(fs::path(home && *home ? home : ".") / "Samson");
}

void ensure(const Paths& p) {
    fs::create_directories(p.seal);
    fs::create_directories(p.sealed);
    fs::create_directories(p.done);
    // Plaintext waits in seal/ and lives on in seal-done/: private.
    fs::permissions(p.seal, fs::perms::owner_all, fs::perm_options::replace);
    fs::permissions(p.done, fs::perms::owner_all, fs::perm_options::replace);
}

namespace {
bool under(const fs::path& child, const fs::path& parent) {
    auto c = child.begin(), p = parent.begin();
    for (; p != parent.end(); ++p, ++c) {
        if (p->empty()) continue;                  // trailing "/"
        if (c == child.end() || *c != *p) return false;
    }
    return true;
}
}  // namespace

bool inside_root(const fs::path& p, const Paths& hp) {
    std::error_code ec;
    const fs::path a = fs::weakly_canonical(fs::absolute(p, ec), ec);
    const fs::path s = fs::weakly_canonical(hp.root, ec);
    return !s.empty() && under(a, s);
}

bool inside_seal(const fs::path& p, const Paths& hp) {
    std::error_code ec;
    const fs::path a = fs::weakly_canonical(fs::absolute(p, ec), ec);
    const fs::path s = fs::weakly_canonical(hp.seal, ec);
    return !s.empty() && under(a, s);
}

std::string refuse_open_into_seal(const Paths& hp) {
    return "opened files can't go into the hot folder (" + hp.seal.string() +
           ") -- it would seal them again. Pick another folder, or leave -o off (RAM).";
}

bool skip_name(const std::string& n) {
    if (n.empty() || n[0] == '.' || n.back() == '~') return true;
    auto ends = [&](const char* e) {
        const std::string s(e);
        return n.size() >= s.size() && n.compare(n.size() - s.size(), s.size(), s) == 0;
    };
    return ends(".part") || ends(".crdownload") || ends(".tmp") || ends(".download") || ends(".smsn");
}

std::string files_word(std::size_t n) {
    return std::to_string(n) + (n == 1 ? " file" : " files");
}

std::string items_word(std::size_t files, std::size_t folders) {
    std::string s;
    if (folders) s = std::to_string(folders) + (folders == 1 ? " folder" : " folders");
    if (files || !folders) s += (s.empty() ? "" : " and ") + files_word(files);
    return s;
}

namespace {
// Move, or across disks copy-then-remove. On failure nothing is left at `to`.
bool move_original(const fs::path& from, const fs::path& to, std::string& why) {
    std::error_code ec;
    fs::rename(from, to, ec);
    if (!ec) return true;
    if (ec != std::errc::cross_device_link) { why = ec.message(); return false; }
    fs::copy(from, to, fs::copy_options::recursive | fs::copy_options::copy_symlinks, ec);
    if (ec) { why = "copy: " + ec.message(); std::error_code e2; fs::remove_all(to, e2); return false; }
    fs::remove_all(from, ec);
    if (ec) { why = "the copy is in seal-done, but the original could not be removed: " + ec.message(); return true; }
    return true;
}
}  // namespace

Result process(const fs::path& src, const Paths& p, const std::vector<vault::Recipient>& rs, const std::string& by) {
    Result r;
    r.in = src;
    std::error_code ec;
    const bool folder = fs::is_directory(fs::symlink_status(src, ec));
    const fs::path name = src.filename();
    const std::string tail = folder ? ".tar.zst.smsn" : ".smsn";

    // One name for both sides, so sealed/ and seal-done/ stay paired.
    fs::path pick;
    for (int k = 1; k < 10000; ++k) {
        fs::path cand = name;
        if (k > 1) {
            cand = folder ? fs::path(name.string() + " (" + std::to_string(k) + ")")
                          : fs::path(name.stem().string() + " (" + std::to_string(k) + ")" + name.extension().string());
        }
        const fs::path o = p.sealed / (cand.string() + tail);
        const fs::path part = p.sealed / (cand.string() + tail + ".part");
        if (!fs::exists(fs::symlink_status(o, ec)) && !fs::exists(fs::symlink_status(part, ec)) &&
            !fs::exists(fs::symlink_status(p.done / cand, ec))) {
            pick = cand;
            break;
        }
    }
    if (pick.empty()) { r.why = "no free name in sealed/"; return r; }
    r.out = p.sealed / (pick.string() + tail);
    r.kept = p.done / pick;

    catalog::Entry entry;
    try {
        fs::create_directories(p.sealed);
        if (folder) entry = catalog::folder_entry(src, r.out, archive::seal_folder(src, r.out, rs), by);
        else entry = catalog::file_entry(src, r.out, vault::seal_file_proved(src, r.out, rs), by);
    } catch (const std::exception& e) {
        r.why = e.what();
        return r;
    }
    fs::create_directories(p.done, ec);
    std::string why;
    if (!move_original(src, r.kept, why)) {
        // The original could not leave: take the seal back, so the two
        // never disagree about what is done.
        std::error_code ec2;
        fs::remove(r.out, ec2);
        r.why = "sealed, but the original could not be moved to seal-done (" + why + ")";
        return r;
    }
    r.ok = true;
    r.why = why;   // a note when the copy worked but the source stayed
    entry.kept = r.kept.string();
    r.catalog = catalog::note(entry, rs);
    return r;
}

// ── Watcher ─────────────────────────────────────────────────────────────────
bool Watcher::signature(const fs::path& item, Sig& out) {
    std::error_code ec;
    const auto st = fs::symlink_status(item, ec);
    if (ec) return false;
    if (fs::is_regular_file(st)) {
        out.size = fs::file_size(item, ec);
        if (ec) return false;
        out.mtime = fs::last_write_time(item, ec);
        out.count = 1;
        return !ec;
    }
    if (!fs::is_directory(st)) return false;
    Sig s;
    for (auto it = fs::recursive_directory_iterator(item, fs::directory_options::none, ec);
         !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
        const std::string n = it->path().filename().string();
        if (it->is_symlink(ec)) continue;
        if (!it->is_regular_file(ec)) {
            if (it->is_directory(ec)) {
                const auto t = fs::last_write_time(it->path(), ec);
                if (!ec && t > s.mtime) s.mtime = t;
            }
            continue;
        }
        // Something still arriving inside: not yet.
        if (n.size() > 5 && (n.compare(n.size() - 5, 5, ".part") == 0)) return false;
        if (n.size() > 11 && n.compare(n.size() - 11, 11, ".crdownload") == 0) return false;
        if (n.rfind(".goutputstream-", 0) == 0) return false;
        ++s.count;
        s.size += it->file_size(ec);
        const auto t = it->last_write_time(ec);
        if (t > s.mtime) s.mtime = t;
    }
    if (ec) return false;                 // unreadable: leave it, say nothing
    if (s.count == 0) return false;       // an empty folder (or one just made): wait
    out = s;
    return true;
}

std::vector<fs::path> Watcher::ready(std::chrono::milliseconds settle) {
    const auto now = std::chrono::steady_clock::now();
    std::vector<fs::path> out;
    std::set<fs::path> present;
    std::error_code ec;
    for (fs::directory_iterator it(m_p.seal, ec), end; !ec && it != end; it.increment(ec)) {
        const fs::path f = it->path();
        const std::string n = f.filename().string();
        if (it->is_symlink(ec)) continue;
        const bool dir = it->is_directory(ec);
        if (!dir && n.size() > 5 && n.compare(n.size() - 5, 5, ".smsn") == 0 && n[0] != '.') {
            if (m_smsn_told.insert(f).second) m_smsn_new.insert(f);
            continue;
        }
        if (dir ? (n.empty() || n[0] == '.') : skip_name(n)) continue;
        if (!dir && !it->is_regular_file(ec)) continue;
        Sig sig;
        // Empty, or still arriving (.part inside): inotify wakes us when it changes.
        if (!signature(f, sig)) continue;
        if (auto fit = m_failed.find(f); fit != m_failed.end()) {
            if (fit->second == sig) continue;   // unchanged since it failed
            m_failed.erase(fit);
        }
        present.insert(f);
        if (settle.count() == 0) { out.push_back(f); continue; }
        auto sit = m_seen.find(f);
        if (sit == m_seen.end() || !(sit->second.sig == sig)) {
            m_seen[f] = {sig, now};
            continue;
        }
        if (now - sit->second.first >= settle) out.push_back(f);
    }
    for (auto it = m_seen.begin(); it != m_seen.end();)
        it = present.count(it->first) ? std::next(it) : m_seen.erase(it);
    for (const auto& f : out) m_seen.erase(f);
    std::sort(out.begin(), out.end());
    return out;
}

void Watcher::failed(const fs::path& f) {
    Sig sig;
    if (signature(f, sig)) m_failed[f] = sig;
}

std::vector<fs::path> Watcher::take_already_sealed() {
    std::vector<fs::path> v(m_smsn_new.begin(), m_smsn_new.end());
    m_smsn_new.clear();
    return v;
}

std::size_t Watcher::waiting() const {
    std::size_t n = 0;
    std::error_code ec;
    for (fs::directory_iterator it(m_p.seal, ec), end; !ec && it != end; it.increment(ec)) {
        const std::string name = it->path().filename().string();
        const bool dir = it->is_directory(ec);
        if (dir ? (name.empty() || name[0] == '.') : skip_name(name)) continue;
        Sig sig;
        if (dir && !signature(it->path(), sig)) continue;   // empty: nothing to seal yet
        ++n;
    }
    return n;
}

}  // namespace samson::hot

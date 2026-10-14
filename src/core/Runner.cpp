#include "core/Runner.hpp"
#include "prefs/Settings.hpp"
#include "catalog/Record.hpp"
#include "vault/Error.hpp"
#include "vault/Seal.hpp"

#include <cstdlib>

namespace samson::core {

namespace fs = std::filesystem;

Runner::~Runner() { cancel(); join(); }

void Runner::join() { if (m_thread.joinable()) m_thread.join(); }

void Runner::post(RunEvent e) {
    {
        std::lock_guard<std::mutex> g(m_mu);
        m_events.push_back(std::move(e));
    }
    if (m_wake) m_wake();
}

std::vector<RunEvent> Runner::drain() {
    std::lock_guard<std::mutex> g(m_mu);
    std::vector<RunEvent> out;
    out.swap(m_events);
    return out;
}

void Runner::start(std::vector<Job> jobs, std::vector<vault::Recipient> rs, const vault::Identity* id,
                   fs::path open_dir, std::function<void()> wake) {
    join();
    m_cancel = false;
    m_running = true;
    m_wake = std::move(wake);
    m_thread = std::thread(&Runner::work, this, std::move(jobs), std::move(rs), id, std::move(open_dir));
}

void Runner::run_task(std::function<std::string()> fn, std::function<void()> wake) {
    join();
    m_cancel = false;
    m_running = true;
    m_wake = std::move(wake);
    m_thread = std::thread([this, fn = std::move(fn)] {
        RunEvent e{RunEvent::Type::Finished, "", "", ""};
        try { e.msg = fn(); }
        catch (const std::exception& ex) { e.type = RunEvent::Type::Failed; e.msg = ex.what(); }
        m_running = false;
        post(std::move(e));
    });
}

fs::path default_open_dir() {
    const char* rt = std::getenv("XDG_RUNTIME_DIR");
    if (!rt || !*rt) return {};
    fs::path d = fs::path(rt) / "samson" / "open";
    std::error_code ec;
    fs::create_directories(d, ec);
    fs::permissions(d, fs::perms::owner_all, fs::perm_options::replace, ec);
    return d;
}

fs::path free_name(const fs::path& dir, const std::string& name) {
    fs::path p = dir / name;
    if (!fs::exists(p)) return p;
    // "taxes.tar.gz" -> stem "taxes.tar", ext ".gz": good enough to read.
    const fs::path n(name);
    const std::string stem = n.stem().string(), ext = n.extension().string();
    for (int k = 2;; ++k) {
        p = dir / (stem + " (" + std::to_string(k) + ")" + ext);
        if (!fs::exists(p)) return p;
    }
}

void Runner::work(std::vector<Job> jobs, std::vector<vault::Recipient> rs, const vault::Identity* id,
                  fs::path open_dir) {
    int sealed = 0, opened = 0, failed = 0, skipped = 0;
    for (const auto& j : jobs) {
        if (m_cancel) { ++skipped; continue; }
        post({RunEvent::Type::Started, j.id, "", ""});
        try {
            if (j.kind == files::Kind::Seal) {
                fs::path out = j.path;
                out += ".smsn";
                if (fs::exists(out)) throw vault::Error(vault::Errc::Io, "already sealed: " + out.filename().string() + " exists");
                // s014: Preferences -> Sealing "Check each seal" (default on) --
                // read back and compared, as the hot folder and the CLI do.
                const auto info = prefs::load().prove_window_seals ? vault::seal_file_proved(j.path, out, rs)
                                                                   : vault::seal_file(j.path, out, rs);
                ++sealed;
                // s012 (M8): the catalog entry -- quiet, the seal stands either way.
                catalog::note(catalog::file_entry(j.path, out, info, "window"), rs);
                post({RunEvent::Type::Done, j.id, out.string(), ""});
            } else {
                if (!id) throw vault::Error(vault::Errc::NoKey, "no key unlocked");
                if (open_dir.empty()) throw vault::Error(vault::Errc::Io, "nowhere to open to");
                fs::path name = fs::path(j.path).filename();
                name.replace_extension();   // drop ".smsn"
                const fs::path out = free_name(open_dir, name.string());
                vault::open_file(j.path, out, {id});
                ++opened;
                post({RunEvent::Type::Done, j.id, out.string(), ""});
            }
        } catch (const std::exception& e) {
            ++failed;
            post({RunEvent::Type::Failed, j.id, "", e.what()});
        }
    }
    std::string s;
    auto part = [&](int n, const char* what) {
        if (!n) return;
        if (!s.empty()) s += ", ";
        s += std::to_string(n) + " " + what;
    };
    part(sealed, "sealed");
    part(opened, "opened");
    part(failed, "failed");
    part(skipped, "not started (cancelled)");
    m_running = false;
    post({RunEvent::Type::Finished, "", "", s.empty() ? "nothing to do" : s});
}

}  // namespace samson::core

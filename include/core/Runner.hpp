#pragma once
// Runner -- seals and opens the listed files on a worker thread, so the
// window stays live during a 2 GB seal. GTK-free: it reports by EVENTS the
// UI drains on its own thread (a Glib::Dispatcher wakes it). The UI never
// touches the Identity while a run holds it.
//
//   seal  FILE          -> FILE.smsn beside it (refuses if that exists)
//   open  FILE.smsn     -> open_dir/FILE, "FILE (2)" if the name is taken
//                          (open_dir is tmpfs by default: RULES)

#include "core/Files.hpp"
#include "vault/Keys.hpp"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace samson::core {

struct Job {
    std::string id;      // the Files id (the row)
    std::string path;
    files::Kind kind;
};

struct RunEvent {
    enum class Type { Started, Done, Failed, Touch, Finished, Progress };
    Type type;
    std::string id;      // empty for Touch / Finished / Progress
    std::string out;     // Done: what was written
    std::string msg;     // Failed: why; Finished: summary; Progress: what (may be "")
    std::uint64_t n = 0; // Progress: bytes so far
};

class Runner {
public:
    ~Runner();
    // Starts the worker. `id` may be null when nothing is to be opened.
    // `wake` is called (from the worker) whenever events are waiting.
    void start(std::vector<Job> jobs, std::vector<vault::Recipient> rs, const vault::Identity* id,
               std::filesystem::path open_dir, std::function<void()> wake);
    // A one-off task on the worker (the key test: an ECDH that waits for a
    // touch must not freeze the window). Posts Finished{msg} or Failed{msg}.
    void run_task(std::function<std::string()> fn, std::function<void()> wake);
    std::vector<RunEvent> drain();
    void post(RunEvent e);          // thread-safe; the touch prompt uses it
    void cancel() { m_cancel = true; }   // stops between files
    bool running() const { return m_running; }
    void join();
private:
    void work(std::vector<Job> jobs, std::vector<vault::Recipient> rs, const vault::Identity* id,
              std::filesystem::path open_dir);
    std::thread m_thread;
    std::mutex m_mu;
    std::vector<RunEvent> m_events;
    std::function<void()> m_wake;
    std::atomic<bool> m_cancel{false}, m_running{false};
};

// "/run/user/1000/samson/open" (0700), or "" when there is no runtime dir.
std::filesystem::path default_open_dir();
// A name in `dir` not yet taken: "a.pdf", then "a (2).pdf", "a (3).pdf"...
std::filesystem::path free_name(const std::filesystem::path& dir, const std::string& name);

}  // namespace samson::core

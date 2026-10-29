#pragma once
// samsond's D-Bus face for the GNOME tile (M7, s011). Session bus:
//
//   name       io.github.example.Samson.Daemon
//   object     /io/github/example/Samson/Daemon
//   interface  io.github.example.Samson.Daemon1
//
//   properties (PropertiesChanged on every change)
//     KeysReady   b      the keyring can seal (2 YubiKeys + paper)
//     KeysNote    s      why not, in plain words ("" when ready)
//     HotWaiting  u      items in ~/Samson/seal not sealed yet
//     Sealing     b      a seal is running now
//     LastSeal    s      "2 files at 18:40" ("" until the first)
//     Containers  a(ssssb)  (file, name, state, mount, is_default) in list
//                       order; state: open | unlocked | locked | missing |
//                       unknown (no udisks)
//     AnyOpen     b      at least one container is attached
//     Passwords   s      s020: "" (none yet) | "locked" | "until HH:MM" (the lease)
//
//   methods
//     Lock(s file)          unmount + lock + detach; a D-Bus error with the
//                           plain words if it will not (a file in use)
//     LockAll() -> (as)     every open one; returns "Name: why" for each
//                           that would not lock (a notification says so too);
//                           ends the catalog AND the passwords leases (s020)
//     Refresh()             re-read containers.json and udisks now
//
// Opening a container is NOT here: it needs the PIN, so the tile asks the
// Samson app (app.open-container), which brings up its own PIN dialog.
// The bus runs on its own thread and GMainContext; the hot-folder loop only
// hands it numbers. Nothing secret crosses the bus (paths and counts).

#include <functional>
#include <memory>
#include <string>

namespace samsond {

struct HotStatus {
    bool keys_ready = false;
    std::string keys_note;
    unsigned waiting = 0;
    bool sealing = false;
    std::string last_seal;
    bool operator==(const HotStatus&) const = default;
};

class Bus {
public:
    // `notify(summary, body)`: a desktop notification (samsond's own).
    explicit Bus(std::function<void(const std::string&, const std::string&)> notify);
    ~Bus();
    Bus(const Bus&) = delete;
    Bus& operator=(const Bus&) = delete;

    void start();                         // owns the name; returns at once
    void set_hot(const HotStatus& s);     // any thread
private:
    struct Impl;
    std::unique_ptr<Impl> m;
};

}  // namespace samsond

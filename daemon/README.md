# samsond (M6, s009)

systemd --user service. Watches `~/Samson/seal/` (inotify, sub-folders
too). A dropped file, once it has stopped changing (3 s), is sealed to both
YubiKeys + the paper key into `~/Samson/sealed/`, PROVEN -- re-read from
disk and compared with the original -- and only then is the original moved
to `~/Samson/seal-done/`. A dropped FOLDER is one item: bundled into a
tar.zst first and sealed as `FOLDER.tar.zst.smsn`, proven entry by entry,
the whole folder moved to `seal-done/` (Scott, s009). A taken name gets
" (2)" on both sides; nothing is overwritten. No PIN, no touch: sealing
needs only the public keys. It never opens anything.

- Keys not set up: the files wait; one notification says so.
- A failed file stays in `seal/` and is not retried until it changes.
- `.smsn`, hidden, `.part` / `.crdownload` / `.tmp` files are left alone;
  an empty folder waits (it may be filling).
- The journal says whether each notification was delivered, or why not
  (s009 log mode -- Scott saw none at first).
- `samsond --once` seals what is there and exits.
- The logic is `src/hot/Hot.cpp` (`samson_hot`), shared with `samson-cli hot status`.

The D-Bus API for the Quick Settings tile comes with M7.

## The tile's D-Bus face (M7, s011)

`Bus.cpp`: samsond also owns `io.github.example.Samson.Daemon` on the
session bus (object `/io/github/example/Samson/Daemon`, interface
`io.github.example.Samson.Daemon1`) for the GNOME tile: status properties
(KeysReady, KeysNote, HotWaiting, Sealing, LastSeal, Containers, AnyOpen)
with PropertiesChanged, and Lock(s) / LockAll() / Refresh(). Opening a
container is NOT here -- it needs the PIN, so the tile asks the app. Try it:

    gdbus call --session -d io.github.example.Samson.Daemon \
      -o /io/github/example/Samson/Daemon \
      -m org.freedesktop.DBus.Properties.GetAll io.github.example.Samson.Daemon1

`--once` does not start the bus.

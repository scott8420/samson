# Nautilus integration (M6, s009)

Right-click -> **Scripts** -> **Seal with Samson** / **Open with Samson**.
Nautilus's own Scripts feature (`~/.local/share/nautilus/scripts/`): no
plugin, no extra package, works with Scott's patched Nautilus under
/usr/local.

- `seal-with-samson.sh.in` -- like the hot folder (Scott, s009): the seal
  goes into `~/Samson/sealed` (a folder as ONE `FOLDER.tar.zst.smsn`), the
  original into `~/Samson/seal-done` once the seal is checked; a
  notification says where. `.smsn` files and anything under `~/Samson`
  are left alone. (`samson-cli hot seal PATH...` does the work.)
- `open-with-samson.sh.in` -- hands `.smsn` files to the window; the PIN is
  asked at once; opened files go to RAM, never into the hot folder.

`tools/install-desktop.sh` fills in `@BIN@` (the build folder) and installs
them; `--uninstall` takes them out. Re-run it if the project folder moves.

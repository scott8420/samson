# systemd user unit (M6, s009)

`samsond.service.in` -> `~/.config/systemd/user/samsond.service`, filled in
and enabled by `tools/install-desktop.sh` (starts at login, restarts if it
fails). Logs: `journalctl --user -u samsond` -- counts only, never file
names.

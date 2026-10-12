# samsond (M6)

systemd --user daemon. Watches `~/Samson/seal/` (inotify) and seals into
`~/Samson/sealed/`; plaintext side of opens on tmpfs. Exposes a small
D-Bus API (status, lock-all, mount default container, run archive) for
the tile and the Nautilus menu.

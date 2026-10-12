# samson-cli

Every Samson feature without the GUI, and the recovery path of last resort.
Thin over `samson_vault`.

```
samson-cli keys list
samson-cli keys add-recovery [--label Paper]        prints the paper code; you type it back
samson-cli keys add-yubikey --serial N [--label L]  after tools/yubikey-setup.sh
samson-cli keys remove FINGERPRINT
samson-cli keys test [--recovery]                   every key you can reach opens a test seal
samson-cli seal FILE...                             -> FILE.smsn beside it
samson-cli open FILE.smsn... [--recovery] [-o DIR]  default DIR: /run/user/UID/samson/open (tmpfs)
samson-cli inspect FILE.smsn...                     which keys a file is sealed to

samson-cli archive init NAME --outbox DIR [--part-size 2G] SOURCE...
samson-cli archive show NAME                        profile: ~/.config/samson/archives/NAME.json
samson-cli archive create NAME                      -> OUTBOX/NAME-YYYY-MM-DD/
samson-cli archive verify DIR [--deep]              hashes (no key); --deep decrypts and walks
samson-cli archive list DIR [GLOB...]               the sealed file listing
samson-cli archive restore DIR -o OUT [GLOB...]     all, or matching paths
```

`--recovery` works wherever a key is needed.

Global: `--keyring PATH` (default `~/.config/samson/keyring.json`),
`--module PATH` (default: libykcs11).


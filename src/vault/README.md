# samson_vault (M1-M3)

The crypto library. GTK-free by build graph: links OpenSSL and nothing
from gtkmm. Headers go in `include/vault/`.

Planned units: `Format` (header, stanzas, MAC), `Stream` (chunked
AES-256-GCM seal/open), `Recipient` (P-256 software key in M1,
PIV via pkcs11-provider in M2, recovery key), `Archive` (tar | zstd |
seal | split, manifest, verify).

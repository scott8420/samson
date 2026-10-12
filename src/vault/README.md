# samson_vault

The crypto library. GTK-free and spdlog-free by build graph: OpenSSL 3 is
its only dependency. Spec: `docs/FORMAT.md`. Headers: `include/vault/`.

| Unit | What |
|---|---|
| `Bytes` | `Bytes`, self-wiping `Secret`, strict base64, hex |
| `Error` | `vault::Error` + `Errc` (one code per failure mode) |
| `Crypto` | EVP wrappers: random, HKDF, HMAC, SHA-256, AES-256-GCM |
| `Keys` | `PublicKey` (SEC1, fingerprint), `Identity` (ECDH), `SoftwareKey` |
| `Format` | header JSON write / strict parse, constants mirroring FORMAT.md |
| `Seal` | policy, seal/open streams, fail-closed file helpers, `inspect` |
| `Pkcs11` | libykcs11 via dlopen: tokens, public keys, `TokenIdentity` (ECDH on the YubiKey) |
| `Recovery` | the paper code: 56 chars, checksum, forgiving reader |
| `Keyring` | the three public keys, `~/.config/samson/keyring.json` |

M3 adds `Archive`.

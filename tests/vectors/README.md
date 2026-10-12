# Test vectors -- format v1 (written s002)

Known-answer sealed files and the TEST keys that open them. Written once
by `samson_vectorgen` (which refuses to overwrite) and never regenerated:
their job is to prove that files sealed today still open after every
later change. `samson_vault_selftest` opens each with all three keys and
checks the SHA-256; `reference_open.py --vectors` does the same from the
spec alone.

Plaintext rule: byte i = (i * 31 + 7) mod 251. Sizes: 0, 5, 65536
(exactly one full chunk), 65537, 196608 (three full chunks).

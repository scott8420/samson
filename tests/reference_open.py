#!/usr/bin/env python3
"""reference_open.py -- a second, independent Samson v1 opener.

Written from docs/FORMAT.md alone (not from the C++), using Python's
`cryptography` package. Two jobs:

  1. Test oracle: if this and samson_vault both open the vectors, the spec
     says what the code does.
  2. Last-resort recovery: with this file, Python and a private key in PEM
     (the paper recovery key, typed back in), a sealed file opens without
     Samson.

  reference_open.py --paper IN.smsn OUT       open with the paper recovery code
                                               (typed at the prompt, not echoed)
  reference_open.py KEY.pem IN.smsn OUT        open with a PEM private key
  reference_open.py --vectors DIR              check every vector in DIR

Fedora: sudo dnf install python3-cryptography
"""
import base64, hashlib, hmac, json, os, struct, sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidTag

MAGIC = b"SAMSON/1\n"
CHUNK = 65536
TAG = 16


class OpenError(Exception):
    pass


def hkdf(ikm, salt, info, n=32):
    return HKDF(algorithm=hashes.SHA256(), length=n, salt=salt or None, info=info).derive(ikm)


def compressed(pub):
    return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)


def b64(s):
    return base64.b64decode(s, validate=True)


def open_bytes(data, priv):
    if not data.startswith(MAGIC):
        raise OpenError("not-samson" if not data.startswith(b"SAMSON/") else "bad-version")
    nl = data.index(b"\n", len(MAGIC))
    line = data[len(MAGIC):nl]
    head = json.loads(line)
    if head.get("v") != 1:
        raise OpenError("bad-version")
    mac = data[nl + 1:nl + 33]
    nonce = data[nl + 33:nl + 49]
    payload = data[nl + 49:]

    me = compressed(priv.public_key())
    fp = hashlib.sha256(me).digest()[:8].hex()
    file_key = None
    for st in head["stanzas"]:
        if st["t"] not in ("piv-p256", "recovery-p256") or st["fp"] != fp:
            continue
        epk = b64(st["epk"])
        shared = priv.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), epk))
        wk = hkdf(shared, epk + me, b"samson/1 p256 wrap")
        try:
            file_key = AESGCM(wk).decrypt(b"\0" * 12, b64(st["wk"]), None)
            break
        except InvalidTag:
            continue
    if file_key is None:
        raise OpenError("no-key")

    mac_key = hkdf(file_key, b"", b"samson/1 header")
    if not hmac.compare_digest(hmac.new(mac_key, MAGIC + line + b"\n", hashlib.sha256).digest(), mac):
        raise OpenError("header-mac")

    pk = AESGCM(hkdf(file_key, nonce, b"samson/1 payload"))
    out, i, pos = [], 0, 0
    while True:
        ct = payload[pos:pos + CHUNK + TAG]
        if len(ct) < TAG:
            raise OpenError("truncated")
        pos += len(ct)
        final = pos == len(payload)
        n12 = i.to_bytes(11, "big") + (b"\x01" if final else b"\x00")
        try:
            pt = pk.decrypt(n12, ct, None)
        except InvalidTag:
            raise OpenError("corrupt")
        if final and not pt and i > 0:
            raise OpenError("corrupt")
        out.append(pt)
        if final:
            return b"".join(out)
        i += 1


def key_from_paper(text):
    """The recovery code (FORMAT.md, "Paper recovery code") -> private key."""
    s = "".join(c for c in text.upper() if c not in " -\t\r\n")
    s = s.replace("0", "O").replace("1", "I").replace("8", "B")
    if len(s) != 56:
        raise OpenError("recovery code has %d characters, expected 56" % len(s))
    p = base64.b32decode(s)
    if hashlib.sha256(p[:33]).digest()[:2] != p[33:35]:
        raise OpenError("recovery code checksum fails -- a group is mistyped")
    if p[0] != 1:
        raise OpenError("recovery code version not recognised")
    return ec.derive_private_key(int.from_bytes(p[1:33], "big"), ec.SECP256R1())


def load_key(path):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def check_vectors(d):
    with open(os.path.join(d, "manifest.json")) as f:
        m = json.load(f)
    keys = [load_key(os.path.join(d, k["file"])) for k in m["keys"]]
    bad = 0
    for v in m["vectors"]:
        with open(os.path.join(d, v["file"]), "rb") as f:
            data = f.read()
        for k in keys:
            pt = open_bytes(data, k)
            rule = bytes((i * 31 + 7) % 251 for i in range(v["size"]))
            ok = len(pt) == v["size"] and hashlib.sha256(pt).hexdigest() == v["sha256"] and pt == rule
            bad += not ok
        print(("ok  " if not bad else "BAD ") + v["file"])
    return bad


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--vectors":
        sys.exit(1 if check_vectors(sys.argv[2]) else 0)
    if len(sys.argv) != 4:
        print(__doc__)
        sys.exit(2)
    key, src, dst = sys.argv[1:]
    if key == "--paper":
        if sys.stdin.isatty():
            import getpass
            text = getpass.getpass("Recovery code (from the paper): ")
        else:
            text = sys.stdin.readline()
        try:
            priv = key_from_paper(text)
        except OpenError as e:
            sys.exit("cannot open: " + str(e))
    else:
        priv = load_key(key)
    if os.path.exists(dst):
        sys.exit("refusing: output exists")
    with open(src, "rb") as f:
        try:
            pt = open_bytes(f.read(), priv)
        except OpenError as e:
            sys.exit("cannot open: " + str(e))
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pt)

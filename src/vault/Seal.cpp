#include "vault/Seal.hpp"
#include "vault/Crypto.hpp"
#include "vault/Error.hpp"
#include "vault/Format.hpp"
#include "vault/Keyring.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <istream>
#include <ostream>
#include <set>

namespace samson::vault {

namespace fs = std::filesystem;
using namespace format;

// ── policy ──────────────────────────────────────────────────────────────────
void check_policy(const std::vector<Recipient>& rs, const Policy& p) {
    std::set<Bytes> seen;
    int piv = 0, rec = 0;
    for (const auto& r : rs) {
        if (!seen.insert(r.key.sec1()).second)
            throw Error(Errc::Policy, "the same key is listed twice");
        if (r.kind == KeyKind::Piv) ++piv;
        else if (r.kind == KeyKind::Recovery) ++rec;
    }
    if (piv < p.min_piv || rec < p.min_recovery)
        throw Error(Errc::Policy,
                    "seal refused: needs " + std::to_string(p.min_piv) + " YubiKey and " +
                    std::to_string(p.min_recovery) + " recovery recipient(s), got " +
                    std::to_string(piv) + " and " + std::to_string(rec));
    // s018: every recipient must be one of the pinned keys (keypin::install).
    if (const auto& g = keyring_hooks().guard) g(rs);
}

namespace {

// ── small stream helpers ────────────────────────────────────────────────────
std::size_t read_full(std::istream& in, std::uint8_t* p, std::size_t n) {
    std::size_t got = 0;
    while (got < n && in) {
        in.read(reinterpret_cast<char*>(p + got), static_cast<std::streamsize>(n - got));
        got += static_cast<std::size_t>(in.gcount());
    }
    if (in.bad()) throw Error(Errc::Io, "read failed");
    return got;
}
void write_all(std::ostream& out, const std::uint8_t* p, std::size_t n) {
    out.write(reinterpret_cast<const char*>(p), static_cast<std::streamsize>(n));
    if (!out) throw Error(Errc::Io, "write failed");
}
bool at_eof(std::istream& in) {
    return in.peek() == std::char_traits<char>::eof();
}

void chunk_nonce(std::uint64_t i, bool final, std::uint8_t n[crypto::kGcmNonce]) {
    std::memset(n, 0, crypto::kGcmNonce);
    for (int k = 0; k < 8; ++k) n[10 - k] = static_cast<std::uint8_t>(i >> (8 * k));   // 11-byte BE
    n[11] = final ? 1 : 0;
}

Bytes concat(const Bytes& a, const Bytes& b) { Bytes o(a); o.insert(o.end(), b.begin(), b.end()); return o; }

const std::uint8_t kZeroNonce[crypto::kGcmNonce] = {};

Secret wrap_key(const Secret& shared, const Bytes& epk, const Bytes& recipient) {
    return crypto::hkdf_sha256(shared.data(), shared.size(), concat(epk, recipient), kInfoWrap, 32);
}

Bytes header_mac(const Secret& file_key, const std::string& line) {
    Secret k = crypto::hkdf_sha256(file_key.data(), file_key.size(), {}, kInfoHeader, 32);
    std::string m(kMagic, kMagicLen);
    m += line;
    m += '\n';
    return crypto::hmac_sha256(k, reinterpret_cast<const std::uint8_t*>(m.data()), m.size());
}

// What a reader has after the header: the parsed parts, before any key.
struct Head {
    std::string line;
    std::vector<Stanza> stanzas;
    Bytes mac, nonce;
};

Head read_head(std::istream& in, bool want_tail) {
    std::uint8_t magic[kMagicLen];
    const std::size_t n = read_full(in, magic, kMagicLen);
    if (n != kMagicLen || std::memcmp(magic, kMagic, kMagicLen) != 0) {
        if (n >= 7 && std::memcmp(magic, "SAMSON/", 7) == 0)
            throw Error(Errc::BadVersion, "a Samson file of a version this build does not read");
        throw Error(Errc::NotSamson, "not a Samson sealed file");
    }
    Head h;
    for (;;) {
        const int c = in.get();
        if (c == std::char_traits<char>::eof()) throw Error(Errc::Truncated, "header cut off");
        if (c == '\n') break;
        h.line += static_cast<char>(c);
        if (h.line.size() > kMaxHeader) throw Error(Errc::BadHeader, "header too long");
    }
    h.stanzas = parse_header(h.line);
    if (want_tail) {
        h.mac.resize(kMacLen);
        h.nonce.resize(kPayloadNonce);
        if (read_full(in, h.mac.data(), kMacLen) != kMacLen ||
            read_full(in, h.nonce.data(), kPayloadNonce) != kPayloadNonce)
            throw Error(Errc::Truncated, "header cut off");
    }
    return h;
}

Secret find_file_key(const Head& h, const std::vector<const Identity*>& ids) {
    for (const auto& s : h.stanzas) {
        if (!format::known_stanza(s.type)) continue;   // future types
        for (const Identity* id : ids) {
            if (!id || id->public_key().fingerprint() != s.fp) continue;
            PublicKey epk = PublicKey::from_sec1(s.epk);
            Secret shared = id->ecdh(epk);
            Secret wk = wrap_key(shared, s.epk, id->public_key().sec1());
            Secret fk;
            if (crypto::gcm_open(wk, kZeroNonce, s.wk.data(), s.wk.size(), fk) && fk.size() == kFileKey)
                return fk;
        }
    }
    throw Error(Errc::NoKey, "none of the available keys opens this file");
}

}  // namespace

// ── seal ────────────────────────────────────────────────────────────────────
SealWriter::SealWriter(std::ostream& out, const std::vector<Recipient>& rs, const Policy& p,
                       Secret* keep)
    : m_out(out), m_buf(kChunk) {
    check_policy(rs, p);

    Secret file_key(kFileKey);
    crypto::random(file_key.data(), file_key.size());
    if (keep) *keep = Secret(file_key.data(), file_key.size());

    std::vector<Stanza> stanzas;
    for (const auto& r : rs) {
        auto eph = SoftwareKey::generate();
        Secret shared = eph->ecdh(r.key);
        Secret wk = wrap_key(shared, eph->public_key().sec1(), r.key.sec1());
        stanzas.push_back({stanza_type(r.kind), r.key.fingerprint(), eph->public_key().sec1(),
                           crypto::gcm_seal(wk, kZeroNonce, file_key.data(), file_key.size())});
    }
    const std::string line = header_json(stanzas);
    const Bytes mac = header_mac(file_key, line);
    const Bytes nonce = crypto::random_bytes(kPayloadNonce);

    write_all(m_out, reinterpret_cast<const std::uint8_t*>(kMagic), kMagicLen);
    write_all(m_out, reinterpret_cast<const std::uint8_t*>(line.data()), line.size());
    write_all(m_out, reinterpret_cast<const std::uint8_t*>("\n"), 1);
    write_all(m_out, mac.data(), mac.size());
    write_all(m_out, nonce.data(), nonce.size());

    m_key = crypto::hkdf_sha256(file_key.data(), file_key.size(), nonce, kInfoPayload, 32);
}

SealWriter::~SealWriter() = default;

void SealWriter::emit(bool final) {
    std::uint8_t n12[crypto::kGcmNonce];
    chunk_nonce(m_index++, final, n12);
    const Bytes ct = crypto::gcm_seal(m_key, n12, m_buf.data(), m_fill);
    write_all(m_out, ct.data(), ct.size());
    m_fill = 0;
}

void SealWriter::write(const std::uint8_t* p, std::size_t n) {
    if (m_done) throw Error(Errc::Io, "write after finish");
    m_in += n;
    while (n) {
        // A full buffer is only emitted (as non-final) once more data
        // arrives -- so a full LAST chunk is still flagged final.
        if (m_fill == kChunk) emit(false);
        const std::size_t take = std::min(n, kChunk - m_fill);
        std::memcpy(m_buf.data() + m_fill, p, take);
        m_fill += take;
        p += take;
        n -= take;
    }
}

void SealWriter::finish() {
    if (m_done) return;
    emit(true);   // an empty input is one empty final chunk
    m_done = true;
    m_key.wipe();
    m_out.flush();
    if (!m_out) throw Error(Errc::Io, "write failed");
}

void seal_stream(std::istream& in, std::ostream& out,
                 const std::vector<Recipient>& rs, const Policy& p) {
    SealWriter w(out, rs, p);
    Secret buf(kChunk);
    for (;;) {
        const std::size_t n = read_full(in, buf.data(), kChunk);
        if (n) w.write(buf.data(), n);
        if (n < kChunk) break;
    }
    w.finish();
}

// ── open ────────────────────────────────────────────────────────────────────
OpenReader::OpenReader(std::istream& in, const std::vector<const Identity*>& ids)
    : m_in(in), m_ct(kChunk + crypto::kGcmTag), m_pt(kChunk) {
    const Head h = read_head(in, true);
    Secret file_key = find_file_key(h, ids);
    if (!crypto::ct_equal(header_mac(file_key, h.line), h.mac))
        throw Error(Errc::HeaderMac, "header does not authenticate");
    m_key = crypto::hkdf_sha256(file_key.data(), file_key.size(), h.nonce, kInfoPayload, 32);
}

OpenReader::OpenReader(std::istream& in, const Secret& file_key)
    : m_in(in), m_ct(kChunk + crypto::kGcmTag), m_pt(kChunk) {
    const Head h = read_head(in, true);
    if (!crypto::ct_equal(header_mac(file_key, h.line), h.mac))
        throw Error(Errc::HeaderMac, "header does not authenticate");
    m_key = crypto::hkdf_sha256(file_key.data(), file_key.size(), h.nonce, kInfoPayload, 32);
}

OpenReader::~OpenReader() = default;

bool OpenReader::next_chunk() {
    if (m_final) return false;
    const std::size_t full = kChunk + crypto::kGcmTag;
    const std::size_t n = read_full(m_in, m_ct.data(), full);
    if (n < crypto::kGcmTag) throw Error(Errc::Truncated, "payload ends before the final chunk");
    const bool eof = n < full || at_eof(m_in);
    std::uint8_t n12[crypto::kGcmNonce];
    chunk_nonce(m_index, eof, n12);
    if (!crypto::gcm_open_into(m_key, n12, m_ct.data(), n, m_pt.data())) {
        // Tell truncation and appended data apart from damage: the same
        // chunk authenticates under the OTHER flag.
        chunk_nonce(m_index, !eof, n12);
        if (n == full && crypto::gcm_open_into(m_key, n12, m_ct.data(), n, m_pt.data()))
            throw eof ? Error(Errc::Truncated, "payload ends before the final chunk")
                      : Error(Errc::TrailingData, "data after the final chunk");
        throw Error(Errc::Corrupt, "chunk " + std::to_string(m_index) + " fails authentication");
    }
    m_len = n - crypto::kGcmTag;
    if (eof && m_len == 0 && m_index > 0) throw Error(Errc::Corrupt, "empty final chunk");
    m_pos = 0;
    m_final = eof;
    ++m_index;
    if (m_final) m_key.wipe();
    return true;
}

std::size_t OpenReader::read(std::uint8_t* p, std::size_t n) {
    std::size_t got = 0;
    while (got < n) {
        if (m_pos == m_len && !next_chunk()) break;
        const std::size_t take = std::min(n - got, m_len - m_pos);
        std::memcpy(p + got, m_pt.data() + m_pos, take);
        m_pos += take;
        got += take;
    }
    return got;
}

void open_stream(std::istream& in, std::ostream& out, const std::vector<const Identity*>& ids) {
    OpenReader r(in, ids);
    Secret buf(kChunk);
    while (const std::size_t n = r.read(buf.data(), kChunk)) write_all(out, buf.data(), n);
    out.flush();
    if (!out) throw Error(Errc::Io, "write failed");
}

std::vector<StanzaInfo> inspect(std::istream& in) {
    const Head h = read_head(in, false);
    std::vector<StanzaInfo> out;
    for (const auto& s : h.stanzas) out.push_back({s.type, hex_encode(s.fp)});
    return out;
}

// ── files: fail closed ──────────────────────────────────────────────────────
namespace {
template <class Fn>
void via_part(const fs::path& in, const fs::path& out, Fn&& fn) {
    std::error_code ec;
    if (fs::exists(out, ec)) throw Error(Errc::Io, "output already exists: " + out.filename().string());
    if (fs::exists(in, ec) && fs::exists(out.parent_path().empty() ? "." : out.parent_path(), ec) &&
        fs::weakly_canonical(in, ec) == fs::weakly_canonical(out, ec))
        throw Error(Errc::Io, "input and output are the same file");

    std::ifstream is(in, std::ios::binary);
    if (!is) throw Error(Errc::Io, "cannot read " + in.filename().string());

    fs::path part = out;
    part += ".part";
    // 0600 and O_EXCL: a decrypted file is private from its first byte, and a
    // stale .part is never silently reused.
    const int fd = ::open(part.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) throw Error(Errc::Io, "cannot create " + part.filename().string());
    ::close(fd);
    try {
        {
            std::ofstream os(part, std::ios::binary | std::ios::trunc);
            if (!os) throw Error(Errc::Io, "cannot write " + part.filename().string());
            fn(is, os);
            os.close();
            if (!os) throw Error(Errc::Io, "write failed");
        }
        // On the platter before the name: a crash never leaves an empty file
        // under the real name (ARC backlog, s001).
        if (const int sfd = ::open(part.c_str(), O_RDONLY); sfd >= 0) {
            const int r = ::fsync(sfd);
            ::close(sfd);
            if (r != 0) throw Error(Errc::Io, "write failed (fsync)");
        }
        fs::rename(part, out);
    } catch (...) {
        fs::remove(part, ec);
        throw;
    }
}
}  // namespace

namespace {
// One pass: plaintext into the sealer and the hash.
SealInfo seal_hashing(std::istream& i, std::ostream& o, const std::vector<Recipient>& rs,
                      const Policy& p, Secret* keep) {
    SealWriter w(o, rs, p, keep);
    crypto::Sha256 h;
    Secret buf(kChunk);
    for (;;) {
        const std::size_t n = read_full(i, buf.data(), kChunk);
        if (n) { w.write(buf.data(), n); h.update(buf.data(), n); }
        if (n < kChunk) break;
    }
    w.finish();
    return {w.plaintext_bytes(), h.final()};
}
}  // namespace

SealInfo seal_file(const fs::path& in, const fs::path& out,
                   const std::vector<Recipient>& rs, const Policy& p) {
    check_policy(rs, p);   // before touching the disk
    SealInfo info;
    via_part(in, out, [&](std::istream& i, std::ostream& o) { info = seal_hashing(i, o, rs, p, nullptr); });
    return info;
}

void open_file(const fs::path& in, const fs::path& out, const std::vector<const Identity*>& ids) {
    via_part(in, out, [&](std::istream& i, std::ostream& o) { open_stream(i, o, ids); });
}

SealInfo seal_file_proved(const fs::path& in, const fs::path& out,
                          const std::vector<Recipient>& rs, const Policy& p) {
    check_policy(rs, p);
    Secret fk;
    SealInfo info;
    via_part(in, out, [&](std::istream& i, std::ostream& o) { info = seal_hashing(i, o, rs, p, &fk); });
    std::error_code ec;
    try {
        // Every recipient named in the header, nothing extra.
        {
            std::ifstream s(out, std::ios::binary);
            std::set<std::string> named;
            for (const auto& x : inspect(s)) named.insert(x.fp_hex);
            if (named.size() != rs.size()) throw Error(Errc::Corrupt, "proof: wrong number of recipients");
            for (const auto& r : rs)
                if (!named.count(r.key.fingerprint_hex()))
                    throw Error(Errc::Corrupt, "proof: a recipient is missing from the header");
        }
        // The bytes on disk open to exactly the original.
        std::ifstream sealed(out, std::ios::binary), orig(in, std::ios::binary);
        if (!sealed || !orig) throw Error(Errc::Io, "proof: cannot re-read");
        OpenReader r(sealed, fk);
        Secret a(kChunk), b(kChunk);
        for (;;) {
            const std::size_t n = r.read(a.data(), kChunk);
            const std::size_t m = read_full(orig, b.data(), kChunk);
            if (n != m || std::memcmp(a.data(), b.data(), n) != 0)
                throw Error(Errc::Corrupt, "proof: the sealed copy does not read back as the original");
            if (n == 0) break;
        }
    } catch (const Error& e) {
        fs::remove(out, ec);
        if (e.code() == Errc::Corrupt || e.code() == Errc::Io) throw;
        throw Error(Errc::Corrupt, std::string("proof: ") + e.what());
    }
    return info;
}

}  // namespace samson::vault

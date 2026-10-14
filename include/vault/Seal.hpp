#pragma once
// Seal and open. Streams are the core; the file helpers add fail-closed
// output (write to <out>.part, rename only on success, delete on failure).

#include "vault/Keys.hpp"

#include <filesystem>
#include <iosfwd>
#include <vector>

namespace samson::vault {

// RULES: "always a way back in". Default: at least two PIV recipients AND a
// recovery recipient. Tests and nothing else may loosen it.
struct Policy {
    int min_piv      = 2;
    int min_recovery = 1;
};

void check_policy(const std::vector<Recipient>& rs, const Policy& p = {});

// Push-model sealer: bytes in as they come (libarchive's write callback),
// sealed chunks out to `out`. One full chunk is held back so the last one
// can carry the final flag. finish() must be called; a SealWriter destroyed
// without finish() leaves an unterminated (unopenable) stream -- fail closed.
class SealWriter {
public:
    // `keep`, when given, receives a copy of the file key -- for the proof
    // (seal_file_proved) and nothing else; the caller wipes it.
    SealWriter(std::ostream& out, const std::vector<Recipient>& rs, const Policy& p = {},
               Secret* keep = nullptr);
    ~SealWriter();
    void write(const std::uint8_t* p, std::size_t n);
    void finish();
    std::uint64_t plaintext_bytes() const { return m_in; }
private:
    void emit(bool final);
    std::ostream& m_out;
    Secret m_key;            // payload key
    Secret m_buf;            // one chunk
    std::size_t m_fill = 0;
    std::uint64_t m_index = 0, m_in = 0;
    bool m_done = false;
};

// Pull-model opener: read() hands out plaintext a chunk at a time, each
// chunk released only after it authenticates. Truncation / trailing data /
// damage throw from read() when reached. 0 from read() = clean end.
class OpenReader {
public:
    OpenReader(std::istream& in, const std::vector<const Identity*>& ids);
    // With the file key itself (kept from the seal): no YubiKey, no touch.
    // The header MAC is still checked. Used only by the proof.
    OpenReader(std::istream& in, const Secret& file_key);
    ~OpenReader();
    std::size_t read(std::uint8_t* p, std::size_t n);
private:
    bool next_chunk();
    std::istream& m_in;
    Secret m_key;
    Bytes m_ct;
    Secret m_pt;
    std::size_t m_len = 0, m_pos = 0;
    std::uint64_t m_index = 0;
    bool m_final = false;
};

// Streams. open_stream writes each chunk only after it authenticates, but a
// later failure (truncation, a bad chunk) can leave earlier chunks written --
// callers writing to disk use open_file, which never leaves partial output.
void seal_stream(std::istream& in, std::ostream& out,
                 const std::vector<Recipient>& rs, const Policy& p = {});
void open_stream(std::istream& in, std::ostream& out,
                 const std::vector<const Identity*>& ids);

// Files. A seal reports the plaintext it took in (s012: for the catalog).
struct SealInfo { std::uint64_t bytes = 0; Bytes sha256; };
SealInfo seal_file(const std::filesystem::path& in, const std::filesystem::path& out,
               const std::vector<Recipient>& rs, const Policy& p = {});
void open_file(const std::filesystem::path& in, const std::filesystem::path& out,
               const std::vector<const Identity*>& ids);

// Seal, then PROVE (ARCHITECTURE "Removing originals", rung 1): re-read the
// .smsn from disk, open it with the file key still in memory and compare it
// byte for byte with the original; check every recipient is named in the
// header. Any difference: the .smsn is deleted and Errc::Corrupt is thrown.
// (That the YubiKeys and the paper can unwrap is what Test Keys proves.)
SealInfo seal_file_proved(const std::filesystem::path& in, const std::filesystem::path& out,
                      const std::vector<Recipient>& rs, const Policy& p = {});

// Which recipients a sealed file names (fingerprints, by stanza type), read
// from the header without any key. For "who can open this?" in the UI.
struct StanzaInfo { std::string type; std::string fp_hex; };
std::vector<StanzaInfo> inspect(std::istream& in);

}  // namespace samson::vault

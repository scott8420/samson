#pragma once
// Splitting one sealed stream across fixed-size part files, and reading
// them back as one stream. Parts are plain byte ranges: `cat name.smsn.*`
// re-forms the sealed file (FORMAT.md, "Archive sets").

#include "vault/Bytes.hpp"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <streambuf>
#include <string>
#include <vector>

namespace samson::archive {

struct PartInfo {
    std::string file;          // "yearly-2026-10-11.smsn.000"
    std::uint64_t size = 0;
    std::string sha256;        // hex
};

// Write sink: rolls to a new part every `part_size` bytes, hashing as it
// goes; each part is fsync'd when closed. finish() returns the parts.
class PartSink : public std::streambuf {
public:
    PartSink(std::filesystem::path dir, std::string base, std::uint64_t part_size);
    ~PartSink() override;
    std::vector<PartInfo> finish();
    std::uint64_t total() const { return m_total; }
protected:
    std::streamsize xsputn(const char* s, std::streamsize n) override;
    int_type overflow(int_type c) override;
    int sync() override { return 0; }
private:
    void open_next();
    void close_current();
    std::filesystem::path m_dir;
    std::string m_base;
    std::uint64_t m_part_size, m_in_part = 0, m_total = 0;
    int m_fd = -1;
    struct Hash;
    Hash* m_hash = nullptr;
    std::vector<PartInfo> m_parts;
};

// Read source: the parts, in order, as one stream.
class PartSource : public std::streambuf {
public:
    explicit PartSource(std::vector<std::filesystem::path> parts);
protected:
    int_type underflow() override;
private:
    std::vector<std::filesystem::path> m_parts;
    std::size_t m_next = 0;
    std::ifstream m_cur;
    char m_buf[1 << 16];
};

// SHA-256 of a whole file, streamed (verify without any key).
// `each`, if given, is called with the bytes read so far every 32 MiB (it
// may throw to stop).
std::string sha256_file(const std::filesystem::path& p, std::uint64_t* size = nullptr,
                        const std::function<void(std::uint64_t)>& each = {});

}  // namespace samson::archive

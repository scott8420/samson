#pragma once
// s012 (M8): a finished seal -> its catalog entry. One place for every
// sealer (window, CLI, hot folder, right-click, drop window, archive), so
// the entries look the same whoever wrote them. Recording is quiet: a
// catalog problem never fails a seal -- the caller gets the reason back.
#include "archive/Archive.hpp"
#include "catalog/Catalog.hpp"
#include "vault/Seal.hpp"

namespace samson::catalog {

Entry file_entry(const std::filesystem::path& src, const std::filesystem::path& sealed,
                 const vault::SealInfo& info, const std::string& by);
Entry folder_entry(const std::filesystem::path& src, const std::filesystem::path& sealed,
                   const archive::BundleResult& made, const std::string& by);
Entry archive_entry(const archive::CreateResult& r, const std::vector<std::filesystem::path>& sources,
                    const std::string& by);

// record_quietly() into the default catalog. "" = written.
std::string note(const Entry& e, const std::vector<vault::Recipient>& rs) noexcept;

}  // namespace samson::catalog

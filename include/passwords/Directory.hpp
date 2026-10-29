#pragma once
// Directory (M15 CP3, s020) -- which websites take a hardware security key,
// from a snapshot of 2fa.directory (MIT licence, github.com/2factorauth/
// twofactorauth) shipped inside Samson: resources/data/2fa-directory.json,
// built into the library. Read-only, no network. A site the snapshot does not
// list may still take one -- the words say "2fa.directory lists", never more.
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace samson::passwords {

struct Site {
    std::string name;            // "Gmail"
    std::string domain;          // the one that matched
    bool takes_key = false;      // "u2f" in 2fa.directory: a FIDO security key (a YubiKey)
    std::string how;             // the site's own instructions (a URL), "" if none
    std::string recovery;        // the site's account-recovery page, "" if none
};

class Directory {
public:
    static const Directory& builtin();               // the shipped snapshot (parsed once)
    static Directory parse(std::string_view json);   // throws vault::Error(BadHeader)

    // The site for a login's URL (or a bare host): the host itself, then each
    // parent ("accounts.google.com" -> "google.com"); at the registrable
    // domain, an entry under it that takes a key is preferred.
    std::optional<Site> find(std::string_view url) const;
    std::size_t size() const { return m_sites.size(); }
    std::size_t takes_key() const;
    const std::string& as_of() const { return m_at; }

private:
    struct Entry { std::string name; std::vector<std::string> domains; bool key = false; std::string how, recovery; };
    std::vector<Entry> m_sites;
    std::string m_at;
};

std::string host_of(std::string_view url);   // "https://www.Mail.Google.com/x" -> "mail.google.com"
// The base domain, roughly: two labels, three under a two-letter country
// code's co / com / org / net / gov / ac. "accounts.google.com" -> "google.com",
// "www.amazon.co.uk" -> "amazon.co.uk". An IP address or a one-label host: itself.
std::string base_domain(const std::string& host);

}  // namespace samson::passwords

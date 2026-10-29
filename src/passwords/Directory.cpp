// Directory (M15 CP3, s020). See Directory.hpp.
#include "passwords/Directory.hpp"

#include "vault/Error.hpp"

#include <json.hpp>

#include <algorithm>
#include <cctype>

namespace samson::passwords {

extern const char* const kDirectoryJson;      // generated from resources/data/2fa-directory.json

namespace {
std::string lower(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}
// The registrable part, roughly: two labels, three under a two-letter
// country code's "co" / "com" / "org" / "net" / "gov" / "ac".
std::string registrable(const std::string& h) {
    if (!h.empty() && (h.front() == '[' || h.find_first_not_of("0123456789.") == std::string::npos)) return h;   // an IP
    std::vector<std::string> ls;
    std::size_t a = 0;
    for (std::size_t b; (b = h.find('.', a)) != std::string::npos; a = b + 1) ls.push_back(h.substr(a, b - a));
    ls.push_back(h.substr(a));
    if (ls.size() <= 2) return h;
    const std::string& tld = ls[ls.size() - 1];
    const std::string& sld = ls[ls.size() - 2];
    const bool cc = tld.size() == 2 && (sld == "co" || sld == "com" || sld == "org" || sld == "net" || sld == "gov" || sld == "ac");
    const std::size_t keep = cc ? 3 : 2;
    std::string out;
    for (std::size_t i = ls.size() - keep; i < ls.size(); ++i) out += (out.empty() ? "" : ".") + ls[i];
    return out;
}
}  // namespace

std::string base_domain(const std::string& host) { return registrable(host); }

std::string host_of(std::string_view url) {
    std::string h(url);
    if (const auto p = h.find("://"); p != std::string::npos) h = h.substr(p + 3);
    if (const auto p = h.find_first_of("/?#"); p != std::string::npos) h = h.substr(0, p);
    if (const auto p = h.rfind('@'); p != std::string::npos) h = h.substr(p + 1);
    if (const auto p = h.find(':'); p != std::string::npos) h = h.substr(0, p);
    h = lower(h);
    while (!h.empty() && h.back() == '.') h.pop_back();
    if (h.rfind("www.", 0) == 0) h = h.substr(4);
    return h;
}

Directory Directory::parse(std::string_view text) {
    Directory d;
    try {
        const auto j = nlohmann::json::parse(text);
        if (j.value("v", 0) != 1) throw vault::Error(vault::Errc::BadHeader, "2fa directory: unknown version");
        d.m_at = j.value("at", "");
        for (const auto& s : j.at("sites")) {
            Entry e;
            e.name = s.at(0).get<std::string>();
            for (const auto& dm : s.at(1)) e.domains.push_back(lower(dm.get<std::string>()));
            e.key = s.at(2).get<int>() != 0;
            e.how = s.at(3).get<std::string>();
            e.recovery = s.size() > 4 ? s.at(4).get<std::string>() : "";
            d.m_sites.push_back(std::move(e));
        }
    } catch (const vault::Error&) {
        throw;
    } catch (const std::exception& e) {
        throw vault::Error(vault::Errc::BadHeader, std::string("2fa directory: ") + e.what());
    }
    return d;
}

const Directory& Directory::builtin() {
    static const Directory d = parse(kDirectoryJson);
    return d;
}

std::size_t Directory::takes_key() const {
    return static_cast<std::size_t>(std::count_if(m_sites.begin(), m_sites.end(), [](const Entry& e) { return e.key; }));
}

std::optional<Site> Directory::find(std::string_view url) const {
    const std::string host = host_of(url);
    if (host.empty() || host.find('.') == std::string::npos) return std::nullopt;
    auto make = [](const Entry& e, const std::string& dm) { return Site{e.name, dm, e.key, e.how, e.recovery}; };
    const std::string reg = registrable(host);
    // The host, then each parent down to the registrable domain.
    for (std::string h = host;;) {
        for (const auto& e : m_sites)
            for (const auto& dm : e.domains)
                if (dm == h) return make(e, dm);
        if (h == reg) break;
        const auto dot = h.find('.');
        if (dot == std::string::npos) break;
        h = h.substr(dot + 1);
    }
    // Nothing for the domain itself: a listed site UNDER it (Google's account
    // pages are listed as Gmail, Drive, ...) -- one that takes a key first.
    const Entry* any = nullptr;
    std::string any_dm;
    for (const auto& e : m_sites)
        for (const auto& dm : e.domains)
            if (dm.size() > reg.size() && dm.compare(dm.size() - reg.size() - 1, reg.size() + 1, "." + reg) == 0) {
                if (e.key) return make(e, dm);
                if (!any) { any = &e; any_dm = dm; }
            }
    if (any) return make(*any, any_dm);
    return std::nullopt;
}

}  // namespace samson::passwords

#include "vault/Format.hpp"
#include "vault/Error.hpp"

#include <json.hpp>

namespace samson::vault::format {

using nlohmann::ordered_json;

std::string header_json(const std::vector<Stanza>& stanzas) {
    ordered_json j;
    j["v"] = kVersion;
    j["stanzas"] = ordered_json::array();
    for (const auto& s : stanzas) {
        ordered_json o;
        o["t"]   = s.type;
        o["fp"]  = hex_encode(s.fp);
        o["epk"] = b64_encode(s.epk);
        o["wk"]  = b64_encode(s.wk);
        j["stanzas"].push_back(std::move(o));
    }
    return j.dump();   // compact, one line, ASCII (all fields are hex/b64)
}

namespace {
[[noreturn]] void bad(const std::string& why) { throw Error(Errc::BadHeader, "header: " + why); }

Bytes hex_decode(const std::string& s) {
    auto v = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    if (s.size() % 2) bad("odd hex");
    Bytes out;
    for (std::size_t i = 0; i < s.size(); i += 2) {
        const int a = v(s[i]), b = v(s[i + 1]);
        if (a < 0 || b < 0) bad("bad hex");
        out.push_back(static_cast<std::uint8_t>(a << 4 | b));
    }
    return out;
}

const std::string& str(const ordered_json& o, const char* k) {
    auto it = o.find(k);
    if (it == o.end() || !it->is_string()) bad(std::string("missing ") + k);
    return it->get_ref<const std::string&>();
}
}  // namespace

std::vector<Stanza> parse_header(const std::string& line) {
    ordered_json j;
    try { j = ordered_json::parse(line); }
    catch (const std::exception&) { bad("not JSON"); }
    if (!j.is_object()) bad("not an object");
    auto v = j.find("v");
    if (v == j.end() || !v->is_number_integer()) bad("missing v");
    if (v->get<int>() != kVersion) throw Error(Errc::BadVersion, "header: unsupported version");
    auto st = j.find("stanzas");
    if (st == j.end() || !st->is_array() || st->empty()) bad("no stanzas");
    std::vector<Stanza> out;
    for (const auto& o : *st) {
        if (!o.is_object()) bad("stanza not an object");
        Stanza s;
        s.type = str(o, "t");
        if (s.type == "piv-p256" || s.type == "recovery-p256") {
            s.fp = hex_decode(str(o, "fp"));
            if (!b64_decode(str(o, "epk"), s.epk)) bad("epk not base64");
            if (!b64_decode(str(o, "wk"), s.wk)) bad("wk not base64");
            if (s.fp.size() != 8 || s.epk.size() != 33 || s.wk.size() != 48) bad("stanza field length");
        }
        out.push_back(std::move(s));
    }
    return out;
}

}  // namespace samson::vault::format

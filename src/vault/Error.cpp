#include "vault/Error.hpp"

namespace samson::vault {

const char* errc_name(Errc c) {
    switch (c) {
        case Errc::Io:           return "io";
        case Errc::NotSamson:    return "not-samson";
        case Errc::BadVersion:   return "bad-version";
        case Errc::BadHeader:    return "bad-header";
        case Errc::HeaderMac:    return "header-mac";
        case Errc::NoKey:        return "no-key";
        case Errc::Corrupt:      return "corrupt";
        case Errc::Truncated:    return "truncated";
        case Errc::TrailingData: return "trailing-data";
        case Errc::Policy:       return "policy";
        case Errc::Crypto:       return "crypto";
        case Errc::Token:        return "token";
        case Errc::Pin:          return "pin";
        case Errc::Recovery:     return "recovery";
        case Errc::Keyring:      return "keyring";
        case Errc::Cancelled:    return "cancelled";
    }
    return "?";
}

}  // namespace samson::vault

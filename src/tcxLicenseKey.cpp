#include "tcxLicenseKey.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <ctime>

#include "nlohmann/json.hpp"

namespace tcx::license {

namespace {

const char* kPrefix = "TCXL1.";
const char* kDomain = "tcxLicense/v1\n";

const char* kB64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string b64encode(const uint8_t* d, size_t n) {
    std::string out;
    out.reserve((n + 2) / 3 * 4);
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = static_cast<uint32_t>(d[i]) << 16;
        if (i + 1 < n) v |= static_cast<uint32_t>(d[i + 1]) << 8;
        if (i + 2 < n) v |= d[i + 2];
        out += kB64[(v >> 18) & 63];
        out += kB64[(v >> 12) & 63];
        out += (i + 1 < n) ? kB64[(v >> 6) & 63] : '=';
        out += (i + 2 < n) ? kB64[v & 63] : '=';
    }
    return out;
}

// Strict: only the base64 alphabet plus trailing '=' padding.
bool b64decode(const std::string& s, Bytes& out) {
    out.clear();
    uint32_t buf = 0;
    int bits = 0;
    size_t pad = 0;
    for (char c : s) {
        int v;
        if (c >= 'A' && c <= 'Z')      v = c - 'A';
        else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
        else if (c >= '0' && c <= '9') v = c - '0' + 52;
        else if (c == '+')             v = 62;
        else if (c == '/')             v = 63;
        else if (c == '=')             { ++pad; continue; }
        else return false;
        if (pad) return false;   // data after padding
        buf = (buf << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFF));
        }
    }
    return pad <= 2;
}

std::string message(const std::string& payload) {
    return std::string(kDomain) + payload;
}

std::string stripSpace(const std::string& s) {
    std::string out;
    for (char c : s) if (!std::isspace(static_cast<unsigned char>(c))) out += c;
    return out;
}

}  // namespace

bool LicenseInfo::hasFeature(const std::string& name) const {
    return std::find(features.begin(), features.end(), name) != features.end();
}

std::string issueKey(const LicenseInfo& info, const uint8_t seed[kSeedSize]) {
    nlohmann::json binding = nlohmann::json::object();
    for (const auto& [k, v] : info.bindingExtra) binding[k] = v;
    binding["type"] = info.bindingType;
    binding["id"]   = info.bindingId;

    nlohmann::json j;
    j["v"]        = info.version;
    j["product"]  = info.product;
    j["licensee"] = info.licensee;
    j["binding"]  = binding;
    j["features"] = info.features;
    j["issued"]   = info.issued;
    j["expires"]  = info.expires;
    j["note"]     = info.note;

    const std::string payload = j.dump();
    const std::string msg = message(payload);

    uint8_t sig[kSignatureSize];
    sign(sig, seed, reinterpret_cast<const uint8_t*>(msg.data()), msg.size());

    return std::string(kPrefix)
         + b64encode(reinterpret_cast<const uint8_t*>(payload.data()), payload.size())
         + "." + b64encode(sig, sizeof(sig));
}

KeyError readKey(const std::string& keyText, const uint8_t publicKey[kPublicKeySize],
                 LicenseInfo& out) {
    const std::string key = stripSpace(keyText);
    const size_t prefixLen = std::char_traits<char>::length(kPrefix);
    if (key.compare(0, prefixLen, kPrefix) != 0) return KeyError::Malformed;

    const size_t dot = key.find('.', prefixLen);
    if (dot == std::string::npos) return KeyError::Malformed;

    Bytes payloadBytes, sig;
    if (!b64decode(key.substr(prefixLen, dot - prefixLen), payloadBytes)) return KeyError::Malformed;
    if (!b64decode(key.substr(dot + 1), sig) || sig.size() != kSignatureSize) return KeyError::Malformed;

    // Verify before parsing: nothing from an unsigned payload is trusted.
    const std::string payload(payloadBytes.begin(), payloadBytes.end());
    const std::string msg = message(payload);
    if (!verify(publicKey, reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), sig.data()))
        return KeyError::BadSignature;

    nlohmann::json j = nlohmann::json::parse(payload, nullptr, false);
    if (j.is_discarded() || !j.is_object()) return KeyError::Malformed;

    try {
        LicenseInfo info;
        info.version  = j.at("v").get<int>();
        if (info.version != 1) return KeyError::Malformed;
        info.product  = j.at("product").get<std::string>();
        info.licensee = j.value("licensee", "");
        const auto& b = j.at("binding");
        for (auto it = b.begin(); it != b.end(); ++it) {
            if (!it.value().is_string()) continue;
            if (it.key() == "type")    info.bindingType = it.value().get<std::string>();
            else if (it.key() == "id") info.bindingId = it.value().get<std::string>();
            else                       info.bindingExtra[it.key()] = it.value().get<std::string>();
        }
        if (j.contains("features"))
            info.features = j.at("features").get<std::vector<std::string>>();
        info.issued  = j.value("issued", "");
        info.expires = j.value("expires", "");
        info.note    = j.value("note", "");
        if (!info.expires.empty() && !isDate(info.expires)) return KeyError::Malformed;
        out = std::move(info);
    } catch (const std::exception&) {
        return KeyError::Malformed;
    }
    return KeyError::None;
}

std::string todayUtc() {
    std::time_t t = std::time(nullptr);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday);
    return buf;
}

bool isDate(const std::string& s) {
    if (s.size() != 10 || s[4] != '-' || s[7] != '-') return false;
    for (size_t i : {0, 1, 2, 3, 5, 6, 8, 9})
        if (!std::isdigit(static_cast<unsigned char>(s[i]))) return false;
    const int m = std::stoi(s.substr(5, 2));
    const int d = std::stoi(s.substr(8, 2));
    return m >= 1 && m <= 12 && d >= 1 && d <= 31;
}

}  // namespace tcx::license

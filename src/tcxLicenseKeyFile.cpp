#include "tcxLicenseKeyFile.h"

#include <cctype>
#include <cstring>
#include <fstream>
#include <iterator>
#include <vector>

#include "monocypher.h"

namespace tcx::license {

namespace {

const char* kPrefix = "TCXK1.";
constexpr size_t kSaltSize  = 16;
constexpr size_t kNonceSize = 24;
constexpr size_t kMacSize   = 16;
constexpr size_t kBlobSize  = kSaltSize + kNonceSize + kMacSize + kSeedSize;

// Upper bounds a file may ask for, so a hostile file cannot make us allocate
// gigabytes or spin for minutes.
constexpr uint32_t kMaxMemoryKiB = 1024 * 1024;   // 1 GiB
constexpr uint32_t kMaxPasses    = 64;

bool deriveKey(uint8_t key[32], const std::string& password, const uint8_t salt[kSaltSize],
               const KdfParams& p) {
    if (p.memoryKiB < 8 || p.passes < 1) return false;
    std::vector<uint8_t> work;
    try {
        work.resize(static_cast<size_t>(p.memoryKiB) * 1024);
    } catch (const std::bad_alloc&) {
        return false;
    }
    crypto_argon2_config config{CRYPTO_ARGON2_ID, p.memoryKiB, p.passes, 1};
    crypto_argon2_inputs inputs{
        reinterpret_cast<const uint8_t*>(password.data()), salt,
        static_cast<uint32_t>(password.size()), static_cast<uint32_t>(kSaltSize)};
    crypto_argon2(key, 32, work.data(), config, inputs, crypto_argon2_no_extras);
    crypto_wipe(work.data(), work.size());
    return true;
}

std::string header(const KdfParams& p) {
    return std::string(kPrefix) + std::to_string(p.memoryKiB) + "." + std::to_string(p.passes);
}

bool parseUint(const std::string& s, uint32_t& out) {
    if (s.empty() || s.size() > 9) return false;
    for (char c : s) if (!std::isdigit(static_cast<unsigned char>(c))) return false;
    out = static_cast<uint32_t>(std::stoul(s));
    return true;
}

std::string trim(const std::string& s) {
    size_t b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return {};
    size_t e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

// The key line of a file: the first line that is not blank or a comment.
std::string keyLine(const std::string& content) {
    size_t pos = 0;
    while (pos <= content.size()) {
        size_t nl = content.find('\n', pos);
        std::string line = trim(content.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos));
        if (!line.empty() && line[0] != '#') return line;
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
    return {};
}

bool readAll(const std::filesystem::path& path, std::string& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    out.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    return true;
}

}  // namespace

const char* toString(KeyFileError e) {
    switch (e) {
        case KeyFileError::None:          return "ok";
        case KeyFileError::NotFound:      return "key file not found";
        case KeyFileError::Malformed:     return "not a tcxLicense private key";
        case KeyFileError::WrongPassword: return "wrong password (or the key file was edited)";
        case KeyFileError::NeedPassword:  return "this key is encrypted: a password is needed";
        case KeyFileError::WriteFailed:   return "could not write the key file";
    }
    return "?";
}

std::string encryptSeed(const uint8_t seed[kSeedSize], const std::string& password,
                        const KdfParams& params) {
    uint8_t blob[kBlobSize];
    uint8_t* salt  = blob;
    uint8_t* nonce = salt + kSaltSize;
    uint8_t* mac   = nonce + kNonceSize;
    uint8_t* ct    = mac + kMacSize;
    if (!randomBytes(salt, kSaltSize + kNonceSize)) return {};

    uint8_t key[32];
    if (!deriveKey(key, password, salt, params)) return {};

    const std::string ad = header(params);
    crypto_aead_lock(ct, mac, key, nonce,
                     reinterpret_cast<const uint8_t*>(ad.data()), ad.size(), seed, kSeedSize);
    crypto_wipe(key, sizeof(key));

    return ad + "." + toBase64(blob, sizeof(blob));
}

KeyFileError decryptSeed(const std::string& textIn, const std::string& password,
                         uint8_t seed[kSeedSize], bool* encrypted) {
    const std::string text = keyLine(textIn);
    if (encrypted) *encrypted = false;

    // Old format: 64 hex characters, no encryption.
    if (text.compare(0, std::strlen(kPrefix), kPrefix) != 0) {
        Bytes b;
        if (!fromHex(text, b) || b.size() != kSeedSize) return KeyFileError::Malformed;
        std::memcpy(seed, b.data(), kSeedSize);
        crypto_wipe(b.data(), b.size());
        return KeyFileError::None;
    }
    if (encrypted) *encrypted = true;

    // TCXK1.<mem>.<passes>.<blob>
    const size_t d1 = text.find('.', std::strlen(kPrefix));
    const size_t d2 = d1 == std::string::npos ? d1 : text.find('.', d1 + 1);
    if (d2 == std::string::npos) return KeyFileError::Malformed;

    KdfParams p;
    if (!parseUint(text.substr(std::strlen(kPrefix), d1 - std::strlen(kPrefix)), p.memoryKiB) ||
        !parseUint(text.substr(d1 + 1, d2 - d1 - 1), p.passes))
        return KeyFileError::Malformed;
    if (p.memoryKiB < 8 || p.memoryKiB > kMaxMemoryKiB || p.passes < 1 || p.passes > kMaxPasses)
        return KeyFileError::Malformed;

    Bytes blob;
    if (!fromBase64(text.substr(d2 + 1), blob) || blob.size() != kBlobSize)
        return KeyFileError::Malformed;
    if (password.empty()) return KeyFileError::NeedPassword;

    const uint8_t* salt  = blob.data();
    const uint8_t* nonce = salt + kSaltSize;
    const uint8_t* mac   = nonce + kNonceSize;
    const uint8_t* ct    = mac + kMacSize;

    uint8_t key[32];
    if (!deriveKey(key, password, salt, p)) return KeyFileError::Malformed;
    const std::string ad = header(p);
    const int rc = crypto_aead_unlock(seed, mac, key, nonce,
                                      reinterpret_cast<const uint8_t*>(ad.data()), ad.size(),
                                      ct, kSeedSize);
    crypto_wipe(key, sizeof(key));
    if (rc != 0) {
        crypto_wipe(seed, kSeedSize);
        return KeyFileError::WrongPassword;
    }
    return KeyFileError::None;
}

KeyFileError readKeyFile(const std::filesystem::path& path, const std::string& password,
                         uint8_t seed[kSeedSize], bool* encrypted) {
    std::string content;
    if (!readAll(path, content)) return KeyFileError::NotFound;
    const KeyFileError e = decryptSeed(content, password, seed, encrypted);
    crypto_wipe(content.data(), content.size());
    return e;
}

KeyFileError writeKeyFile(const std::filesystem::path& path, const uint8_t seed[kSeedSize],
                          const std::string& password, const std::string& comment,
                          const std::string& product, const KdfParams& params) {
    if (password.empty()) return KeyFileError::NeedPassword;
    const std::string line = encryptSeed(seed, password, params);
    if (line.empty()) return KeyFileError::WriteFailed;

    // Write next to the target, then rename, so a crash never leaves a
    // half-written key file in place of a good one.
    std::filesystem::path tmp = path;
    tmp += ".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f) return KeyFileError::WriteFailed;
        if (!comment.empty()) f << "# " << comment << "\n";
        if (!product.empty()) f << "# product: " << product << "\n";
        f << line << "\n";
        if (!f) return KeyFileError::WriteFailed;
    }
    std::error_code ec;
    std::filesystem::rename(tmp, path, ec);
    if (ec) {
        std::filesystem::remove(tmp, ec);
        return KeyFileError::WriteFailed;
    }
    return KeyFileError::None;
}

std::string readKeyFileProduct(const std::filesystem::path& path) {
    std::string content;
    if (!readAll(path, content)) return {};
    const std::string tag = "# product:";
    size_t pos = 0;
    while (pos < content.size()) {
        size_t nl = content.find('\n', pos);
        std::string line = trim(content.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos));
        if (line.compare(0, tag.size(), tag) == 0) {
            std::string name = trim(line.substr(tag.size()));
            return isValidProductName(name) ? name : std::string();
        }
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
    return {};
}

bool isValidProductName(const std::string& name) {
    if (name.empty() || name.size() > 64) return false;
    for (char c : name) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (!(std::isalnum(u) || c == '.' || c == '_' || c == '-')) return false;
    }
    return true;
}

bool isEncryptedKeyFile(const std::filesystem::path& path) {
    std::string content;
    if (!readAll(path, content)) return false;
    return keyLine(content).compare(0, std::strlen(kPrefix), kPrefix) == 0;
}

}  // namespace tcx::license

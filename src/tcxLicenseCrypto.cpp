#include "tcxLicenseCrypto.h"

#include <cstring>

#include "monocypher.h"
#include "monocypher-ed25519.h"

#if defined(_WIN32)
    #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
    #endif
    #ifndef NOMINMAX
    #define NOMINMAX
    #endif
    #include <windows.h>
    #include <bcrypt.h>
    #ifdef _MSC_VER
    #pragma comment(lib, "bcrypt")
    #endif
#elif defined(__APPLE__)
    #include <stdlib.h>   // arc4random_buf
#else
    #include <cerrno>
    #include <sys/random.h>
#endif

namespace tcx::license {

std::string toHex(const uint8_t* data, size_t size) {
    static const char* digits = "0123456789abcdef";
    std::string s;
    s.reserve(size * 2);
    for (size_t i = 0; i < size; ++i) {
        s.push_back(digits[data[i] >> 4]);
        s.push_back(digits[data[i] & 0x0F]);
    }
    return s;
}

bool fromHex(const std::string& text, Bytes& out) {
    out.clear();
    int hi = -1;
    for (char c : text) {
        int v;
        if (c >= '0' && c <= '9')      v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '-' || c == ':') continue;
        else { out.clear(); return false; }
        if (hi < 0) {
            hi = v;
        } else {
            out.push_back(static_cast<uint8_t>((hi << 4) | v));
            hi = -1;
        }
    }
    if (hi >= 0) { out.clear(); return false; }
    return true;
}

namespace {
const char* kB64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
}

std::string toBase64(const uint8_t* d, size_t n) {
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

bool fromBase64(const std::string& s, Bytes& out) {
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
        else { out.clear(); return false; }
        if (pad) { out.clear(); return false; }   // data after padding
        buf = (buf << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFF));
        }
    }
    if (pad > 2) { out.clear(); return false; }
    return true;
}

bool randomBytes(uint8_t* out, size_t size) {
#if defined(_WIN32)
    NTSTATUS st = BCryptGenRandom(nullptr, out, static_cast<ULONG>(size),
                                  BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (st != 0) { std::memset(out, 0, size); return false; }
    return true;
#elif defined(__APPLE__)
    arc4random_buf(out, size);
    return true;
#else
    size_t done = 0;
    while (done < size) {
        ssize_t n = getrandom(out + done, size - done, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            std::memset(out, 0, size);
            return false;
        }
        done += static_cast<size_t>(n);
    }
    return true;
#endif
}

void wipe(void* data, size_t size) {
    crypto_wipe(data, size);
}

void hash(uint8_t* out, size_t outSize, const uint8_t* data, size_t size) {
    crypto_blake2b(out, outSize, data, size);
}

bool verify(const uint8_t publicKey[kPublicKeySize],
            const uint8_t* message, size_t messageSize,
            const uint8_t signature[kSignatureSize]) {
    return crypto_ed25519_check(signature, publicKey, message, messageSize) == 0;
}

namespace {
// Monocypher's key_pair() expands a seed into its 64-byte secret key form
// (seed || public key) and wipes the seed buffer it was given, so work on a copy.
void expand(const uint8_t seed[kSeedSize], uint8_t secretKey[64], uint8_t publicKey[kPublicKeySize]) {
    uint8_t tmp[kSeedSize];
    std::memcpy(tmp, seed, kSeedSize);
    crypto_ed25519_key_pair(secretKey, publicKey, tmp);   // wipes tmp
}
}  // namespace

void publicKeyFromSeed(const uint8_t seed[kSeedSize], uint8_t publicKey[kPublicKeySize]) {
    uint8_t sk[64];
    expand(seed, sk, publicKey);
    crypto_wipe(sk, sizeof(sk));
}

void sign(uint8_t signature[kSignatureSize], const uint8_t seed[kSeedSize],
          const uint8_t* message, size_t messageSize) {
    uint8_t sk[64];
    uint8_t pk[kPublicKeySize];
    expand(seed, sk, pk);
    crypto_ed25519_sign(signature, sk, message, messageSize);
    crypto_wipe(sk, sizeof(sk));
}

bool generateKeyPair(uint8_t seed[kSeedSize], uint8_t publicKey[kPublicKeySize]) {
    if (!randomBytes(seed, kSeedSize)) return false;
    publicKeyFromSeed(seed, publicKey);
    return true;
}

}  // namespace tcx::license

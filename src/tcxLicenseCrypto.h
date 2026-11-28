#pragma once

// =============================================================================
// tcxLicenseCrypto - thin wrapper over Monocypher (Ed25519 + BLAKE2b)
// =============================================================================
//
// Only this file and tcxLicenseCrypto.cpp touch Monocypher directly, so the
// vendored copy in libs/monocypher/src/ can be replaced without edits.
//
// Key sizes follow RFC 8032:
//   private key  32 bytes  (the seed; what the keygen tool writes to disk)
//   public key   32 bytes  (what an app embeds, as 64 hex characters)
//   signature    64 bytes
// =============================================================================

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace tcx::license {

constexpr size_t kSeedSize      = 32;
constexpr size_t kPublicKeySize = 32;
constexpr size_t kSignatureSize = 64;

using Bytes = std::vector<uint8_t>;

// Lowercase hex, no separators.
std::string toHex(const uint8_t* data, size_t size);
inline std::string toHex(const Bytes& b) { return toHex(b.data(), b.size()); }

// Accepts upper/lower case and ignores whitespace, '-' and ':'.
// Returns false on any other character or an odd digit count.
bool fromHex(const std::string& text, Bytes& out);

// Standard base64 with '=' padding. Decoding is strict: any character
// outside the alphabet (including whitespace) fails.
std::string toBase64(const uint8_t* data, size_t size);
bool fromBase64(const std::string& text, Bytes& out);

// Fills `out` from the OS cryptographic random source.
// Returns false if the source is unavailable (out is zeroed then).
bool randomBytes(uint8_t* out, size_t size);

// Overwrites memory in a way the optimizer will not remove.
void wipe(void* data, size_t size);

// BLAKE2b with a caller-chosen digest size (1..64 bytes).
void hash(uint8_t* out, size_t outSize, const uint8_t* data, size_t size);

// Ed25519 signature check. True only for a valid signature.
bool verify(const uint8_t publicKey[kPublicKeySize],
            const uint8_t* message, size_t messageSize,
            const uint8_t signature[kSignatureSize]);

// Derives the public key from a private key (seed).
void publicKeyFromSeed(const uint8_t seed[kSeedSize], uint8_t publicKey[kPublicKeySize]);

// Ed25519 signature with a private key (seed).
void sign(uint8_t signature[kSignatureSize], const uint8_t seed[kSeedSize],
          const uint8_t* message, size_t messageSize);

// New random key pair. Returns false if no random source is available.
bool generateKeyPair(uint8_t seed[kSeedSize], uint8_t publicKey[kPublicKeySize]);

}  // namespace tcx::license

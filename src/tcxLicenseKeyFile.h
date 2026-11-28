#pragma once

// =============================================================================
// tcxLicenseKeyFile - password-protected private key files
// =============================================================================
//
// A private key (32-byte Ed25519 seed) is stored as one line of text:
//
//   TCXK1.<memory KiB>.<passes>.<base64(salt 16 | nonce 24 | mac 16 | key 32)>
//
//   key derivation  Argon2id(password, salt), memory/passes as written
//   encryption      XChaCha20-Poly1305; the "TCXK1.<memory>.<passes>" header
//                   is authenticated, so editing it makes decryption fail
//
// Lines starting with '#' are comments. A file that holds 64 hex characters
// instead is an unencrypted key (the old format); readKeyFile() accepts it
// and reports encrypted = false.
//
// The plain key exists only in memory: callers wipe() it after use.
// =============================================================================

#include <filesystem>
#include <string>

#include "tcxLicenseCrypto.h"

namespace tcx::license {

struct KdfParams {
    uint32_t memoryKiB = 64 * 1024;   // 64 MiB
    uint32_t passes    = 3;
};

enum class KeyFileError {
    None,
    NotFound,        // the file could not be read
    Malformed,       // neither TCXK1 nor 64 hex characters
    WrongPassword,   // or the file was edited
    NeedPassword,    // encrypted, but the password was empty
    WriteFailed,
};

const char* toString(KeyFileError e);

// Encrypts a seed. Returns the TCXK1 line ("" if no random source).
std::string encryptSeed(const uint8_t seed[kSeedSize], const std::string& password,
                        const KdfParams& params = {});

// Decrypts a TCXK1 line, or reads a 64-hex plain key. `encrypted` tells which.
KeyFileError decryptSeed(const std::string& text, const std::string& password,
                         uint8_t seed[kSeedSize], bool* encrypted = nullptr);

// File helpers. writeKeyFile() puts `comment` (one line, no '#') on top and,
// when `product` is set, a "# product: <name>" line that issuing tools use
// as the default product (it is a label for the issuer, not authenticated).
KeyFileError readKeyFile(const std::filesystem::path& path, const std::string& password,
                         uint8_t seed[kSeedSize], bool* encrypted = nullptr);
KeyFileError writeKeyFile(const std::filesystem::path& path, const uint8_t seed[kSeedSize],
                          const std::string& password, const std::string& comment,
                          const std::string& product = {}, const KdfParams& params = {});

// The "# product: <name>" line of a key file, or "".
std::string readKeyFileProduct(const std::filesystem::path& path);

// Product names: 1-64 characters of [A-Za-z0-9._-].
bool isValidProductName(const std::string& name);

// True if the file holds an encrypted key (so a password must be asked for).
bool isEncryptedKeyFile(const std::filesystem::path& path);

}  // namespace tcx::license

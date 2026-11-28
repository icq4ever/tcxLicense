#pragma once

// =============================================================================
// tcxLicenseKey - license payload and its signed text form
// =============================================================================
//
// A license key is one line of text, so it works as a file (license.lic) and
// as something a customer pastes from an email:
//
//   TCXL1.<base64 payload>.<base64 signature>
//
// payload    compact JSON (fields below)
// signature  Ed25519 over  "tcxLicense/v1\n" + payload  (the prefix keeps a
//            signing key from being usable for anything but tcxLicense)
//
// Payload fields:
//   v         1
//   product   app identifier, checked against License::setProduct()
//   licensee  who it was issued to (shown, not checked)
//   binding   {"type": "machine", "id": "A3F9-1C22-..."}  + type-specific keys
//   features  ["export", "pro"]   flags the app turns on with hasFeature()
//   issued    "YYYY-MM-DD"
//   expires   "YYYY-MM-DD" (last valid day, UTC) or "" for no expiry
//   note      free text
// =============================================================================

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "tcxLicenseCrypto.h"

namespace tcx::license {

struct LicenseInfo {
    int version = 1;
    std::string product;
    std::string licensee;
    std::string bindingType = "machine";
    std::string bindingId;
    std::map<std::string, std::string> bindingExtra;   // e.g. a dongle's public key later
    std::vector<std::string> features;
    std::string issued;
    std::string expires;
    std::string note;

    bool hasFeature(const std::string& name) const;
};

enum class KeyError {
    None,
    Malformed,      // not a TCXL1 key, bad base64, bad JSON, missing fields
    BadSignature,   // well-formed, but not signed by the given public key
};

// Signs `info` with a private key (seed) and returns the key text.
std::string issueKey(const LicenseInfo& info, const uint8_t seed[kSeedSize]);

// Parses and verifies a key. `out` is filled only when the result is None.
KeyError readKey(const std::string& keyText, const uint8_t publicKey[kPublicKeySize],
                 LicenseInfo& out);

// Today's date in UTC, "YYYY-MM-DD".
std::string todayUtc();

// True for a well-formed "YYYY-MM-DD".
bool isDate(const std::string& s);

}  // namespace tcx::license

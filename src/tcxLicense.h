#pragma once

// =============================================================================
// tcxLicense - offline, machine-bound licenses for TrussC apps
// =============================================================================
//
// Addon for TrussC. Add "tcxLicense" to addons.make to use.
//
//   tcx::License license;
//
//   void tcApp::setup() {
//       license.setProduct("myApp");
//       license.setPublicKey("9f2c...64 hex chars...");   // public key only
//       license.setGracePeriod(5 * 60);                   // seconds
//       license.load();          // user data folder, then the data folder
//   }
//   void tcApp::update() { license.update(); }
//   void tcApp::draw() {
//       if (license.hasFeature("export")) { ... }
//       license.drawWarning();   // draws only once the grace period is over
//   }
//
// States:
//   Licensed  a valid key for this product and this machine
//   Grace     no valid key, but less than the grace period since start
//   Locked    no valid key and the grace period is over (onLocked fires once)
//
// hasFeature() is true only in Licensed. What Locked does to the app beyond
// drawWarning() is the app's choice (stop output, watermark, quit, ...).
//
// Keys are issued with tools/license-keygen and the app's private key, which
// stays on the issuer's machine. See README.md.
// =============================================================================

#include <TrussC.h>

#include <chrono>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "tcxLicenseCrypto.h"
#include "tcxLicenseKey.h"
#include "tcxLicenseMachineId.h"

namespace tcx {

using license::LicenseInfo;

enum class LicenseStatus {
    NotLoaded,      // load() not called yet
    NoPublicKey,    // setPublicKey() missing or not 64 hex characters
    Missing,        // no license file
    Malformed,      // not a readable license key
    BadSignature,   // not issued with this app's key
    WrongProduct,   // issued for another product
    WrongBinding,   // issued for another machine (or dongle)
    Expired,        // past its expiry date
    Valid,
};

enum class LicenseState { Licensed, Grace, Locked };

inline const char* toString(LicenseStatus s) {
    switch (s) {
        case LicenseStatus::NotLoaded:    return "license not loaded";
        case LicenseStatus::NoPublicKey:  return "no public key set";
        case LicenseStatus::Missing:      return "no license installed";
        case LicenseStatus::Malformed:    return "license key is not valid";
        case LicenseStatus::BadSignature: return "license key was not issued for this app";
        case LicenseStatus::WrongProduct: return "license is for another product";
        case LicenseStatus::WrongBinding: return "license is for another computer";
        case LicenseStatus::Expired:      return "license has expired";
        case LicenseStatus::Valid:        return "licensed";
    }
    return "?";
}

// -----------------------------------------------------------------------------
// Binding: what a license is tied to. MachineBinding now; a dongle later.
// -----------------------------------------------------------------------------
class Binding {
public:
    virtual ~Binding() = default;

    // Matches LicenseInfo::bindingType ("machine", ...).
    virtual std::string type() const = 0;

    // The ID a customer sends in to get a key. "" when unavailable.
    virtual std::string requestId(const std::string& salt) = 0;

    // True if the license belongs to this binding.
    virtual bool check(const LicenseInfo& info, const std::string& salt) = 0;

    // How often update() calls check() again, in seconds. 0 = only at load.
    // A removable binding (a dongle) returns a few seconds.
    virtual double recheckInterval() const { return 0.0; }
};

class MachineBinding : public Binding {
public:
    std::string type() const override { return "machine"; }

    std::string requestId(const std::string& salt) override {
        if (!computed_ || salt != salt_) {
            id_ = license::computeMachineId(salt);
            salt_ = salt;
            computed_ = true;
        }
        return id_;
    }

    bool check(const LicenseInfo& info, const std::string& salt) override {
        const std::string mine = requestId(salt);
        return !mine.empty() &&
               license::normalizeId(info.bindingId) == license::normalizeId(mine);
    }

private:
    bool computed_ = false;
    std::string salt_;
    std::string id_;
};

// -----------------------------------------------------------------------------
// License
// -----------------------------------------------------------------------------
class License {
public:
    static constexpr const char* kDefaultFileName = "license.lic";

    License() : binding_(std::make_shared<MachineBinding>()) {}

    // ---- configuration (call before load) ----------------------------------

    // The 32-byte Ed25519 public key as 64 hex characters.
    bool setPublicKey(const std::string& hex) {
        license::Bytes b;
        hasKey_ = license::fromHex(hex, b) && b.size() == license::kPublicKeySize;
        if (hasKey_) std::copy(b.begin(), b.end(), publicKey_);
        else tc::logError("tcxLicense") << "setPublicKey: expected 64 hex characters";
        return hasKey_;
    }

    // Must equal the "product" the key was issued for. Also the default salt.
    void setProduct(const std::string& product) { product_ = product; }

    // Salt for the machine ID. Defaults to the product name. Changing it
    // changes every customer's machine ID, so pick it once.
    void setSalt(const std::string& salt) { salt_ = salt; }

    void setBinding(std::shared_ptr<Binding> binding) { binding_ = std::move(binding); }

    // Seconds the app runs without a valid license before Locked. Default 300.
    void setGracePeriod(double seconds) { grace_ = seconds; }

    // ---- loading -------------------------------------------------------------

    // Checks getUserDataPath("license.lic") and getDataPath("license.lic"),
    // in that order, and uses the first one that is valid. So an expired or
    // wrong file in the user folder does not hide a good one shipped in the
    // data folder (or the other way round).
    // When neither is valid, the status is the user folder file's (if it
    // exists), else the data folder file's, else Missing.
    LicenseStatus load() {
        return loadFirstValid({tc::getUserDataPath(kDefaultFileName),
                               tc::getDataPath(kDefaultFileName)});
    }

    // Same, with your own list of locations (first valid one wins).
    LicenseStatus loadFirstValid(const std::vector<std::filesystem::path>& paths) {
        startClock();
        bool haveFallback = false;
        LicenseStatus fallbackStatus = LicenseStatus::Missing;
        LicenseInfo fallbackInfo;
        std::filesystem::path fallbackPath;

        for (const auto& p : paths) {
            std::string text;
            if (!readFile(p, text)) continue;   // not there: try the next one
            LicenseInfo info;
            const LicenseStatus s = evaluate(text, info);
            if (s == LicenseStatus::Valid) {
                path_ = p;
                setResult(s, info);
                return status_;
            }
            tc::logNotice("tcxLicense") << p.string() << ": " << toString(s);
            if (!haveFallback) {
                haveFallback = true;
                fallbackStatus = s;
                fallbackInfo = info;
                fallbackPath = p;
            }
        }
        path_ = fallbackPath;
        setResult(fallbackStatus, fallbackInfo);
        tc::logWarning("tcxLicense") << toString(status_);
        return status_;
    }

    // One file only.
    LicenseStatus loadFile(const std::filesystem::path& path) {
        return loadFirstValid({path});
    }

    LicenseStatus loadKey(const std::string& keyText) {
        startClock();
        LicenseInfo info;
        setResult(evaluate(keyText, info), info);
        if (status_ != LicenseStatus::Valid)
            tc::logWarning("tcxLicense") << toString(status_);
        return status_;
    }

    // Checks a pasted key and, when it is valid, saves it so the next launch
    // finds it. Default location: getUserDataPath("license.lic").
    LicenseStatus install(const std::string& keyText, std::filesystem::path path = {}) {
        LicenseInfo info;
        const LicenseStatus s = evaluate(keyText, info);
        if (s != LicenseStatus::Valid) return s;   // keep the current license
        if (path.empty()) path = tc::getUserDataPath(kDefaultFileName);
        std::ofstream f(path, std::ios::binary | std::ios::trunc);
        if (!f || !(f << keyText << '\n')) {
            tc::logError("tcxLicense") << "could not write " << path.string();
        }
        path_ = path;
        startClock();
        setResult(s, info);
        return s;
    }

    // ---- per frame -----------------------------------------------------------

    void update() {
        startClock();
        const double now = elapsed();

        // Expiry (a long-running installation can pass midnight) and
        // removable bindings are checked again from time to time.
        if (status_ == LicenseStatus::Valid) {
            const double interval = binding_ ? binding_->recheckInterval() : 0.0;
            const double every = interval > 0.0 ? std::min(interval, 60.0) : 60.0;
            if (now - lastRecheck_ >= every) {
                lastRecheck_ = now;
                if (expired(info_)) {
                    setResult(LicenseStatus::Expired, info_);
                } else if (interval > 0.0 && !binding_->check(info_, salt())) {
                    setResult(LicenseStatus::WrongBinding, info_);
                }
            }
        }

        LicenseState next = LicenseState::Licensed;
        if (status_ != LicenseStatus::Valid)
            next = (now < grace_) ? LicenseState::Grace : LicenseState::Locked;

        if (next == LicenseState::Locked && state_ != LicenseState::Locked) {
            tc::logWarning("tcxLicense") << "locked: " << toString(status_);
            state_ = next;
            onLocked.notify();
        }
        state_ = next;
    }

    // ---- queries ---------------------------------------------------------------

    LicenseStatus getStatus() const { return status_; }
    LicenseState  getState()  const { return state_; }
    bool isValid()  const { return status_ == LicenseStatus::Valid; }
    bool isLocked() const { return state_ == LicenseState::Locked; }

    // True only with a valid license that lists `name`.
    bool hasFeature(const std::string& name) const {
        return isValid() && info_.hasFeature(name);
    }

    // Seconds left before Locked (0 when licensed or already locked).
    double getGraceRemaining() const {
        if (isValid()) return 0.0;
        return std::max(0.0, grace_ - elapsed());
    }

    // The license that was read. Only trustworthy when isValid().
    const LicenseInfo& getInfo() const { return info_; }

    // The ID to show the customer, who sends it in to get a key.
    std::string getRequestId() {
        return binding_ ? binding_->requestId(salt()) : std::string();
    }

    const std::filesystem::path& getPath() const { return path_; }

    // Fires once when the grace period runs out without a valid license.
    tc::Event<void> onLocked;

    // ---- warning -------------------------------------------------------------

    std::string getWarningText() {
        std::string t = "LICENSE REQUIRED\n\n";
        t += std::string(toString(status_)) + "\n\n";
        const std::string id = getRequestId();
        t += "Machine ID: " + (id.empty() ? std::string("(unavailable)") : id) + "\n";
        if (!product_.empty()) t += "Product:    " + product_ + "\n";
        t += "\nSend the Machine ID to the vendor to get a license key.";
        return t;
    }

    // Full-window overlay. Draws only in Locked unless `always` is true.
    void drawWarning(bool always = false) {
        if (!always && !isLocked()) return;
        const float w = static_cast<float>(tc::getWindowWidth());
        const float h = static_cast<float>(tc::getWindowHeight());

        tc::pushStyle();
        tc::fill();
        tc::setColor(0.0f, 0.0f, 0.0f, 0.85f);
        tc::drawRect(0, 0, w, h);

        std::vector<std::string> lines;
        std::stringstream ss(getWarningText());
        for (std::string line; std::getline(ss, line);) lines.push_back(line);

        const float lineH = 18.0f;
        float y = h * 0.5f - lines.size() * lineH * 0.5f;
        for (size_t i = 0; i < lines.size(); ++i) {
            if (i == 0) tc::setColor(1.0f, 0.35f, 0.3f);
            else        tc::setColor(0.95f);
            const float x = w * 0.5f - lines[i].size() * 4.0f;   // bitmap font: 8 px per char
            tc::drawBitmapString(lines[i], x, y);
            y += lineH;
        }
        tc::popStyle();
    }

private:
    std::string salt() const { return salt_.empty() ? product_ : salt_; }

    static bool readFile(const std::filesystem::path& path, std::string& out) {
        std::error_code ec;
        if (!std::filesystem::is_regular_file(path, ec)) return false;
        std::ifstream f(path, std::ios::binary);
        if (!f) return false;
        std::stringstream ss;
        ss << f.rdbuf();
        out = ss.str();
        return true;
    }

    static bool expired(const LicenseInfo& info) {
        return !info.expires.empty() && license::todayUtc() > info.expires;
    }

    LicenseStatus evaluate(const std::string& keyText, LicenseInfo& info) {
        if (!hasKey_) return LicenseStatus::NoPublicKey;
        switch (license::readKey(keyText, publicKey_, info)) {
            case license::KeyError::Malformed:    return LicenseStatus::Malformed;
            case license::KeyError::BadSignature: return LicenseStatus::BadSignature;
            case license::KeyError::None:         break;
        }
        if (!product_.empty() && info.product != product_) return LicenseStatus::WrongProduct;
        if (!binding_ || info.bindingType != binding_->type() || !binding_->check(info, salt()))
            return LicenseStatus::WrongBinding;
        if (expired(info)) return LicenseStatus::Expired;
        return LicenseStatus::Valid;
    }

    void setResult(LicenseStatus s, const LicenseInfo& info) {
        status_ = s;
        info_ = info;
        lastRecheck_ = elapsed();
        if (s == LicenseStatus::Valid) state_ = LicenseState::Licensed;
    }

    void startClock() {
        if (!started_) {
            start_ = std::chrono::steady_clock::now();
            started_ = true;
        }
    }

    double elapsed() const {
        if (!started_) return 0.0;
        return std::chrono::duration<double>(std::chrono::steady_clock::now() - start_).count();
    }

    std::shared_ptr<Binding> binding_;
    uint8_t publicKey_[license::kPublicKeySize] = {};
    bool hasKey_ = false;
    std::string product_;
    std::string salt_;
    double grace_ = 300.0;

    LicenseStatus status_ = LicenseStatus::NotLoaded;
    LicenseState state_ = LicenseState::Grace;
    LicenseInfo info_;
    std::filesystem::path path_;

    bool started_ = false;
    std::chrono::steady_clock::time_point start_{};
    double lastRecheck_ = 0.0;
};

}  // namespace tcx

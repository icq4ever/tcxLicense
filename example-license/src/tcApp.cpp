// =============================================================================
// example-license - tcxLicense demo
// =============================================================================
// Starts unlicensed: the app runs for the grace period (20 s here, 5 min is
// the default), then the warning overlay covers it.
//
// Controls:
//   C  : copy this machine's ID to the clipboard
//   V  : install a license key from the clipboard
//   G  : issue a demo license for this machine and install it
//        (signs with the EXAMPLE private key: a real app never contains one)
//   X  : remove the installed license and reload
// =============================================================================

#include "tcApp.h"

#include <filesystem>

namespace {

// The example key pair lives in ../keys/. A real app embeds only its public
// key; the private key stays with whoever issues licenses.
const char* kPublicKey  = "b6f0ac9de946eb6316d4ecd8dabb3cd8573617cf3f1c60aab812b9cb3dd6f9ba";
const char* kDemoSeed   = "e2eab7c364580a43a19d6e7da19bf691ef7893e8506b4e2db678d371bf9a3da2";
const char* kProduct    = "tcxLicense-example";

}  // namespace

void tcApp::setup() {
    license_.setProduct(kProduct);
    license_.setPublicKey(kPublicKey);
    license_.setGracePeriod(20);
    license_.load();

    lockedListener_ = license_.onLocked.listen([this] {
        message_ = "grace period over";
    });

    logNotice("tcApp") << "status: " << tcx::toString(license_.getStatus());
    logNotice("tcApp") << "machine ID: " << license_.getRequestId();
}

void tcApp::update() {
    license_.update();
}

void tcApp::draw() {
    clear(0.12f);

    // A licensed feature: only drawn with "pro" in the license.
    if (license_.hasFeature("pro")) {
        setColor(0.3f, 0.8f, 0.5f);
        pushMatrix();
        translate(getWindowWidth() * 0.75f, getWindowHeight() * 0.5f);
        rotate(getElapsedTimef());
        drawRect(-60, -60, 120, 120);
        popMatrix();
    }

    const char* state = "";
    switch (license_.getState()) {
        case tcx::LicenseState::Licensed: state = "Licensed"; break;
        case tcx::LicenseState::Grace:    state = "Grace";    break;
        case tcx::LicenseState::Locked:   state = "Locked";   break;
    }

    float y = 40;
    auto line = [&](const std::string& s) { drawBitmapString(s, 30, y); y += 20; };

    setColor(1.0f);
    line("tcxLicense example");
    y += 10;
    line(std::string("state      : ") + state);
    line(std::string("status     : ") + tcx::toString(license_.getStatus()));
    line("machine ID : " + license_.getRequestId());
    if (license_.getState() == tcx::LicenseState::Grace)
        line("locks in   : " + toString(static_cast<int>(license_.getGraceRemaining())) + " s");
    if (license_.isValid()) {
        const auto& info = license_.getInfo();
        line("licensee   : " + info.licensee);
        line("expires    : " + (info.expires.empty() ? std::string("never") : info.expires));
    }
    line(std::string("feature 'export' : ") + (license_.hasFeature("export") ? "ON" : "off"));
    line(std::string("feature 'pro'    : ") + (license_.hasFeature("pro") ? "ON" : "off"));
    y += 10;
    line("C: copy machine ID   V: install key from clipboard");
    line("G: issue demo license   X: remove license");
    if (!message_.empty()) { y += 10; line(message_); }

    license_.drawWarning();
}

void tcApp::keyPressed(int key) {
    if (key == 'C' || key == 'c') {
        setClipboardString(license_.getRequestId());
        message_ = "machine ID copied";
    } else if (key == 'V' || key == 'v') {
        auto s = license_.install(getClipboardString());
        message_ = std::string("install: ") + tcx::toString(s);
    } else if (key == 'G' || key == 'g') {
        issueDemoLicense();
    } else if (key == 'X' || key == 'x') {
        std::error_code ec;
        std::filesystem::remove(getUserDataPath(tcx::License::kDefaultFileName), ec);
        license_.load();
        message_ = "license removed";
    }
}

// What license-keygen does, inlined for the demo.
void tcApp::issueDemoLicense() {
    tcx::license::Bytes seed;
    tcx::license::fromHex(kDemoSeed, seed);

    tcx::LicenseInfo info;
    info.product   = kProduct;
    info.licensee  = "demo";
    info.bindingId = license_.getRequestId();
    info.features  = {"export", "pro"};
    info.issued    = tcx::license::todayUtc();

    const std::string key = tcx::license::issueKey(info, seed.data());
    tcx::license::wipe(seed.data(), seed.size());

    auto s = license_.install(key);
    message_ = std::string("demo license: ") + tcx::toString(s) +
               " -> " + getUserDataPath(tcx::License::kDefaultFileName).string();
}

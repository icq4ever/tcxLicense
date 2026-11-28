// =============================================================================
// license-keygen - issue tcxLicense keys
// =============================================================================
//
//   license-keygen keypair    --out <dir> --name <name> [--product <product>] [--no-password]
//   license-keygen issue      --key <app.key> --machine <ID>
//                             [--licensee <who>] [--features a,b,c]
//                             [--expires YYYY-MM-DD] [--note <text>] [--out <file>]
//   license-keygen verify     --pub <hex | app.pub.hex> --license <file | key>
//   license-keygen passwd     --key <app.key>     set or change the password
//   license-keygen pubkey     --key <app.key>     print the public key
//   license-keygen machine-id --product <product> | --key <app.key>
//
// Private keys are stored encrypted with a password (Argon2id +
// XChaCha20-Poly1305, see tcxLicenseKeyFile.h). The password is asked for on
// the terminal, or read from the TCXLICENSE_PASSWORD environment variable
// (for scripts). passwd reads it from TCXLICENSE_NEW_PASSWORD.
//
// The private key never ships with the app. Anyone who has it (and its
// password) can issue licenses for that app.
// =============================================================================

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <conio.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

#include "tcxLicenseCrypto.h"
#include "tcxLicenseKey.h"
#include "tcxLicenseKeyFile.h"
#include "tcxLicenseMachineId.h"

namespace fs = std::filesystem;
using namespace tcx::license;

namespace {

int usage() {
    std::cerr <<
        "usage:\n"
        "  license-keygen keypair    --out <dir> --name <name> [--product <product>] [--no-password]\n"
        "  license-keygen issue      --key <app.key> --machine <ID>\n"
        "                            [--licensee <who>] [--features a,b,c]\n"
        "                            [--expires YYYY-MM-DD] [--note <text>] [--out <file>]\n"
        "  license-keygen verify     --pub <hex|app.pub.hex> --license <file|key>\n"
        "  license-keygen passwd     --key <app.key>\n"
        "  license-keygen pubkey     --key <app.key>\n"
        "  license-keygen machine-id --product <product> | --key <app.key>\n"
        "\n"
        "keypair: --name is the file name, and also the product unless --product is given.\n"
        "The product is what the app passes to setProduct(); it is stored in the key\n"
        "file, and issue always takes it from there.\n"
        "\n"
        "password: asked on the terminal, or TCXLICENSE_PASSWORD (and\n"
        "TCXLICENSE_NEW_PASSWORD for passwd).\n";
    return 2;
}

const std::set<std::string> kFlags = {"no-password"};

bool parseArgs(int argc, char** argv, int from, std::map<std::string, std::string>& m) {
    for (int i = from; i < argc; ++i) {
        std::string a = argv[i];
        if (a.rfind("--", 0) != 0) return false;
        a = a.substr(2);
        if (kFlags.count(a)) { m[a] = "1"; continue; }
        if (i + 1 >= argc) return false;
        m[a] = argv[++i];
    }
    return true;
}

// ---------------------------------------------------------------------------
// password input
// ---------------------------------------------------------------------------

// True when stdin is an interactive console (not a pipe, file or /dev/null).
bool stdinIsConsole() {
#if defined(_WIN32)
    DWORD mode = 0;
    return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode) != 0;
#else
    return isatty(STDIN_FILENO) != 0;
#endif
}

std::string readHidden(const std::string& prompt) {
    std::cerr << prompt << std::flush;
    std::string s;
    if (!stdinIsConsole()) {
        // Piped / redirected / non-interactive shell: never wait on a keyboard.
        // Read one line from stdin (empty at EOF) and let the caller reject "".
        std::getline(std::cin, s);
        if (!s.empty() && s.back() == '\r') s.pop_back();
        std::cerr << "\n";
        return s;
    }
#if defined(_WIN32)
    for (;;) {
        int c = _getch();
        if (c == '\r' || c == '\n' || c == EOF) break;
        if (c == 3) { std::cerr << "\n"; std::exit(130); }      // Ctrl+C
        if (c == '\b') { if (!s.empty()) s.pop_back(); continue; }
        if (c == 0 || c == 0xE0) { _getch(); continue; }        // arrow keys etc.
        s.push_back(static_cast<char>(c));
    }
#else
    termios old{};
    const bool tty = tcgetattr(STDIN_FILENO, &old) == 0;
    if (tty) {
        termios noecho = old;
        noecho.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        tcsetattr(STDIN_FILENO, TCSANOW, &noecho);
    }
    std::getline(std::cin, s);
    if (tty) tcsetattr(STDIN_FILENO, TCSANOW, &old);
#endif
    std::cerr << "\n";
    return s;
}

std::string envOr(const char* name) {
#if defined(_WIN32)
    char* v = nullptr;
    size_t n = 0;
    if (_dupenv_s(&v, &n, name) != 0 || !v) return {};
    std::string s(v);
    std::free(v);
    return s;
#else
    const char* v = std::getenv(name);
    return v ? std::string(v) : std::string();
#endif
}

// Existing password: env var or one prompt.
std::string askPassword(const std::string& what) {
    std::string env = envOr("TCXLICENSE_PASSWORD");
    if (!env.empty()) return env;
    std::string p = readHidden("password for " + what + ": ");
    if (p.empty()) std::cerr << "no password given (set TCXLICENSE_PASSWORD when not on a terminal)\n";
    return p;
}

// New password: env var, or prompt twice. "" on mismatch / too short.
std::string askNewPassword(const char* envName) {
    std::string env = envOr(envName);
    if (!env.empty()) return env;
    std::string a = readHidden("new password (12+ characters): ");
    if (a.size() < 12) { std::cerr << "too short\n"; return {}; }
    std::string b = readHidden("repeat: ");
    if (a != b) { std::cerr << "passwords do not match\n"; return {}; }
    return a;
}

// Reads a private key, asking for the password only if the file needs one.
bool loadSeed(const std::string& path, uint8_t seed[kSeedSize], bool warnPlain = true) {
    bool encrypted = false;
    KeyFileError e = readKeyFile(path, "", seed, &encrypted);
    if (e == KeyFileError::NeedPassword) {
        e = readKeyFile(path, askPassword(fs::path(path).filename().string()), seed, &encrypted);
    }
    if (e != KeyFileError::None) {
        std::cerr << path << ": " << toString(e) << "\n";
        return false;
    }
    if (!encrypted && warnPlain) {
        std::cerr << "warning: " << path << " is not password-protected. "
                  << "Run 'license-keygen passwd --key " << path << "'.\n";
    }
    return true;
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// File contents without '#' comment lines, or the argument itself if it is
// not a file.
std::string readArgOrFile(const std::string& arg) {
    std::error_code ec;
    if (!fs::is_regular_file(arg, ec)) return arg;
    std::ifstream f(arg, std::ios::binary);
    std::string out, line;
    while (std::getline(f, line)) {
        if (!line.empty() && line[0] == '#') continue;
        out += line;
    }
    return out;
}

bool writeFile(const fs::path& p, const std::string& text) {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    return f && (f << text);
}

std::vector<std::string> splitCsv(const std::string& s) {
    std::vector<std::string> out;
    std::stringstream ss(s);
    for (std::string item; std::getline(ss, item, ',');) {
        size_t b = item.find_first_not_of(" \t"), e = item.find_last_not_of(" \t");
        if (b != std::string::npos) out.push_back(item.substr(b, e - b + 1));
    }
    return out;
}

// ---------------------------------------------------------------------------
// commands
// ---------------------------------------------------------------------------

int cmdKeypair(std::map<std::string, std::string>& a) {
    if (!a.count("out") || !a.count("name")) return usage();
    // --name: file name. --product: the app's setProduct() string, default = --name.
    const std::string name    = a["name"];
    const std::string product = a.count("product") ? a["product"] : name;
    if (!isValidProductName(name)) {
        std::cerr << "--name: 1-64 characters of A-Z a-z 0-9 . _ -\n";
        return 1;
    }
    if (!isValidProductName(product)) {
        std::cerr << "--product: 1-64 characters of A-Z a-z 0-9 . _ -\n";
        return 1;
    }
    const bool plain = a.count("no-password") > 0;
    const fs::path dir = a["out"];
    std::error_code ec;
    fs::create_directories(dir, ec);

    const fs::path privPath = dir / (name + (plain ? ".priv.hex" : ".key"));
    const fs::path pubPath  = dir / (name + ".pub.hex");
    if (fs::exists(privPath, ec) || fs::exists(pubPath, ec)) {
        std::cerr << "refusing to overwrite keys in " << dir.string()
                  << " (licenses issued with them would stop working)\n";
        return 1;
    }

    std::string password;
    if (!plain) {
        password = askNewPassword("TCXLICENSE_PASSWORD");
        if (password.empty()) return 1;
    }

    uint8_t seed[kSeedSize], pub[kPublicKeySize];
    if (!generateKeyPair(seed, pub)) { std::cerr << "no random source\n"; return 1; }
    const std::string pubHex = toHex(pub, sizeof(pub));

    bool ok;
    if (plain) {
        ok = writeFile(privPath, "# tcxLicense PRIVATE key for '" + product +
                       "' (NOT encrypted). Do not ship, do not commit.\n"
                       "# product: " + product + "\n" +
                       toHex(seed, sizeof(seed)) + "\n");
    } else {
        ok = writeKeyFile(privPath, seed, password,
                          "tcxLicense private key for '" + product + "' (encrypted). Do not ship.",
                          product) == KeyFileError::None;
    }
    wipe(seed, sizeof(seed));
    ok = ok && writeFile(pubPath,
        "# tcxLicense public key for '" + product + "'. Goes into the app.\n" + pubHex + "\n");
    if (!ok) { std::cerr << "could not write key files in " << dir.string() << "\n"; return 1; }

    std::cout << "product:     " << product << "\n"
              << "private key: " << privPath.string() << (plain ? "  (NOT encrypted)" : "") << "\n"
              << "public key:  " << pubPath.string() << "\n\n"
              << "in the app:\n"
              << "  license.setProduct(\"" << product << "\");\n"
              << "  license.setPublicKey(\"" << pubHex << "\");\n";
    return 0;
}

int cmdIssue(std::map<std::string, std::string>& a) {
    if (!a.count("key") || !a.count("machine")) return usage();

    // The product is fixed when the key pair is made and read from the key file.
    if (a.count("product")) {
        std::cerr << "issue has no --product: the product comes from the key file "
                     "(set with keypair --name / --product)\n";
        return 1;
    }
    const std::string product = readKeyFileProduct(a["key"]);
    if (product.empty()) {
        std::cerr << a["key"] << " has no product name (made by an older version). "
                     "Make a new key pair with keypair.\n";
        return 1;
    }

    LicenseInfo info;
    info.product     = product;
    info.licensee    = a.count("licensee") ? a["licensee"] : "";
    info.bindingType = "machine";
    info.bindingId   = a["machine"];
    if (a.count("features")) info.features = splitCsv(a["features"]);
    info.issued      = todayUtc();
    info.expires     = a.count("expires") ? a["expires"] : "";
    info.note        = a.count("note") ? a["note"] : "";

    // Check the input before asking for a password.
    if (normalizeId(info.bindingId).size() != 24) {
        std::cerr << "--machine: expected a machine ID like A3F9-1C22-0B7E-9D41-55C0-E2A8\n";
        return 1;
    }
    if (!info.expires.empty() && !isDate(info.expires)) {
        std::cerr << "--expires: expected YYYY-MM-DD\n";
        return 1;
    }

    uint8_t seed[kSeedSize];
    if (!loadSeed(a["key"], seed)) return 1;
    std::cerr << "product: " << info.product << "\n";

    const std::string key = issueKey(info, seed);

    // Check the result against the matching public key before handing it out.
    uint8_t pub[kPublicKeySize];
    publicKeyFromSeed(seed, pub);
    wipe(seed, sizeof(seed));
    LicenseInfo back;
    if (readKey(key, pub, back) != KeyError::None) { std::cerr << "self-check failed\n"; return 1; }

    if (a.count("out")) {
        if (!writeFile(a["out"], key + "\n")) { std::cerr << "could not write " << a["out"] << "\n"; return 1; }
        std::cerr << "wrote " << a["out"] << "\n";
    } else {
        std::cout << key << "\n";
    }
    return 0;
}

int cmdVerify(std::map<std::string, std::string>& a) {
    if (!a.count("pub") || !a.count("license")) return usage();
    Bytes pub;
    if (!fromHex(readArgOrFile(a["pub"]), pub) || pub.size() != kPublicKeySize) {
        std::cerr << "--pub: not a 32-byte public key\n";
        return 1;
    }
    LicenseInfo info;
    switch (readKey(readArgOrFile(a["license"]), pub.data(), info)) {
        case KeyError::Malformed:    std::cout << "MALFORMED\n"; return 1;
        case KeyError::BadSignature: std::cout << "BAD SIGNATURE (other key, or edited)\n"; return 1;
        case KeyError::None:         break;
    }
    std::cout << "signature OK\n"
              << "  product   " << info.product << "\n"
              << "  licensee  " << info.licensee << "\n"
              << "  binding   " << info.bindingType << " " << info.bindingId << "\n"
              << "  features ";
    for (auto& f : info.features) std::cout << " " << f;
    std::cout << "\n"
              << "  issued    " << info.issued << "\n"
              << "  expires   " << (info.expires.empty() ? "never" : info.expires) << "\n";
    if (!info.note.empty()) std::cout << "  note      " << info.note << "\n";
    return 0;
}

int cmdPasswd(std::map<std::string, std::string>& a) {
    if (!a.count("key")) return usage();
    const fs::path path = a["key"];

    uint8_t seed[kSeedSize];
    if (!loadSeed(path.string(), seed, false)) return 1;

    const std::string password = askNewPassword("TCXLICENSE_NEW_PASSWORD");
    if (password.empty()) { wipe(seed, sizeof(seed)); return 1; }

    // A plain "app.priv.hex" becomes "app.key"; an encrypted file is rewritten in place.
    fs::path out = path;
    const std::string fn = path.filename().string();
    const std::string plainExt = ".priv.hex";
    if (fn.size() > plainExt.size() && fn.compare(fn.size() - plainExt.size(), plainExt.size(), plainExt) == 0)
        out = path.parent_path() / (fn.substr(0, fn.size() - plainExt.size()) + ".key");

    const std::string product = readKeyFileProduct(path);
    const KeyFileError e = writeKeyFile(out, seed, password,
        "tcxLicense private key" + (product.empty() ? std::string() : " for '" + product + "'") +
        " (encrypted). Do not ship.", product);
    wipe(seed, sizeof(seed));
    if (e != KeyFileError::None) { std::cerr << toString(e) << "\n"; return 1; }

    std::cout << "wrote " << out.string() << "\n";
    if (out != path) {
        std::error_code ec;
        fs::remove(path, ec);
        std::cout << (ec ? "could not delete the unencrypted " : "deleted the unencrypted ")
                  << path.string() << "\n";
    }
    return 0;
}

int cmdPubkey(std::map<std::string, std::string>& a) {
    if (!a.count("key")) return usage();
    uint8_t seed[kSeedSize], pub[kPublicKeySize];
    if (!loadSeed(a["key"], seed)) return 1;
    publicKeyFromSeed(seed, pub);
    wipe(seed, sizeof(seed));
    std::cout << toHex(pub, sizeof(pub)) << "\n";
    return 0;
}

int cmdMachineId(std::map<std::string, std::string>& a) {
    // The machine ID depends on the product (tcx::License uses it as the salt).
    std::string product;
    if (a.count("product"))  product = a["product"];
    else if (a.count("key")) product = readKeyFileProduct(a["key"]);
    else return usage();
    if (product.empty()) { std::cerr << "no product name\n"; return 1; }
    const std::string id = computeMachineId(product);
    if (id.empty()) { std::cerr << "no usable hardware ID on this machine\n"; return 1; }
    std::cout << id << "\n";
    std::cerr << "sources:";
    for (auto& c : collectMachineIdComponents()) std::cerr << " " << c.name;
    std::cerr << "\n";
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) return usage();
    const std::string cmd = argv[1];
    std::map<std::string, std::string> args;
    if (!parseArgs(argc, argv, 2, args)) return usage();

    if (cmd == "keypair")    return cmdKeypair(args);
    if (cmd == "issue")      return cmdIssue(args);
    if (cmd == "verify")     return cmdVerify(args);
    if (cmd == "passwd")     return cmdPasswd(args);
    if (cmd == "pubkey")     return cmdPubkey(args);
    if (cmd == "machine-id") return cmdMachineId(args);
    return usage();
}

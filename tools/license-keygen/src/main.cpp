// =============================================================================
// license-keygen - issue tcxLicense keys
// =============================================================================
//
//   license-keygen keypair  --out <dir> [--name <app>]
//   license-keygen issue    --key <app.priv.hex> --product <app> --machine <ID>
//                           [--licensee <who>] [--features a,b,c]
//                           [--expires YYYY-MM-DD] [--note <text>] [--out <file>]
//   license-keygen verify   --pub <hex | app.pub.hex> --license <file | key>
//   license-keygen machine-id --salt <app>
//
// The private key file never ships with the app. Keep it (and a backup) off
// any repository: anyone who has it can issue licenses for that app.
// =============================================================================

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include "tcxLicenseCrypto.h"
#include "tcxLicenseKey.h"
#include "tcxLicenseMachineId.h"

namespace fs = std::filesystem;
using namespace tcx::license;

namespace {

int usage() {
    std::cerr <<
        "usage:\n"
        "  license-keygen keypair    --out <dir> [--name <app>]\n"
        "  license-keygen issue      --key <app.priv.hex> --product <app> --machine <ID>\n"
        "                            [--licensee <who>] [--features a,b,c]\n"
        "                            [--expires YYYY-MM-DD] [--note <text>] [--out <file>]\n"
        "  license-keygen verify     --pub <hex|app.pub.hex> --license <file|key>\n"
        "  license-keygen machine-id --salt <app>\n";
    return 2;
}

std::map<std::string, std::string> parseArgs(int argc, char** argv, int from) {
    std::map<std::string, std::string> m;
    for (int i = from; i < argc; ++i) {
        std::string a = argv[i];
        if (a.rfind("--", 0) == 0 && i + 1 < argc) m[a.substr(2)] = argv[++i];
        else m["?"] = a;   // stray argument
    }
    return m;
}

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

int cmdKeypair(std::map<std::string, std::string>& a) {
    if (!a.count("out")) return usage();
    const std::string name = a.count("name") ? a["name"] : "app";
    const fs::path dir = a["out"];
    std::error_code ec;
    fs::create_directories(dir, ec);

    const fs::path privPath = dir / (name + ".priv.hex");
    const fs::path pubPath  = dir / (name + ".pub.hex");
    if (fs::exists(privPath, ec)) {
        std::cerr << "refusing to overwrite " << privPath.string()
                  << " (licenses issued with it would stop working)\n";
        return 1;
    }

    uint8_t seed[kSeedSize], pub[kPublicKeySize];
    if (!generateKeyPair(seed, pub)) { std::cerr << "no random source\n"; return 1; }

    const std::string seedHex = toHex(seed, sizeof(seed));
    const std::string pubHex  = toHex(pub, sizeof(pub));
    wipe(seed, sizeof(seed));

    bool ok = writeFile(privPath,
        "# tcxLicense PRIVATE key for '" + name + "'. Do not ship, do not commit.\n" + seedHex + "\n");
    ok = ok && writeFile(pubPath,
        "# tcxLicense public key for '" + name + "'. Goes into the app.\n" + pubHex + "\n");
    if (!ok) { std::cerr << "could not write key files in " << dir.string() << "\n"; return 1; }

    std::cout << "private key: " << privPath.string() << "\n"
              << "public key:  " << pubPath.string() << "\n\n"
              << "in the app:\n"
              << "  license.setPublicKey(\"" << pubHex << "\");\n";
    return 0;
}

bool loadSeed(const std::string& arg, uint8_t seed[kSeedSize]) {
    Bytes b;
    if (!fromHex(readArgOrFile(arg), b) || b.size() != kSeedSize) return false;
    std::copy(b.begin(), b.end(), seed);
    wipe(b.data(), b.size());
    return true;
}

int cmdIssue(std::map<std::string, std::string>& a) {
    if (!a.count("key") || !a.count("product") || !a.count("machine")) return usage();

    uint8_t seed[kSeedSize];
    if (!loadSeed(a["key"], seed)) { std::cerr << "--key: not a 32-byte private key\n"; return 1; }

    LicenseInfo info;
    info.product   = a["product"];
    info.licensee  = a.count("licensee") ? a["licensee"] : "";
    info.bindingType = "machine";
    info.bindingId = a["machine"];
    if (a.count("features")) info.features = splitCsv(a["features"]);
    info.issued    = todayUtc();
    info.expires   = a.count("expires") ? a["expires"] : "";
    info.note      = a.count("note") ? a["note"] : "";

    if (normalizeId(info.bindingId).size() != 24) {
        std::cerr << "--machine: expected a machine ID like A3F9-1C22-0B7E-9D41-55C0-E2A8\n";
        wipe(seed, sizeof(seed));
        return 1;
    }
    if (!info.expires.empty() && !isDate(info.expires)) {
        std::cerr << "--expires: expected YYYY-MM-DD\n";
        wipe(seed, sizeof(seed));
        return 1;
    }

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

int cmdMachineId(std::map<std::string, std::string>& a) {
    if (!a.count("salt")) return usage();
    const std::string id = computeMachineId(a["salt"]);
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
    auto args = parseArgs(argc, argv, 2);
    if (args.count("?")) return usage();

    if (cmd == "keypair")    return cmdKeypair(args);
    if (cmd == "issue")      return cmdIssue(args);
    if (cmd == "verify")     return cmdVerify(args);
    if (cmd == "machine-id") return cmdMachineId(args);
    return usage();
}

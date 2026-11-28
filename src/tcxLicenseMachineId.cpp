#include "tcxLicenseMachineId.h"
#include "tcxLicenseCrypto.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>

#if defined(_WIN32)
    #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
    #endif
    #ifndef NOMINMAX
    #define NOMINMAX
    #endif
    #include <windows.h>
#elif defined(__APPLE__)
    #include <TargetConditionals.h>
    #if TARGET_OS_OSX
    #include <CoreFoundation/CoreFoundation.h>
    #include <IOKit/IOKitLib.h>
    #endif
#endif

namespace tcx::license {

namespace {

std::string trim(const std::string& s) {
    size_t b = 0, e = s.size();
    while (b < e && (std::isspace(static_cast<unsigned char>(s[b])) || s[b] == '\0')) ++b;
    while (e > b && (std::isspace(static_cast<unsigned char>(s[e - 1])) || s[e - 1] == '\0')) --e;
    return s.substr(b, e - b);
}

std::string lower(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// Placeholder values firmware vendors leave in unprogrammed fields.
bool isPlaceholder(const std::string& raw) {
    std::string v = lower(trim(raw));
    if (v.empty()) return true;

    // All one repeated character: "0000000", "FFFFFFFF", "xxxxxxxx", "........"
    bool same = std::all_of(v.begin(), v.end(), [&](char c) { return c == v[0] || c == '-'; });
    if (same) return true;

    static const char* junk[] = {
        "to be filled by o.e.m.", "to be filled by oem", "default string",
        "system serial number", "base board serial number", "system product name",
        "not applicable", "not specified", "not available", "none", "n/a", "na",
        "o.e.m.", "oem", "123456789", "0123456789", "serial", "unknown",
        "chassis serial number", "invalid", "empty",
        "03000200-0400-0500-0006-000700080009",   // common dummy UUID
    };
    for (const char* j : junk) if (v == j) return true;
    return false;
}

void add(std::vector<MachineIdComponent>& out, const char* name, const std::string& value) {
    std::string v = trim(value);
    if (!isPlaceholder(v)) out.push_back({name, v});
}

// -----------------------------------------------------------------------------
#if defined(_WIN32)

// SMBIOS structure: header (type, length, handle) + formatted area, then a
// string set terminated by two NULs. String fields hold a 1-based index.
std::string smbiosString(const uint8_t* s, const uint8_t* end, uint8_t index) {
    if (index == 0) return {};
    const uint8_t* p = s + s[1];   // first string
    for (uint8_t i = 1; p < end && *p; ++i) {
        const uint8_t* q = p;
        while (q < end && *q) ++q;
        if (i == index) return std::string(reinterpret_cast<const char*>(p), q - p);
        p = q + 1;
    }
    return {};
}

void collectPlatform(std::vector<MachineIdComponent>& out) {
    const DWORD sig = 'RSMB';
    UINT size = GetSystemFirmwareTable(sig, 0, nullptr, 0);
    if (size == 0) return;
    std::vector<uint8_t> buf(size);
    if (GetSystemFirmwareTable(sig, 0, buf.data(), size) != size) return;

    // RawSMBIOSData: Used20CallingMethod, Major, Minor, DmiRevision (1 byte each),
    // Length (DWORD), then the table.
    if (buf.size() < 8) return;
    uint32_t tableLen = 0;
    std::memcpy(&tableLen, buf.data() + 4, 4);
    const uint8_t* p   = buf.data() + 8;
    const uint8_t* end = p + std::min<size_t>(tableLen, buf.size() - 8);

    std::string boardMfr, boardProduct, boardSerial, systemUuid;

    while (p + 4 <= end) {
        const uint8_t type = p[0];
        const uint8_t len  = p[1];
        if (len < 4 || p + len > end) break;

        if (type == 1 && len >= 0x19 && systemUuid.empty()) {
            // UUID at 0x08 (16 bytes). Printed in the SMBIOS 2.6+ byte order.
            const uint8_t* u = p + 0x08;
            char tmp[37];
            std::snprintf(tmp, sizeof(tmp),
                "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6],
                u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
            systemUuid = tmp;
        } else if (type == 2 && len >= 0x08 && boardSerial.empty()) {
            boardMfr     = smbiosString(p, end, p[0x04]);
            boardProduct = smbiosString(p, end, p[0x05]);
            boardSerial  = smbiosString(p, end, p[0x07]);
        } else if (type == 127) {
            break;   // end-of-table
        }

        // Skip formatted area + string set (ends with "\0\0").
        const uint8_t* q = p + len;
        while (q + 1 < end && !(q[0] == 0 && q[1] == 0)) ++q;
        p = q + 2;
    }

    // Manufacturer/product alone do not identify a board; they are only kept
    // when a real serial or UUID is present.
    std::vector<MachineIdComponent> ids;
    add(ids, "smbios.board.serial", boardSerial);
    add(ids, "smbios.system.uuid", systemUuid);
    if (ids.empty()) return;
    add(out, "smbios.board.manufacturer", boardMfr);
    add(out, "smbios.board.product", boardProduct);
    out.insert(out.end(), ids.begin(), ids.end());
}

// -----------------------------------------------------------------------------
#elif defined(__APPLE__) && TARGET_OS_OSX

std::string registryString(io_service_t service, const char* key) {
    CFStringRef cfKey = CFStringCreateWithCString(kCFAllocatorDefault, key, kCFStringEncodingUTF8);
    CFTypeRef ref = IORegistryEntryCreateCFProperty(service, cfKey, kCFAllocatorDefault, 0);
    CFRelease(cfKey);
    std::string result;
    if (ref && CFGetTypeID(ref) == CFStringGetTypeID()) {
        char buf[256];
        if (CFStringGetCString(static_cast<CFStringRef>(ref), buf, sizeof(buf), kCFStringEncodingUTF8))
            result = buf;
    }
    if (ref) CFRelease(ref);
    return result;
}

void collectPlatform(std::vector<MachineIdComponent>& out) {
    // 0 is the default main port (kIOMainPortDefault / kIOMasterPortDefault).
    io_service_t service = IOServiceGetMatchingService(0, IOServiceMatching("IOPlatformExpertDevice"));
    if (!service) return;
    add(out, "iokit.platform.uuid",   registryString(service, "IOPlatformUUID"));
    add(out, "iokit.platform.serial", registryString(service, "IOPlatformSerialNumber"));
    IOObjectRelease(service);
}

// -----------------------------------------------------------------------------
#elif defined(__linux__) && !defined(__ANDROID__)

std::string readFile(const char* path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    std::string s((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    return trim(s);
}

void collectPlatform(std::vector<MachineIdComponent>& out) {
    add(out, "devicetree.serial", readFile("/sys/firmware/devicetree/base/serial-number"));

    std::string mid = readFile("/etc/machine-id");
    if (mid.empty()) mid = readFile("/var/lib/dbus/machine-id");
    add(out, "os.machine-id", mid);

    if (out.empty()) return;   // board names alone are not an ID
    add(out, "dmi.board.vendor", readFile("/sys/class/dmi/id/board_vendor"));
    add(out, "dmi.board.name",   readFile("/sys/class/dmi/id/board_name"));
    add(out, "dmi.product.name", readFile("/sys/class/dmi/id/product_name"));
}

// -----------------------------------------------------------------------------
#else

void collectPlatform(std::vector<MachineIdComponent>&) {
    // iOS, Android, Web: no machine binding. computeMachineId() returns "".
}

#endif

}  // namespace

std::vector<MachineIdComponent> collectMachineIdComponents() {
    std::vector<MachineIdComponent> out;
    collectPlatform(out);
    return out;
}

std::string computeMachineId(const std::string& salt) {
    auto parts = collectMachineIdComponents();
    if (parts.empty()) return {};

    std::string msg = "tcxLicense/machine/v1\n";
    msg += salt;
    for (const auto& p : parts) {
        msg += '\n';
        msg += p.name;
        msg += '=';
        msg += p.value;
    }

    uint8_t digest[12];
    hash(digest, sizeof(digest), reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
    wipe(msg.data(), msg.size());

    std::string hex = toHex(digest, sizeof(digest));
    std::string id;
    for (size_t i = 0; i < hex.size(); ++i) {
        if (i && i % 4 == 0) id += '-';
        id += static_cast<char>(std::toupper(static_cast<unsigned char>(hex[i])));
    }
    return id;
}

std::string normalizeId(const std::string& id) {
    std::string out;
    for (char c : id) {
        unsigned char u = static_cast<unsigned char>(c);
        if (std::isalnum(u)) out += static_cast<char>(std::toupper(u));
    }
    return out;
}

}  // namespace tcx::license

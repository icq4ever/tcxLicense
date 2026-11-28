#pragma once

// =============================================================================
// tcxLicenseMachineId - a stable, per-app ID for "this computer"
// =============================================================================
//
// Sources, per platform (only values that look real are used; placeholder
// strings such as "To be filled by O.E.M." or an all-zero UUID are dropped):
//
//   Windows  SMBIOS (GetSystemFirmwareTable 'RSMB', no admin rights needed)
//              type 2 baseboard: manufacturer, product, serial
//              type 1 system:    UUID
//   macOS    IOKit IOPlatformExpertDevice: IOPlatformUUID, IOPlatformSerialNumber
//   Linux    world-readable files only, so the ID is the same with or
//            without root:
//              /sys/firmware/devicetree/base/serial-number  (Raspberry Pi, Jetson, ...)
//              /etc/machine-id  (changes when the OS is reinstalled)
//              /sys/class/dmi/id/{board_vendor,board_name,product_name}
//            The DMI board serial / product UUID need root on most distros
//            and are not used.
//
// The ID shown to people is BLAKE2b(domain | salt | components), 96 bits,
// printed as 6 groups of 4 hex digits. Raw serials never leave this file.
// The salt is per app (tcx::License uses the product name), so two apps on
// one computer show different IDs.
//
// The same computer gives a different ID under a different OS (dual boot).
// =============================================================================

#include <string>
#include <vector>

namespace tcx::license {

struct MachineIdComponent {
    std::string name;    // e.g. "smbios.board.serial"
    std::string value;   // raw value: do not log or display
};

// Raw hardware identifiers that went into the ID, in a fixed order.
std::vector<MachineIdComponent> collectMachineIdComponents();

// "A3F9-1C22-0B7E-9D41-55C0-E2A8", or "" when no source was usable.
std::string computeMachineId(const std::string& salt);

// Uppercase and keep only [0-9A-Z], so "a3f9 1c22" and "A3F9-1C22" compare equal.
std::string normalizeId(const std::string& id);

}  // namespace tcx::license

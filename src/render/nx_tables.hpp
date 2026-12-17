#pragma once

#include <cstdint>

namespace armgame::render {

// Authoritative Switch Horizon NX Result module, kernel description, and HIPC command tables
// (SwitchBrew Error codes & IPC Marshalling / libnx result.h).

inline const char* nx_module_name(uint32_t mod) {
  switch (mod) {
    case 1: return "Kernel";
    case 2: return "FS";
    case 3: return "OS";
    case 4: return "HTCS";
    case 5: return "NCM";
    case 6: return "DD";
    case 7: return "Osdbg";
    case 8: return "LR";
    case 9: return "Loader";
    case 10: return "SF";
    case 11: return "SF_HIPC";
    case 12: return "TMA";
    case 13: return "DMNT";
    case 14: return "GDS";
    case 15: return "PM";
    case 16: return "NS";
    case 17: return "BSDSockets";
    case 18: return "HTC";
    case 19: return "TSC";
    case 20: return "KVDB";
    case 21: return "SM";
    case 22: return "RO";
    case 23: return "GC";
    case 24: return "SDMMC";
    case 25: return "OVLN";
    case 26: return "SPL";
    case 35: return "TIPC";
    case 100: return "ETHC";
    case 101: return "I2C";
    case 102: return "GPIO";
    case 103: return "UART";
    case 105: return "Settings";
    case 107: return "WLAN";
    case 108: return "XCD";
    case 110: return "NIFM";
    case 111: return "Hwopus";
    case 113: return "Bluetooth";
    case 114: return "VI";
    case 115: return "NFP";
    case 116: return "Time";
    case 117: return "FGM";
    case 118: return "OE";
    case 120: return "PCIe";
    case 121: return "Friends";
    case 122: return "BCAT";
    case 123: return "SSL";
    case 124: return "Account";
    case 125: return "News";
    case 126: return "Mii";
    case 127: return "NFC";
    case 128: return "AM";
    case 129: return "PlayReport";
    case 130: return "AHID";
    case 132: return "Qlaunch";
    case 133: return "PCV";
    case 134: return "OMM";
    case 135: return "BPC";
    case 136: return "PSM";
    case 137: return "NIM";
    case 138: return "PSC";
    case 139: return "TC";
    case 140: return "USB";
    case 141: return "NSD";
    case 142: return "PCTL";
    case 143: return "BTM";
    case 145: return "ETicket";
    case 146: return "NGC";
    case 147: return "ERPT";
    case 148: return "APM";
    case 150: return "Profiler";
    case 151: return "ErrorUpload";
    case 153: return "Audio";
    case 154: return "NPNS";
    case 155: return "NPNSHTTP";
    case 157: return "ARP";
    case 158: return "SWKBD";
    case 159: return "Boot";
    case 161: return "NFCMifare";
    case 162: return "UserlandAssert";
    case 163: return "Fatal";
    case 164: return "NIMShop";
    case 165: return "SPSM";
    case 167: return "BGTC";
    case 168: return "UserlandCrash";
    case 180: return "SREPO";
    case 181: return "Dauth";
    case 202: return "HID";
    case 203: return "LDN";
    case 205: return "Irsensor";
    case 206: return "Capture";
    case 208: return "Manu";
    case 209: return "ATK";
    case 210: return "Web";
    case 212: return "GRC";
    case 216: return "Migration";
    case 217: return "MigrationIdc";
    case 345: return "Libnx";
    case 346: return "HomebrewAbi";
    case 347: return "HomebrewLoader";
    case 348: return "LibnxNvidia";
    case 349: return "LibnxBinder";
    default: return nullptr;
  }
}

inline const char* nx_kernel_desc_name(uint32_t desc) {
  switch (desc) {
    case 7: return "OutOfSessions";
    case 14: return "InvalidCapabilityDescriptor";
    case 33: return "NotImplemented";
    case 59: return "ThreadTerminating";
    case 70: return "OutOfDebugEvents";
    case 101: return "InvalidSize";
    case 102: return "InvalidAddress";
    case 103: return "ResourceExhausted";
    case 104: return "OutOfMemory";
    case 105: return "OutOfHandles";
    case 106: return "InvalidMemoryState";
    case 108: return "InvalidMemoryPermissions";
    case 110: return "InvalidMemoryRange";
    case 112: return "InvalidPriority";
    case 113: return "InvalidCoreId";
    case 114: return "InvalidHandle";
    case 115: return "InvalidUserBuffer";
    case 116: return "InvalidCombination";
    case 117: return "TimedOut";
    case 118: return "Cancelled";
    case 119: return "OutOfRange";
    case 120: return "InvalidEnumValue";
    case 121: return "NotFound";
    case 122: return "AlreadyExists";
    case 123: return "ConnectionClosed";
    case 124: return "UnhandledUserInterrupt";
    case 125: return "InvalidState";
    case 126: return "ReservedValue";
    case 127: return "InvalidHwBreakpoint";
    case 128: return "FatalUserException";
    case 129: return "OwnedByAnotherProcess";
    case 131: return "ConnectionRefused";
    case 132: return "OutOfResource";
    case 259: return "IpcMapFailed";
    case 260: return "IpcCmdbufTooSmall";
    case 520: return "NotDebugged";
    default: return nullptr;
  }
}

inline const char* nx_hipc_type_name(uint32_t type) {
  switch (type) {
    case 0: return "Invalid";
    case 1: return "LegacyRequest";
    case 2: return "Close";
    case 3: return "LegacyControl";
    case 4: return "Request";
    case 5: return "Control";
    case 6: return "RequestWithContext";
    case 7: return "ControlWithContext";
    case 15: return "TipcClose";
    default: return nullptr;
  }
}

} // namespace armgame::render

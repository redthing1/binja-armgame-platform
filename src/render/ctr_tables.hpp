#pragma once

#include <cstdint>

namespace armgame::render {

// Authoritative 3DS Horizon CTR Result tables (3DBrew / libctru result.h).

inline const char* ctr_level_name(uint32_t level) {
  switch (level) {
    case 0: return "Success";
    case 1: return "Info";
    case 25: return "Status";
    case 26: return "Temporary";
    case 27: return "Permanent";
    case 28: return "Usage";
    case 29: return "Reinitialize";
    case 30: return "Reset";
    case 31: return "Fatal";
    default: return nullptr;
  }
}

inline const char* ctr_summary_name(uint32_t summary) {
  switch (summary) {
    case 0: return "Success";
    case 1: return "NothingHappened";
    case 2: return "WouldBlock";
    case 3: return "OutOfResource";
    case 4: return "NotFound";
    case 5: return "InvalidState";
    case 6: return "NotSupported";
    case 7: return "InvalidArgument";
    case 8: return "WrongArgument";
    case 9: return "Canceled";
    case 10: return "StatusChanged";
    case 11: return "Internal";
    case 63: return "InvalidResultValue";
    default: return nullptr;
  }
}

inline const char* ctr_module_name(uint32_t mod) {
  switch (mod) {
    case 0: return "Common";
    case 1: return "Kernel";
    case 2: return "Util";
    case 3: return "FileServer";
    case 4: return "LoaderServer";
    case 5: return "TCB";
    case 6: return "OS";
    case 7: return "DBG";
    case 8: return "DMNT";
    case 9: return "PDN";
    case 10: return "GSP";
    case 11: return "I2C";
    case 12: return "GPIO";
    case 13: return "DD";
    case 14: return "Codec";
    case 15: return "SPI";
    case 16: return "PXI";
    case 17: return "FS";
    case 18: return "DI";
    case 19: return "HID";
    case 20: return "CAM";
    case 21: return "PI";
    case 22: return "PM";
    case 23: return "PMLow";
    case 24: return "FSI";
    case 25: return "SRV";
    case 26: return "NDM";
    case 27: return "NWM";
    case 28: return "SOC";
    case 29: return "LDR";
    case 30: return "ACC";
    case 31: return "RomFS";
    case 32: return "AM";
    case 33: return "HIO";
    case 34: return "Updater";
    case 35: return "MIC";
    case 36: return "FND";
    case 37: return "MP";
    case 38: return "MPWL";
    case 39: return "AC";
    case 40: return "HTTP";
    case 41: return "DSP";
    case 42: return "SND";
    case 43: return "DLP";
    case 44: return "HIOLow";
    case 45: return "CSND";
    case 46: return "SSL";
    case 47: return "AMLow";
    case 48: return "NEX";
    case 49: return "Friends";
    case 50: return "RDT";
    case 51: return "Applet";
    case 52: return "NIM";
    case 53: return "PTM";
    case 54: return "MIDI";
    case 55: return "MC";
    case 56: return "SWC";
    case 57: return "FatFS";
    case 58: return "NGC";
    case 59: return "CARD";
    case 60: return "CARDNOR";
    case 61: return "SDMC";
    case 62: return "BOSS";
    case 63: return "DBM";
    case 64: return "Config";
    case 65: return "PS";
    case 66: return "CEC";
    case 67: return "IR";
    case 68: return "UDS";
    case 69: return "PL";
    case 70: return "CUP";
    case 71: return "Gyroscope";
    case 72: return "MCU";
    case 73: return "NS";
    case 74: return "News";
    case 75: return "RO";
    case 76: return "GD";
    case 77: return "CardSPI";
    case 78: return "EC";
    case 79: return "WebBrowser";
    case 80: return "Test";
    case 81: return "ENC";
    case 82: return "PIA";
    case 83: return "ACT";
    case 84: return "VCTL";
    case 85: return "OLV";
    case 86: return "NEIA";
    case 87: return "NPNS";
    case 90: return "AVD";
    case 91: return "L2B";
    case 92: return "MVD";
    case 93: return "NFC";
    case 94: return "UART";
    case 95: return "SPM";
    case 96: return "QTM";
    case 97: return "NFP";
    case 254: return "Application";
    case 255: return "InvalidResultValue";
    default: return nullptr;
  }
}

inline const char* ctr_common_desc_name(uint32_t desc) {
  switch (desc) {
    case 0: return "Success";
    case 0x3FF - 23: return "InvalidSelection";
    case 0x3FF - 22: return "TooLarge";
    case 0x3FF - 21: return "NotAuthorized";
    case 0x3FF - 20: return "AlreadyDone";
    case 0x3FF - 19: return "InvalidSize";
    case 0x3FF - 18: return "InvalidEnumValue";
    case 0x3FF - 17: return "InvalidCombination";
    case 0x3FF - 16: return "NoData";
    case 0x3FF - 15: return "Busy";
    case 0x3FF - 14: return "MisalignedAddress";
    case 0x3FF - 13: return "MisalignedSize";
    case 0x3FF - 12: return "OutOfMemory";
    case 0x3FF - 11: return "NotImplemented";
    case 0x3FF - 10: return "InvalidAddress";
    case 0x3FF - 9: return "InvalidPointer";
    case 0x3FF - 8: return "InvalidHandle";
    case 0x3FF - 7: return "NotInitialized";
    case 0x3FF - 6: return "AlreadyInitialized";
    case 0x3FF - 5: return "NotFound";
    case 0x3FF - 4: return "CancelRequested";
    case 0x3FF - 3: return "AlreadyExists";
    case 0x3FF - 2: return "OutOfRange";
    case 0x3FF - 1: return "Timeout";
    case 0x3FF: return "InvalidResultValue";
    default: return nullptr;
  }
}

} // namespace armgame::render

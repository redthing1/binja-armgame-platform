#pragma once

#include <cstdint>
#include <vector>

namespace armgame::data {

struct MmioReg {
  uint32_t addr = 0;
  uint8_t width = 2; // 1, 2, 4, 8, or 16 (byte array)
  const char* name = "";
  const char* desc = "";
  const char* type_name = nullptr; // optional platform typedef (e.g. "GbaIrqMask", "NdsIrqMask", "NdsGxPackedCmd")
};

std::vector<MmioReg> gba_mmio_regs();
std::vector<MmioReg> nds_mmio_regs(bool is_arm9, bool include_dsi);

} // namespace armgame::data

#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "arch/isa_profile.hpp"
#include "binaryninjaapi.h"

namespace armgame::cp15 {

// Custom intrinsic IDs placed cleanly above stock Armv7Intrinsic / Arm64Intrinsic enums.
constexpr uint32_t INTRIN_CTR_GET_TLS = 0x10000;
constexpr uint32_t INTRIN_ARM11_DSB = 0x10001;
constexpr uint32_t INTRIN_ARM11_DMB = 0x10002;
constexpr uint32_t INTRIN_ARM11_ISB = 0x10003;
constexpr uint32_t INTRIN_ARM11_MPIDR = 0x10004;

constexpr uint32_t INTRIN_CP15_DRAIN_WB = 0x10010;
constexpr uint32_t INTRIN_CP15_WFI = 0x10011;
constexpr uint32_t INTRIN_CP15_ICACHE_INV = 0x10012;
constexpr uint32_t INTRIN_CP15_DCACHE_INV = 0x10013;
constexpr uint32_t INTRIN_CP15_DCACHE_CLEAN_INV = 0x10014;
constexpr uint32_t INTRIN_CP15_READ_SCTLR = 0x10015;
constexpr uint32_t INTRIN_CP15_WRITE_SCTLR = 0x10016;
constexpr uint32_t INTRIN_CP15_SET_DTCM = 0x10017;
constexpr uint32_t INTRIN_CP15_SET_ITCM = 0x10018;
constexpr uint32_t INTRIN_CP15_SET_PU_REGION = 0x10019;

constexpr uint32_t INTRIN_NX_GET_TLS = 0x10000;   // aarch64 hook
constexpr uint32_t INTRIN_NX32_GET_TLS = 0x10080; // armv7/thumb2 hook (disjoint from ARM11/ARM9 IDs)

void append_profile_intrinsics(IsaProfile profile, std::vector<uint32_t>& out);
bool is_custom_intrinsic(uint32_t id);
std::string intrinsic_name(uint32_t id);
std::vector<BinaryNinja::NameAndType> intrinsic_inputs(uint32_t id);
std::vector<BinaryNinja::Confidence<BinaryNinja::Ref<BinaryNinja::Type>>> intrinsic_outputs(uint32_t id);

// Lift known hardware CP15 MRC/MCR instructions on ARMv5TE and ARMv6K directly to named intrinsics.
bool lift_arm32_cp15(IsaProfile profile, BinaryNinja::LowLevelILFunction& il, uint32_t word);

} // namespace armgame::cp15

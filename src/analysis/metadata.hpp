#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "binaryninjaapi.h"

namespace armgame::analysis {

inline constexpr const char* kContextKey = "armgame.context";
inline constexpr const char* kGenerationKey = "armgame.context_generation";
inline constexpr const char* kSwitchHelpersKey = "armgame.switch_helpers";
inline constexpr const char* kSvcWrappersKey = "armgame.svc_wrappers";
inline constexpr const char* kGbaDiscoveredKey = "armgame.gba_discovered";
inline constexpr const char* kGbaCopiesTaggedKey = "armgame.gba_copies_tagged";
inline constexpr const char* kNdsDiscoveredKey = "armgame.nds_discovered";
inline constexpr const char* kIpcAnnotatedKey = "armgame.ipc_annotated";

enum class SwitchHelperKind : uint8_t {
  ArmccSwitch8,
  ArmccSwitch16,
  ArmccSwitch32,
  GccThumb1Uqi,
  GccThumb1Sqi,
  GccThumb1Uhi,
  GccThumb1Shi,
  GccThumb1Si,
};

struct SwitchHelperInfo {
  uint64_t address = 0;
  SwitchHelperKind kind = SwitchHelperKind::ArmccSwitch8;
  uint8_t index_reg = 0; // r0..r7
};

struct LoaderContext {
  uint64_t version = 1;
  std::string console;
  std::vector<std::pair<uint64_t, uint64_t>> code_ranges;
  std::vector<uint64_t> irq_vectors;
  std::vector<SwitchHelperInfo> switch_helpers;
  std::vector<std::pair<uint64_t, uint8_t>> call_via;
};

bool is_gba_platform(BinaryNinja::Platform* plat);
bool is_nds_platform(BinaryNinja::Platform* plat);
bool is_nds9_platform(BinaryNinja::Platform* plat);
bool is_nds7_platform(BinaryNinja::Platform* plat);
bool is_ctr_platform(BinaryNinja::Platform* plat);
bool is_nx64_platform(BinaryNinja::Platform* plat);
bool is_nx32_platform(BinaryNinja::Platform* plat);
bool is_nx_platform(BinaryNinja::Platform* plat);
bool is_horizon_platform(BinaryNinja::Platform* plat);
bool is_armgame_platform(BinaryNinja::Platform* plat);

const char* switch_helper_kind_name(SwitchHelperKind kind);
std::optional<SwitchHelperKind> parse_switch_helper_kind(const std::string& name);

uint64_t get_context_generation(BinaryNinja::BinaryView* view);
uint64_t ensure_context_generation(BinaryNinja::BinaryView* view);
uint64_t bump_context_generation(BinaryNinja::BinaryView* view);

// Deterministic order-independent hash of function start addresses for incremental cache keys.
uint64_t hash_function_starts(const std::vector<BinaryNinja::Ref<BinaryNinja::Function>>& funcs);

using SwitchHelperMap = std::unordered_map<uint64_t, SwitchHelperInfo>;

std::optional<LoaderContext> load_loader_context(BinaryNinja::BinaryView* view);
// Cached per-(view, FileMetadata session) read of armgame.context (nullptr if absent/invalid).
std::shared_ptr<const LoaderContext> get_loader_context(BinaryNinja::BinaryView* view);

// Cached per-(view, FileMetadata session) merged map of current-generation detected + loader switch helpers.
std::shared_ptr<const SwitchHelperMap> get_switch_helper_map(BinaryNinja::BinaryView* view);

// Reads valid current-generation detected helpers merged with loader known_helpers.
std::vector<SwitchHelperInfo> load_switch_helpers(BinaryNinja::BinaryView* view);
void store_switch_helpers(BinaryNinja::BinaryView* view, uint64_t generation,
                          const std::vector<SwitchHelperInfo>& helpers);
void invalidate_metadata_cache(BinaryNinja::BinaryView* view);

// Fast per-function lookup of block architecture (handles mixed ARM/Thumb functions).
class FunctionArchLookup {
 public:
  explicit FunctionArchLookup(BinaryNinja::Function* fn);
  BinaryNinja::Ref<BinaryNinja::Architecture> at(uint64_t addr) const;

 private:
  struct Range {
    uint64_t start = 0;
    uint64_t end = 0;
    uint64_t max_end = 0;
    BinaryNinja::Ref<BinaryNinja::Architecture> arch;
  };
  BinaryNinja::Ref<BinaryNinja::Architecture> m_default;
  std::vector<Range> m_ranges;
};

BinaryNinja::Ref<BinaryNinja::Architecture> arch_for_function_address(BinaryNinja::Function* fn, uint64_t addr);

// Idempotently attaches byte-edit invalidation notification to an armgame view.
void ensure_edit_notification(BinaryNinja::BinaryView* view);

} // namespace armgame::analysis

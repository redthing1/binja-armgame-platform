#include "analysis/metadata.hpp"

#include <algorithm>
#include <cstdlib>
#include <map>
#include <set>

#include "analysis/switch_helpers.hpp"

namespace armgame::analysis {

using namespace BinaryNinja;

namespace {

std::optional<uint64_t> parse_u64_key(const std::string& s) {
  if (s.empty()) return std::nullopt;
  char* end = nullptr;
  const unsigned long long v = std::strtoull(s.c_str(), &end, 0);
  if (!end || *end != '\0') return std::nullopt;
  return static_cast<uint64_t>(v);
}

std::optional<uint64_t> metadata_as_u64(const Ref<Metadata>& md) {
  if (!md) return std::nullopt;
  if (md->IsUnsignedInteger()) return md->GetUnsignedInteger();
  if (md->IsSignedInteger() && md->GetSignedInteger() >= 0) {
    return static_cast<uint64_t>(md->GetSignedInteger());
  }
  return std::nullopt;
}

class EditInvalidationNotification : public BinaryDataNotification {
 public:
  EditInvalidationNotification()
      : BinaryDataNotification(NotificationType::DataWritten | NotificationType::DataInserted |
                               NotificationType::DataRemoved) {}

  void OnBinaryDataWritten(BinaryView* view, uint64_t offset, size_t len) override {
    handle_edit(view, offset, len);
  }
  void OnBinaryDataInserted(BinaryView* view, uint64_t offset, size_t len) override {
    handle_edit(view, offset, len);
  }
  void OnBinaryDataRemoved(BinaryView* view, uint64_t offset, uint64_t len) override {
    handle_edit(view, offset, static_cast<size_t>(std::min<uint64_t>(len, 0x100000)));
  }

 private:
  static void handle_edit(BinaryView* view, uint64_t offset, size_t len) {
    if (!view) return;
    auto default_plat = view->GetDefaultPlatform();
    if (!is_armgame_platform(default_plat)) return;

    const auto prev_helpers = load_switch_helpers(view);
    bump_context_generation(view);
    // Re-detect switch helpers for the new generation so a byte edit does not wipe
    // auto-detected helpers across the view before affected functions reanalyze.
    if (!is_nx_platform(default_plat)) {
      detect_and_store_switch_helpers(view);
    }

    std::set<Ref<Function>> affected;
    // Include up to 24 bytes preceding the edit so literal-pool edits inside veneers/stubs
    // invalidate callers referencing the veneer entry address.
    const uint64_t lookback = (offset >= 24) ? (offset - 24) : 0;
    const uint64_t span = (offset - lookback) + std::max<size_t>(len, 4);
    for (const auto& ref : view->GetCodeReferences(lookback, span)) {
      if (ref.func) affected.insert(ref.func);
    }

    // Reanalyze functions containing edited bytes directly (e.g. inline switch tables).
    for (const auto& fn : view->GetAnalysisFunctionsContainingAddress(offset)) {
      if (fn) affected.insert(fn);
    }

    // If an edited range overlaps a known switch helper body (up to 48 bytes), invalidate callers.
    const uint64_t edit_end = offset + std::max<size_t>(len, 1);
    for (const auto& h : prev_helpers) {
      if (h.address < edit_end && (h.address + 48) > offset) {
        for (const auto& ref : view->GetCodeReferences(h.address)) {
          if (ref.func) affected.insert(ref.func);
        }
        for (const auto& hfn : view->GetAnalysisFunctionsForAddress(h.address)) {
          if (hfn) affected.insert(hfn);
        }
      }
    }

    for (const auto& fn : affected) {
      fn->Reanalyze(FullAutoFunctionUpdate);
    }
  }
};

EditInvalidationNotification& edit_notification_singleton() {
  static EditInvalidationNotification instance;
  return instance;
}

} // namespace

bool is_gba_platform(Platform* plat) {
  if (!plat) return false;
  const std::string name = plat->GetName();
  return name == "gba-arm" || name == "gba-thumb";
}

bool is_nds9_platform(Platform* plat) {
  if (!plat) return false;
  const std::string name = plat->GetName();
  return name == "nds-arm9" || name == "nds-arm9-thumb";
}

bool is_nds7_platform(Platform* plat) {
  if (!plat) return false;
  const std::string name = plat->GetName();
  return name == "nds-arm7" || name == "nds-arm7-thumb";
}

bool is_nds_platform(Platform* plat) { return is_nds9_platform(plat) || is_nds7_platform(plat); }

bool is_ctr_platform(Platform* plat) {
  if (!plat) return false;
  const std::string name = plat->GetName();
  return name == "ctr-arm11" || name == "ctr-arm11-thumb";
}

bool is_nx64_platform(Platform* plat) {
  return plat && plat->GetName() == "nx-aarch64";
}

bool is_nx32_platform(Platform* plat) {
  if (!plat) return false;
  const std::string name = plat->GetName();
  return name == "nx-aarch32" || name == "nx-aarch32-thumb";
}

bool is_nx_platform(Platform* plat) { return is_nx64_platform(plat) || is_nx32_platform(plat); }

bool is_horizon_platform(Platform* plat) { return is_ctr_platform(plat) || is_nx_platform(plat); }

bool is_armgame_platform(Platform* plat) {
  return is_gba_platform(plat) || is_nds_platform(plat) || is_horizon_platform(plat);
}

const char* switch_helper_kind_name(SwitchHelperKind kind) {
  switch (kind) {
    case SwitchHelperKind::ArmccSwitch8: return "armcc_switch8";
    case SwitchHelperKind::ArmccSwitch16: return "armcc_switch16";
    case SwitchHelperKind::ArmccSwitch32: return "armcc_switch32";
    case SwitchHelperKind::GccThumb1Uqi: return "gcc_thumb1_uqi";
    case SwitchHelperKind::GccThumb1Sqi: return "gcc_thumb1_sqi";
    case SwitchHelperKind::GccThumb1Uhi: return "gcc_thumb1_uhi";
    case SwitchHelperKind::GccThumb1Shi: return "gcc_thumb1_shi";
    case SwitchHelperKind::GccThumb1Si: return "gcc_thumb1_si";
  }
  return "armcc_switch8";
}

std::optional<SwitchHelperKind> parse_switch_helper_kind(const std::string& name) {
  if (name == "armcc_switch8") return SwitchHelperKind::ArmccSwitch8;
  if (name == "armcc_switch16") return SwitchHelperKind::ArmccSwitch16;
  if (name == "armcc_switch32") return SwitchHelperKind::ArmccSwitch32;
  if (name == "gcc_thumb1_uqi") return SwitchHelperKind::GccThumb1Uqi;
  if (name == "gcc_thumb1_sqi") return SwitchHelperKind::GccThumb1Sqi;
  if (name == "gcc_thumb1_uhi") return SwitchHelperKind::GccThumb1Uhi;
  if (name == "gcc_thumb1_shi") return SwitchHelperKind::GccThumb1Shi;
  if (name == "gcc_thumb1_si") return SwitchHelperKind::GccThumb1Si;
  return std::nullopt;
}

uint64_t get_context_generation(BinaryView* view) {
  if (!view) return 0;
  auto md = view->QueryMetadata(kGenerationKey);
  return metadata_as_u64(md).value_or(0);
}

uint64_t ensure_context_generation(BinaryView* view) {
  if (!view) return 0;
  auto md = view->QueryMetadata(kGenerationKey);
  if (auto v = metadata_as_u64(md)) return *v;
  view->StoreMetadata(kGenerationKey, new Metadata(static_cast<uint64_t>(0)), MetadataStorePersistent);
  return 0;
}

uint64_t bump_context_generation(BinaryView* view) {
  if (!view) return 0;
  const uint64_t next = get_context_generation(view) + 1;
  view->StoreMetadata(kGenerationKey, new Metadata(next), MetadataStorePersistent);
  return next;
}

std::optional<LoaderContext> load_loader_context(BinaryView* view) {
  if (!view) return std::nullopt;
  auto md = view->QueryMetadata(kContextKey);
  if (!md || !md->IsKeyValueStore()) return std::nullopt;

  auto root = md->GetKeyValueStore();
  auto verIt = root.find("version");
  if (verIt == root.end()) return std::nullopt;
  const auto ver = metadata_as_u64(verIt->second);
  if (!ver || *ver != 1) return std::nullopt;

  LoaderContext ctx;
  ctx.version = *ver;
  if (auto it = root.find("console"); it != root.end() && it->second && it->second->IsString()) {
    ctx.console = it->second->GetString();
  }
  if (auto it = root.find("code_ranges"); it != root.end() && it->second && it->second->IsArray()) {
    for (const auto& entry : it->second->GetArray()) {
      if (!entry || !entry->IsArray()) continue;
      const auto pair = entry->GetArray();
      if (pair.size() != 2) continue;
      auto lo = metadata_as_u64(pair[0]);
      auto hi = metadata_as_u64(pair[1]);
      if (lo && hi && *lo < *hi) ctx.code_ranges.emplace_back(*lo, *hi);
    }
  }
  if (auto it = root.find("irq_vectors"); it != root.end() && it->second && it->second->IsArray()) {
    for (const auto& entry : it->second->GetArray()) {
      if (auto addr = metadata_as_u64(entry)) ctx.irq_vectors.push_back(*addr);
    }
  }
  if (auto it = root.find("known_helpers"); it != root.end() && it->second && it->second->IsKeyValueStore()) {
    auto helpers = it->second->GetKeyValueStore();
    if (auto shIt = helpers.find("switch_helpers");
        shIt != helpers.end() && shIt->second && shIt->second->IsKeyValueStore()) {
      for (const auto& [k, v] : shIt->second->GetKeyValueStore()) {
        auto addr = parse_u64_key(k);
        if (!addr || !v || !v->IsString()) continue;
        if (auto kind = parse_switch_helper_kind(v->GetString())) {
          ctx.switch_helpers.push_back({*addr & ~1ULL, *kind, 0});
        }
      }
    }
    if (auto cvIt = helpers.find("call_via");
        cvIt != helpers.end() && cvIt->second && cvIt->second->IsKeyValueStore()) {
      for (const auto& [k, v] : cvIt->second->GetKeyValueStore()) {
        auto addr = parse_u64_key(k);
        auto reg = metadata_as_u64(v);
        if (addr && reg && *reg <= 12) {
          ctx.call_via.emplace_back(*addr & ~1ULL, static_cast<uint8_t>(*reg));
        }
      }
    }
  }
  return ctx;
}

std::vector<SwitchHelperInfo> load_switch_helpers(BinaryView* view) {
  std::map<uint64_t, SwitchHelperInfo> merged;
  if (!view) return {};

  // 1. Native detected helpers (only if generation matches current context_generation).
  const uint64_t curGen = get_context_generation(view);
  if (auto md = view->QueryMetadata(kSwitchHelpersKey); md && md->IsKeyValueStore()) {
    auto kv = md->GetKeyValueStore();
    auto genIt = kv.find("generation");
    auto entriesIt = kv.find("entries");
    if (genIt != kv.end() && entriesIt != kv.end() && metadata_as_u64(genIt->second) == curGen &&
        entriesIt->second && entriesIt->second->IsArray()) {
      for (const auto& item : entriesIt->second->GetArray()) {
        if (!item || !item->IsKeyValueStore()) continue;
        auto ikv = item->GetKeyValueStore();
        auto addr = ikv.count("address") ? metadata_as_u64(ikv["address"]) : std::nullopt;
        auto kindStr = (ikv.count("kind") && ikv["kind"] && ikv["kind"]->IsString())
                           ? std::optional<std::string>(ikv["kind"]->GetString())
                           : std::nullopt;
        auto reg = ikv.count("index_reg") ? metadata_as_u64(ikv["index_reg"]).value_or(0) : 0;
        if (addr && kindStr) {
          if (auto kind = parse_switch_helper_kind(*kindStr)) {
            merged[*addr & ~1ULL] = {*addr & ~1ULL, *kind, static_cast<uint8_t>(reg)};
          }
        }
      }
    }
  }

  // 2. Loader-supplied known switch helpers (explicit facts override auto-detected).
  if (auto ctx = load_loader_context(view)) {
    for (const auto& h : ctx->switch_helpers) {
      merged[h.address & ~1ULL] = {h.address & ~1ULL, h.kind, h.index_reg};
    }
  }

  std::vector<SwitchHelperInfo> out;
  out.reserve(merged.size());
  for (const auto& [_, info] : merged) out.push_back(info);
  return out;
}

void store_switch_helpers(BinaryView* view, uint64_t generation,
                          const std::vector<SwitchHelperInfo>& helpers) {
  if (!view) return;
  std::vector<Ref<Metadata>> arr;
  arr.reserve(helpers.size());
  for (const auto& h : helpers) {
    std::map<std::string, Ref<Metadata>> entry;
    entry["address"] = new Metadata(static_cast<uint64_t>(h.address & ~1ULL));
    entry["kind"] = new Metadata(std::string(switch_helper_kind_name(h.kind)));
    entry["index_reg"] = new Metadata(static_cast<uint64_t>(h.index_reg));
    arr.push_back(new Metadata(entry));
  }
  std::map<std::string, Ref<Metadata>> root;
  root["version"] = new Metadata(static_cast<uint64_t>(1));
  root["generation"] = new Metadata(generation);
  root["entries"] = new Metadata(arr);
  view->StoreMetadata(kSwitchHelpersKey, new Metadata(root), MetadataStorePersistent);
}

FunctionArchLookup::FunctionArchLookup(Function* fn) {
  if (!fn) return;
  m_default = fn->GetArchitecture();
  const auto bbs = fn->GetBasicBlocks();
  m_ranges.reserve(bbs.size());
  for (const auto& bb : bbs) {
    if (bb && bb->GetArchitecture()) {
      m_ranges.push_back({bb->GetStart(), bb->GetEnd(), bb->GetArchitecture()});
    }
  }
  std::sort(m_ranges.begin(), m_ranges.end(),
            [](const Range& a, const Range& b) { return a.start < b.start; });
}

Architecture* FunctionArchLookup::at(uint64_t addr) const {
  if (!m_ranges.empty()) {
    auto it = std::upper_bound(m_ranges.begin(), m_ranges.end(), addr,
                               [](uint64_t a, const Range& r) { return a < r.start; });
    if (it != m_ranges.begin()) {
      --it;
      if (addr >= it->start && addr < it->end) return it->arch.GetPtr();
    }
  }
  return m_default.GetPtr();
}

Architecture* arch_for_function_address(Function* fn, uint64_t addr) {
  if (!fn) return nullptr;
  for (const auto& bb : fn->GetBasicBlocks()) {
    if (bb && addr >= bb->GetStart() && addr < bb->GetEnd() && bb->GetArchitecture()) {
      return bb->GetArchitecture().GetPtr();
    }
  }
  return fn->GetArchitecture().GetPtr();
}

void ensure_edit_notification(BinaryView* view) {
  if (!view || !is_armgame_platform(view->GetDefaultPlatform())) return;
  auto& notif = edit_notification_singleton();
  view->UnregisterNotification(&notif);
  view->RegisterNotification(&notif);
}

} // namespace armgame::analysis

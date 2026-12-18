#include "analysis/metadata.hpp"

#include <algorithm>
#include <cstdlib>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <unordered_map>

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

    constexpr uint64_t kMaxU64 = std::numeric_limits<uint64_t>::max();
    auto sat_add = [](uint64_t a, uint64_t b) -> uint64_t {
      return (a > kMaxU64 - b) ? kMaxU64 : (a + b);
    };

    const auto prev_helpers = load_switch_helpers(view);
    // Bump generation only; do not synchronously re-scan up to 32 MiB inside a low-level byte
    // write callback. Module workflow `analysis.armgame.detectHelpers` refreshes switch helpers
    // once per generation before `core.module.update` reanalyzes affected functions.
    bump_context_generation(view);

    std::set<Ref<Function>> affected;
    // Include up to 24 bytes preceding the edit so literal-pool edits inside veneers/stubs
    // invalidate callers referencing the veneer entry address.
    const uint64_t lookback = (offset >= 24) ? (offset - 24) : 0;
    const uint64_t ref_end = sat_add(offset, std::max<size_t>(len, 4));
    const uint64_t span = ref_end - lookback;
    for (const auto& ref : view->GetCodeReferences(lookback, span)) {
      if (ref.func) affected.insert(ref.func);
    }

    // Reanalyze functions containing edited bytes directly (e.g. code patches).
    for (const auto& fn : view->GetAnalysisFunctionsContainingAddress(offset)) {
      if (fn) affected.insert(fn);
    }

    // Inline switch tables live in DataVariables between basic blocks (outside basic-block intervals).
    // Resolve DataVariables spanning the edited range and invalidate both direct code-xref callers and
    // functions whose basic block immediately precedes the inline table (-2/-4 for Thumb-1, -8 for ARM).
    const uint64_t last_edited = (len > 1) ? sat_add(offset, len - 1) : offset;
    for (uint64_t probe : {offset, last_edited}) {
      DataVariable dv;
      if (view->GetDataVariableAtAddress(probe, dv)) {
        for (const auto& ref : view->GetCodeReferences(dv.address)) {
          if (ref.func) affected.insert(ref.func);
        }
        for (uint64_t back : {2ULL, 4ULL, 8ULL}) {
          if (dv.address >= back) {
            for (const auto& fn : view->GetAnalysisFunctionsContainingAddress(dv.address - back)) {
              if (fn) affected.insert(fn);
            }
          }
        }
      }
      if (last_edited == offset) break;
    }

    // If an edited range overlaps a known switch helper body (up to 48 bytes), invalidate callers.
    const uint64_t edit_end = sat_add(offset, std::max<size_t>(len, 1));
    for (const auto& h : prev_helpers) {
      const uint64_t h_end = sat_add(h.address, 48ULL);
      if (h.address < edit_end && h_end > offset) {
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

// Intentionally immortal heap singleton: BinaryDataNotification has a virtual destructor and
// views may outlive plugin static teardown.
EditInvalidationNotification& edit_notification_singleton() {
  static auto* instance = new EditInvalidationNotification();
  return *instance;
}

std::mutex& edit_notification_mutex() {
  static auto* mu = new std::mutex();
  return *mu;
}

std::mutex& generation_mutex() {
  static auto* mu = new std::mutex();
  return *mu;
}

struct ViewCacheKey {
  BNBinaryView* raw = nullptr;
  size_t session_id = 0;
  bool operator==(const ViewCacheKey& o) const { return raw == o.raw && session_id == o.session_id; }
};

struct ViewCacheKeyHash {
  size_t operator()(const ViewCacheKey& k) const {
    const size_t h1 = std::hash<BNBinaryView*>{}(k.raw);
    const size_t h2 = std::hash<size_t>{}(k.session_id);
    return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6) + (h1 >> 2));
  }
};

struct ViewCacheEntry {
  uint64_t last_used = 0;
  bool has_lctx = false;
  std::shared_ptr<const LoaderContext> lctx;
  std::shared_ptr<const SwitchHelperMap> helpers;
};

struct ViewMetadataCache {
  static constexpr size_t kMaxEntries = 64;
  std::mutex mu;
  uint64_t epoch = 1;
  uint64_t access_seq = 0;
  std::unordered_map<ViewCacheKey, ViewCacheEntry, ViewCacheKeyHash> entries;

  void evict_if_needed() {
    while (entries.size() >= kMaxEntries) {
      auto oldest = entries.begin();
      for (auto it = entries.begin(); it != entries.end(); ++it) {
        if (it->second.last_used < oldest->second.last_used) oldest = it;
      }
      entries.erase(oldest);
    }
  }
};

// Intentionally immortal heap singleton (views/threads may outlive plugin static teardown).
ViewMetadataCache& view_metadata_cache() {
  static auto* cache = new ViewMetadataCache();
  return *cache;
}

std::optional<ViewCacheKey> make_view_cache_key(BinaryView* view) {
  if (!view) return std::nullopt;
  auto file = view->GetFile();
  if (!file) return std::nullopt;
  return ViewCacheKey{view->GetObject(), file->GetSessionId()};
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
  std::lock_guard<std::mutex> lock(generation_mutex());
  auto md = view->QueryMetadata(kGenerationKey);
  if (auto v = metadata_as_u64(md)) return *v;
  view->StoreMetadata(kGenerationKey, new Metadata(static_cast<uint64_t>(0)), MetadataStorePersistent);
  return 0;
}

uint64_t bump_context_generation(BinaryView* view) {
  if (!view) return 0;
  uint64_t next = 0;
  {
    std::lock_guard<std::mutex> lock(generation_mutex());
    next = get_context_generation(view) + 1;
    view->StoreMetadata(kGenerationKey, new Metadata(next), MetadataStorePersistent);
  }
  invalidate_metadata_cache(view);
  return next;
}

uint64_t hash_function_starts(const std::vector<Ref<Function>>& funcs) {
  std::vector<uint64_t> starts;
  starts.reserve(funcs.size());
  for (const auto& fn : funcs) {
    if (fn) starts.push_back(fn->GetStart());
  }
  std::sort(starts.begin(), starts.end());
  uint64_t h = 14695981039346656037ULL;
  for (uint64_t a : starts) {
    h ^= a;
    h *= 1099511628211ULL;
  }
  return h;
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

void invalidate_metadata_cache(BinaryView* view) {
  const auto key = view ? make_view_cache_key(view) : std::nullopt;
  auto& cache = view_metadata_cache();
  std::lock_guard<std::mutex> lock(cache.mu);
  ++cache.epoch;
  if (!view) {
    cache.entries.clear();
    return;
  }
  if (key) {
    cache.entries.erase(*key);
  }
}

std::shared_ptr<const LoaderContext> get_loader_context(BinaryView* view) {
  if (!view) return nullptr;
  auto key = make_view_cache_key(view);
  auto& cache = view_metadata_cache();
  uint64_t snap_epoch = 0;
  if (key) {
    std::lock_guard<std::mutex> lock(cache.mu);
    auto it = cache.entries.find(*key);
    if (it != cache.entries.end() && it->second.has_lctx) {
      it->second.last_used = ++cache.access_seq;
      return it->second.lctx;
    }
    snap_epoch = cache.epoch;
  }

  std::shared_ptr<const LoaderContext> parsed;
  if (auto ctx = load_loader_context(view)) {
    parsed = std::make_shared<const LoaderContext>(std::move(*ctx));
  }

  if (key) {
    std::lock_guard<std::mutex> lock(cache.mu);
    if (cache.epoch == snap_epoch) {
      auto it = cache.entries.find(*key);
      if (it == cache.entries.end()) {
        cache.evict_if_needed();
        it = cache.entries.emplace(*key, ViewCacheEntry{}).first;
      }
      it->second.last_used = ++cache.access_seq;
      it->second.has_lctx = true;
      it->second.lctx = parsed;
    }
  }
  return parsed;
}

std::shared_ptr<const SwitchHelperMap> get_switch_helper_map(BinaryView* view) {
  static const auto* kEmpty =
      new std::shared_ptr<const SwitchHelperMap>(std::make_shared<const SwitchHelperMap>());
  if (!view) return *kEmpty;

  auto key = make_view_cache_key(view);
  auto& cache = view_metadata_cache();
  uint64_t snap_epoch = 0;
  if (key) {
    std::lock_guard<std::mutex> lock(cache.mu);
    auto it = cache.entries.find(*key);
    if (it != cache.entries.end() && it->second.helpers) {
      it->second.last_used = ++cache.access_seq;
      return it->second.helpers;
    }
    snap_epoch = cache.epoch;
  }

  auto merged = std::make_shared<SwitchHelperMap>();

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
            (*merged)[*addr & ~1ULL] = {*addr & ~1ULL, *kind, static_cast<uint8_t>(reg)};
          }
        }
      }
    }
  }

  // 2. Loader-supplied known switch helpers (explicit facts override auto-detected).
  if (auto lctx = get_loader_context(view)) {
    for (const auto& h : lctx->switch_helpers) {
      (*merged)[h.address & ~1ULL] = {h.address & ~1ULL, h.kind, h.index_reg};
    }
  }

  std::shared_ptr<const SwitchHelperMap> result = merged->empty() ? *kEmpty : merged;
  if (key) {
    std::lock_guard<std::mutex> lock(cache.mu);
    if (cache.epoch == snap_epoch) {
      auto it = cache.entries.find(*key);
      if (it == cache.entries.end()) {
        cache.evict_if_needed();
        it = cache.entries.emplace(*key, ViewCacheEntry{}).first;
      }
      it->second.last_used = ++cache.access_seq;
      it->second.helpers = result;
    }
  }
  return result;
}

std::vector<SwitchHelperInfo> load_switch_helpers(BinaryView* view) {
  const auto map = get_switch_helper_map(view);
  std::vector<SwitchHelperInfo> out;
  out.reserve(map->size());
  for (const auto& [_, info] : *map) out.push_back(info);
  std::sort(out.begin(), out.end(),
            [](const SwitchHelperInfo& a, const SwitchHelperInfo& b) { return a.address < b.address; });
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
  invalidate_metadata_cache(view);
}

FunctionArchLookup::FunctionArchLookup(Function* fn) {
  if (!fn) return;
  m_default = fn->GetArchitecture();
  const auto bbs = fn->GetBasicBlocks();
  m_ranges.reserve(bbs.size());
  for (const auto& bb : bbs) {
    if (!bb) continue;
    if (auto bb_arch = bb->GetArchitecture()) {
      m_ranges.push_back({bb->GetStart(), bb->GetEnd(), bb->GetEnd(), std::move(bb_arch)});
    }
  }
  std::sort(m_ranges.begin(), m_ranges.end(),
            [](const Range& a, const Range& b) { return a.start < b.start; });
  uint64_t running_max = 0;
  for (auto& r : m_ranges) {
    if (r.end > running_max) running_max = r.end;
    r.max_end = running_max;
  }
}

Ref<Architecture> FunctionArchLookup::at(uint64_t addr) const {
  if (!m_ranges.empty()) {
    auto it = std::upper_bound(m_ranges.begin(), m_ranges.end(), addr,
                               [](uint64_t a, const Range& r) { return a < r.start; });
    while (it != m_ranges.begin()) {
      --it;
      if (addr < it->end) return it->arch;
      if (addr >= it->max_end) break;
    }
  }
  return m_default;
}

Ref<Architecture> arch_for_function_address(Function* fn, uint64_t addr) {
  if (!fn) return nullptr;
  for (const auto& bb : fn->GetBasicBlocks()) {
    if (bb && addr >= bb->GetStart() && addr < bb->GetEnd()) {
      if (auto bb_arch = bb->GetArchitecture()) return bb_arch;
    }
  }
  return fn->GetArchitecture();
}

void ensure_edit_notification(BinaryView* view) {
  if (!view) return;
  auto default_plat = view->GetDefaultPlatform();
  if (!is_armgame_platform(default_plat)) return;
  std::lock_guard<std::mutex> lock(edit_notification_mutex());
  auto& notif = edit_notification_singleton();
  view->UnregisterNotification(&notif);
  view->RegisterNotification(&notif);
}

} // namespace armgame::analysis

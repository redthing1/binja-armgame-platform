#include "loader/gba_view.hpp"

#include <algorithm>
#include <cstdint>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "analysis/metadata.hpp"
#include "binaryninjaapi.h"
#include "data/mmio_db.hpp"
#include "loader/common.hpp"
#include "loader/gba_format.hpp"
#include "platform/types.hpp"
#include "util.hpp"

namespace armgame::loader {

using namespace BinaryNinja;

namespace {

constexpr const char* kGbaViewName = "GBA";
constexpr uint64_t kGbaRomMax = 0x02000000ULL;
constexpr uint64_t kGbaEwramSize = 0x00040000ULL;

class GbaView : public BinaryView {
 public:
  GbaView(BinaryView* data, bool parse_only)
      : BinaryView(kGbaViewName, data->GetFile(), data), m_parse_only(parse_only) {}

  bool Init() override {
    auto raw = GetParentView();
    if (!raw) return false;

    const size_t total_len = static_cast<size_t>(raw->GetLength());
    const size_t probe_len = std::min<size_t>(total_len, 0x1000U);
    DataBuffer probe = raw->ReadBuffer(0, probe_len);
    GbaHeader hdr;
    if (!parse_gba_header(static_cast<const uint8_t*>(probe.GetData()), probe.GetLength(), total_len, hdr)) {
      return false;
    }

    auto arm_plat = Platform::GetByName("gba-arm");
    if (!arm_plat) {
      LogError("GBA loader: platform 'gba-arm' is not registered.");
      return false;
    }
    SetDefaultArchitecture(arm_plat->GetArchitecture());
    SetDefaultPlatform(arm_plat);

    // Always read persisted GetLoadSettings (BN persists load settings across `.bndb` reopen,
    // whereas QueryMetadata is not populated until after Init() completes).
    bool use_multiboot = hdr.is_multiboot;
    if (auto settings = GetLoadSettings(kGbaViewName)) {
      if (settings->Contains("loader.gba.mode")) {
        const std::string mode = settings->Get<std::string>("loader.gba.mode", this);
        if (mode == "cart") use_multiboot = false;
        else if (mode == "multiboot" && total_len <= kGbaEwramSize) use_multiboot = true;
      }
    }

    const uint64_t mapped_len = std::min<uint64_t>(total_len, use_multiboot ? kGbaEwramSize : kGbaRomMax);
    if (use_multiboot == hdr.is_multiboot) {
      m_entry_point = hdr.entry_point;
    } else if (use_multiboot && probe.GetLength() >= 0xC4 &&
               rd_u32_le(static_cast<const uint8_t*>(probe.GetData()) + 0xC0) != 0U) {
      m_entry_point = 0x020000C0ULL;
    } else {
      m_entry_point = use_multiboot ? 0x02000000ULL : 0x08000000ULL;
    }
    SetOriginalImageBase(use_multiboot ? 0x02000000ULL : 0x08000000ULL);

    if (m_parse_only) return true;

    const bool reopen = is_bndb_reopen(this);

    // 1. Always rebuild auto-segments and auto-sections (required across .bndb reopen).
    BeginBulkAddSegments();
    AddAutoSegment(0x00000000ULL, 0x4000ULL, 0, 0, SegmentReadable | SegmentExecutable);
    AddAutoSection(".bios", 0x00000000ULL, 0x4000ULL, ReadOnlyCodeSectionSemantics);

    std::vector<std::pair<uint64_t, uint64_t>> code_ranges;
    if (use_multiboot) {
      AddAutoSegment(0x02000000ULL, 4ULL, 0ULL, 4ULL, SegmentReadable | SegmentExecutable);
      AddAutoSection(".entry", 0x02000000ULL, 4ULL, ReadOnlyCodeSectionSemantics);

      AddAutoSegment(0x02000004ULL, 0xBCULL, 4ULL, 0xBCULL, SegmentReadable);
      AddAutoSection(".header", 0x02000004ULL, 0xBCULL, ReadOnlyDataSectionSemantics);

      if (mapped_len > 0xC0ULL) {
        const uint64_t body_len = mapped_len - 0xC0ULL;
        AddAutoSegment(0x020000C0ULL, body_len, 0xC0ULL, body_len,
                       SegmentReadable | SegmentWritable | SegmentExecutable);
        AddAutoSection(".mb.rom", 0x020000C0ULL, body_len, DefaultSectionSemantics);
        code_ranges.emplace_back(0x020000C0ULL, 0x020000C0ULL + body_len);
      }
      if (mapped_len < kGbaEwramSize) {
        AddAutoSegment(0x02000000ULL + mapped_len, kGbaEwramSize - mapped_len, 0, 0,
                       SegmentReadable | SegmentWritable | SegmentExecutable);
        AddAutoSection(".ewram.free", 0x02000000ULL + mapped_len, kGbaEwramSize - mapped_len,
                       ReadWriteDataSectionSemantics);
      }
    } else {
      AddAutoSegment(0x02000000ULL, kGbaEwramSize, 0, 0,
                     SegmentReadable | SegmentWritable | SegmentExecutable);
      AddAutoSection(".ewram", 0x02000000ULL, kGbaEwramSize, ReadWriteDataSectionSemantics);

      AddAutoSegment(0x08000000ULL, 4ULL, 0ULL, 4ULL, SegmentReadable | SegmentExecutable);
      AddAutoSection(".entry", 0x08000000ULL, 4ULL, ReadOnlyCodeSectionSemantics);

      AddAutoSegment(0x08000004ULL, 0xBCULL, 4ULL, 0xBCULL, SegmentReadable);
      AddAutoSection(".header", 0x08000004ULL, 0xBCULL, ReadOnlyDataSectionSemantics);

      if (mapped_len > 0xC0ULL) {
        const uint64_t body_len = mapped_len - 0xC0ULL;
        AddAutoSegment(0x080000C0ULL, body_len, 0xC0ULL, body_len,
                       SegmentReadable | SegmentExecutable);
        AddAutoSection(".rom", 0x080000C0ULL, body_len, ReadOnlyDataSectionSemantics);
        code_ranges.emplace_back(0x080000C0ULL, 0x080000C0ULL + body_len);
      }
    }

    // IWRAM + hardware mirror top 256 bytes (0x03FFFF00..0x03FFFFFF for 0x03FFFFFC IRQ_HANDLER)
    AddAutoSegment(0x03000000ULL, 0x8000ULL, 0, 0, SegmentReadable | SegmentWritable | SegmentExecutable);
    AddAutoSection(".iwram", 0x03000000ULL, 0x8000ULL, ReadWriteDataSectionSemantics);

    AddAutoSegment(0x03FFFF00ULL, 0x100ULL, 0, 0, SegmentReadable | SegmentWritable);
    AddAutoSection(".iwram.mirror", 0x03FFFF00ULL, 0x100ULL, ReadWriteDataSectionSemantics);

    // Hardware MMIO + 0x04000800 MEMCNT
    AddAutoSegment(0x04000000ULL, 0x400ULL, 0, 0, SegmentReadable | SegmentWritable);
    AddAutoSection(".io", 0x04000000ULL, 0x400ULL, ReadWriteDataSectionSemantics);

    AddAutoSegment(0x04000800ULL, 0x4ULL, 0, 0, SegmentReadable | SegmentWritable);
    AddAutoSection(".io.memcnt", 0x04000800ULL, 0x4ULL, ReadWriteDataSectionSemantics);

    // Palette, VRAM, OAM, SRAM
    AddAutoSegment(0x05000000ULL, 0x400ULL, 0, 0, SegmentReadable | SegmentWritable);
    AddAutoSection(".palette", 0x05000000ULL, 0x400ULL, ReadWriteDataSectionSemantics);

    AddAutoSegment(0x06000000ULL, 0x18000ULL, 0, 0, SegmentReadable | SegmentWritable);
    AddAutoSection(".vram", 0x06000000ULL, 0x18000ULL, ReadWriteDataSectionSemantics);

    AddAutoSegment(0x07000000ULL, 0x400ULL, 0, 0, SegmentReadable | SegmentWritable);
    AddAutoSection(".oam", 0x07000000ULL, 0x400ULL, ReadWriteDataSectionSemantics);

    AddAutoSegment(0x0E000000ULL, 0x10000ULL, 0, 0, SegmentReadable | SegmentWritable);
    AddAutoSection(".sram", 0x0E000000ULL, 0x10000ULL, ReadWriteDataSectionSemantics);
    EndBulkAddSegments();

    // 2. Symbols, DataVars, entry point, comments, and metadata strictly guarded on .bndb reopen.
    if (!reopen) {
      BulkSymbolModification bulk_syms(this);
      armgame::platform::define_gba_types(this);
      define_mmio_regs(this, armgame::data::gba_mmio_regs());

      auto u8 = Type::IntegerType(1, false);
      auto u16 = Type::IntegerType(2, false);
      auto irq_mask_t = GetTypeByName(QualifiedName("GbaIrqMask"));
      if (!irq_mask_t) irq_mask_t = u16;
      auto fn_ptr_t = Type::PointerType(4, Type::FunctionType(Type::VoidType(), nullptr, {}));

      auto define_bios_vecs = [&](uint64_t top_base, const char* suffix) {
        const std::string sfx(suffix);
        DefineAutoSymbol(new Symbol(DataSymbol, "BIOS_IF_FLAGS" + sfx, top_base + 0xF8));
        DefineDataVariable(top_base + 0xF8, irq_mask_t);
        DefineAutoSymbol(new Symbol(DataSymbol, "BIOS_SOFT_RESET_FLAG" + sfx, top_base + 0xFA));
        DefineDataVariable(top_base + 0xFA, u8);
        DefineAutoSymbol(new Symbol(DataSymbol, "IRQ_HANDLER" + sfx, top_base + 0xFC));
        DefineDataVariable(top_base + 0xFC, fn_ptr_t);
      };
      define_bios_vecs(0x03007F00ULL, "");
      define_bios_vecs(0x03FFFF00ULL, "_MIRROR");

      AddEntryPointForAnalysis(arm_plat, m_entry_point);
      DefineAutoSymbol(new Symbol(FunctionSymbol, "_start", m_entry_point));

      std::ostringstream oss;
      oss << "GBA " << (use_multiboot ? "Multiboot" : "Cartridge") << " ROM";
      if (!hdr.title.empty()) oss << " | Title: " << hdr.title;
      if (!hdr.game_code.empty()) oss << " | Code: " << hdr.game_code;
      if (!hdr.maker_code.empty()) oss << " | Maker: " << hdr.maker_code;
      oss << " | Rev: " << static_cast<unsigned>(hdr.software_version);
      SetCommentForAddress(m_entry_point, oss.str());

      StoreMetadata("gba.title", new Metadata(hdr.title), MetadataStorePersistent);
      StoreMetadata("gba.game_code", new Metadata(hdr.game_code), MetadataStorePersistent);
      StoreMetadata("gba.maker_code", new Metadata(hdr.maker_code), MetadataStorePersistent);
      StoreMetadata("gba.mode", new Metadata(std::string(use_multiboot ? "multiboot" : "cart")),
                    MetadataStorePersistent);

      store_armgame_context(this, "gba", code_ranges, {0x03007FFCULL, 0x03FFFFFCULL});
    }

    armgame::analysis::ensure_edit_notification(this);
    return true;
  }

  BNEndianness PerformGetDefaultEndianness() const override { return LittleEndian; }
  size_t PerformGetAddressSize() const override { return 4; }
  bool PerformIsExecutable() const override { return true; }
  uint64_t PerformGetEntryPoint() const override { return m_entry_point; }

 private:
  bool m_parse_only = false;
  uint64_t m_entry_point = 0x08000000ULL;
};

class GbaViewType : public BinaryViewType {
 public:
  GbaViewType() : BinaryViewType(kGbaViewName, "GBA ROM") {}

  Ref<BinaryView> Create(BinaryView* data) override { return new GbaView(data, false); }
  Ref<BinaryView> Parse(BinaryView* data) override { return new GbaView(data, true); }

  bool IsTypeValidForData(BinaryView* data) override {
    if (!data) return false;
    const size_t total_len = static_cast<size_t>(data->GetLength());
    if (total_len < 0xC0 || total_len > kGbaRomMax) return false;
    DataBuffer probe = data->ReadBuffer(0, std::min<size_t>(total_len, 0x1000U));
    GbaHeader hdr;
    return parse_gba_header(static_cast<const uint8_t*>(probe.GetData()), probe.GetLength(), total_len, hdr);
  }

  Ref<Settings> GetLoadSettingsForData(BinaryView* data) override {
    Ref<Settings> settings = GetDefaultLoadSettingsForData(data);
    if (!settings) return settings;
    settings->RegisterSetting(
        "loader.gba.mode",
        R"({
          "title": "GBA Load Mode",
          "type": "string",
          "default": "auto",
          "enum": ["auto", "cart", "multiboot"],
          "description": "Load as Cartridge ROM (0x08000000), Multiboot EWRAM image (0x02000000), or auto-detect."
        })");
    return settings;
  }
};

} // namespace

void register_gba_view_type() {
  static GbaViewType* s_type = new GbaViewType();
  BinaryViewType::Register(s_type);
}

} // namespace armgame::loader

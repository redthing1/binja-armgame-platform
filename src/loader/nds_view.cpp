#include "loader/nds_view.hpp"

#include <algorithm>
#include <cstdint>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "analysis/metadata.hpp"
#include "binaryninjaapi.h"
#include "data/mmio_db.hpp"
#include "loader/common.hpp"
#include "loader/decompress.hpp"
#include "loader/nds_format.hpp"
#include "platform/types.hpp"
#include "util.hpp"

namespace armgame::loader {

using namespace BinaryNinja;

namespace {

constexpr const char* kNdsArm9ViewName = "NDS ARM9";
constexpr const char* kNdsArm7ViewName = "NDS ARM7";

bool is_arm9_dtcm_base(uint32_t vma) {
  return vma == 0x027E0000U || vma == 0x027C0000U || vma == 0x023C0000U || vma == 0x02FE0000U;
}

class NdsView : public BinaryView {
 public:
  NdsView(BinaryView* data, bool is_arm9)
      : BinaryView(is_arm9 ? kNdsArm9ViewName : kNdsArm7ViewName, data->GetFile(), data),
        m_is_arm9(is_arm9) {}

  bool Init() override {
    auto raw = GetParentView();
    if (!raw) return false;
    const size_t total_len = static_cast<size_t>(raw->GetLength());
    DataBuffer hdr_buf = raw->ReadBuffer(0, std::min<size_t>(total_len, 0x1000U));
    NdsRomHeader hdr;
    if (!parse_nds_header(static_cast<const uint8_t*>(hdr_buf.GetData()), hdr_buf.GetLength(), total_len,
                          hdr)) {
      return false;
    }

    auto arm_plat = Platform::GetByName(m_is_arm9 ? "nds-arm9" : "nds-arm7");
    auto thumb_plat = Platform::GetByName(m_is_arm9 ? "nds-arm9-thumb" : "nds-arm7-thumb");
    if (!arm_plat || !thumb_plat) {
      LogError("NDS loader: platform '%s' is not registered.", m_is_arm9 ? "nds-arm9" : "nds-arm7");
      return false;
    }
    SetDefaultArchitecture(arm_plat->GetArchitecture());
    SetDefaultPlatform(arm_plat);

    const bool reopen = is_bndb_reopen(this);
    const NdsArmBinary& prog = m_is_arm9 ? hdr.arm9 : hdr.arm7;
    m_entry_point = prog.entry_address & ~1U;
    const bool entry_is_thumb = (prog.entry_address & 1U) != 0U;

    // Read raw main binary (+ 12-byte Nitro footer on ARM9).
    DataBuffer prog_db = raw->ReadBuffer(prog.rom_offset, prog.size);
    if (prog_db.GetLength() < prog.size) return false;
    std::vector<uint8_t> prog_bytes(static_cast<const uint8_t*>(prog_db.GetData()),
                                    static_cast<const uint8_t*>(prog_db.GetData()) + prog_db.GetLength());

    const NdsSecureAreaState sec_state =
        m_is_arm9 ? inspect_nds_secure_area(hdr, prog_bytes.data(), prog_bytes.size())
                  : NdsSecureAreaState::NotApplicable;

    DataBuffer footer_db;
    if (m_is_arm9 && static_cast<uint64_t>(prog.rom_offset) + prog.size + 12ULL <= total_len) {
      footer_db = raw->ReadBuffer(static_cast<uint64_t>(prog.rom_offset) + prog.size, 12U);
    }

    // 1. Locate BuildInfo & DSiBuildInfo BEFORE decompression (compressed_static_end lives in BuildInfo!).
    auto build_info = find_nds_build_info(hdr, m_is_arm9, prog_bytes.data(), prog_bytes.size(),
                                          static_cast<const uint8_t*>(footer_db.GetData()),
                                          footer_db.GetLength());
    bool decompressed_main = false;
    if (build_info && build_info->compressed_static_end != 0) {
      decompressed_main =
          decompress_nds_static_image(prog_bytes, prog.ram_address, build_info->compressed_static_end);
    }

    // Re-check DSiBuildInfo on the decompressed main binary!
    auto dsi_build_info = find_nds_dsi_build_info(hdr, m_is_arm9, prog_bytes.data(), prog_bytes.size());

    // 2. Parse 12B / 16B autoloads AFTER BLZ-8 decompression!
    std::vector<NdsAutoloadBlock> autoloads;
    if (build_info && build_info->autoload_list_end > build_info->autoload_list_start) {
      autoloads = extract_nds_autoloads(prog_bytes, prog.ram_address, build_info->autoload_list_start,
                                        build_info->autoload_list_end, build_info->autoload_start);
    }

    // Track occupied RAM ranges so free Main RAM / WRAM / ITCM / DTCM segments never collide.
    std::vector<AddrRange> occupied;
    std::vector<std::pair<uint64_t, uint64_t>> code_ranges;
    uint32_t dtcm_base = m_is_arm9 ? 0x027E0000U : 0U;
    std::vector<uint32_t> autoload_ctor_tables;

    auto add_occupied = [&](uint64_t start, uint64_t len) {
      if (len > 0) occupied.push_back({start, start + len});
    };

    // 3. Map main static binary (Main RAM or ARM7 WRAM).
    if (!prog_bytes.empty()) {
      const uint32_t seg_flags = SegmentReadable | SegmentWritable | SegmentExecutable;
      if (decompressed_main || !autoloads.empty()) {
        map_data_region(this, m_is_arm9 ? "nds.arm9.main" : "nds.arm7.main", prog.ram_address,
                        prog_bytes.data(), prog_bytes.size(), seg_flags);
      } else {
        AddAutoSegment(prog.ram_address, prog_bytes.size(), prog.rom_offset, prog_bytes.size(), seg_flags);
      }
      AddAutoSection(m_is_arm9 ? ".arm9.main" : ".arm7.main", prog.ram_address, prog_bytes.size(),
                     ReadOnlyCodeSectionSemantics);
      add_occupied(prog.ram_address, prog_bytes.size());
      code_ranges.emplace_back(prog.ram_address, prog.ram_address + prog_bytes.size());
    }

    // Static BSS from BuildInfo (carved cleanly around mapped segments).
    if (build_info && build_info->static_bss_end > build_info->static_bss_start) {
      const uint64_t bss_len = build_info->static_bss_end - build_info->static_bss_start;
      for (const auto& piece : subtract_ranges(build_info->static_bss_start, bss_len, occupied)) {
        const uint64_t plen = piece.end - piece.start;
        AddAutoSegment(piece.start, plen, 0, 0, SegmentReadable | SegmentWritable);
        AddAutoSection(".bss", piece.start, plen, ReadWriteDataSectionSemantics);
        add_occupied(piece.start, plen);
      }
    }

    // 4. Map autoload blocks (ITCM, DTCM, Main RAM / ARM7 WRAM).
    for (const auto& al : autoloads) {
      const bool is_itcm = m_is_arm9 && (al.vma >= 0x01FF8000U && al.vma < 0x02000000U);
      // NEVER treat 0x027E0000 as DTCM on ARM7 — on ARM7 it is executable Main RAM!
      const bool is_dtcm = m_is_arm9 && is_arm9_dtcm_base(al.vma);
      if (is_dtcm) dtcm_base = al.vma;

      std::string sec_name;
      if (is_itcm) sec_name = ".itcm";
      else if (is_dtcm) sec_name = ".dtcm";
      else sec_name = ".autoload_" + std::to_string(al.index);

      const uint32_t data_flags =
          is_dtcm ? (SegmentReadable | SegmentWritable)
                  : (SegmentReadable | SegmentWritable | SegmentExecutable);
      const BNSectionSemantics sem =
          is_dtcm ? ReadWriteDataSectionSemantics : ReadOnlyCodeSectionSemantics;

      if (!al.data.empty()) {
        map_data_region(this, "nds.al." + std::to_string(al.index), al.vma, al.data.data(),
                        al.data.size(), data_flags);
        AddAutoSection(sec_name, al.vma, al.data.size(), sem);
        add_occupied(al.vma, al.data.size());
        if (!is_dtcm) code_ranges.emplace_back(al.vma, al.vma + al.data.size());
      }
      if (al.bss_size > 0) {
        const uint64_t bss_va = static_cast<uint64_t>(al.vma) + al.data.size();
        for (const auto& piece : subtract_ranges(bss_va, al.bss_size, occupied)) {
          const uint64_t plen = piece.end - piece.start;
          AddAutoSegment(piece.start, plen, 0, 0, SegmentReadable | SegmentWritable);
          AddAutoSection(sec_name + ".bss", piece.start, plen, ReadWriteDataSectionSemantics);
          add_occupied(piece.start, plen);
        }
      }
      if (al.ctor_table_va != 0) autoload_ctor_tables.push_back(al.ctor_table_va);
    }

    // 5. DSi extended binaries (`arm9i` / `arm7i` + `ltdautoload`).
    bool modcrypt_skipped = false;
    if (hdr.is_dsi) {
      const NdsArmBinary& ext = m_is_arm9 ? hdr.arm9i : hdr.arm7i;
      if (ext.size > 0 && static_cast<uint64_t>(ext.rom_offset) + ext.size <= total_len) {
        DataBuffer ext_db = raw->ReadBuffer(ext.rom_offset, ext.size);
        std::vector<uint8_t> ext_bytes(static_cast<const uint8_t*>(ext_db.GetData()),
                                       static_cast<const uint8_t*>(ext_db.GetData()) + ext_db.GetLength());
        if (looks_like_modcrypt_ciphertext(hdr, m_is_arm9, ext_bytes.data(), ext_bytes.size())) {
          modcrypt_skipped = true;
          LogWarn("NDS %s loader: DSi extended binary at 0x%08X appears Modcrypt-encrypted; skipping.",
                  m_is_arm9 ? "ARM9" : "ARM7", ext.ram_address);
        } else {
          if (dsi_build_info && dsi_build_info->compressed_static_end != 0) {
            decompress_nds_static_image(ext_bytes, ext.ram_address,
                                        dsi_build_info->compressed_static_end);
          }
          std::vector<NdsAutoloadBlock> ltd_blocks;
          if (dsi_build_info &&
              dsi_build_info->ltd_autoload_list_end > dsi_build_info->ltd_autoload_list_start) {
            ltd_blocks = extract_nds_autoloads(ext_bytes, ext.ram_address,
                                               dsi_build_info->ltd_autoload_list_start,
                                               dsi_build_info->ltd_autoload_list_end,
                                               dsi_build_info->ltd_autoload_start);
          }
          if (!ext_bytes.empty()) {
            const uint32_t eflags = SegmentReadable | SegmentWritable | SegmentExecutable;
            map_data_region(this, m_is_arm9 ? "nds.arm9i" : "nds.arm7i", ext.ram_address,
                            ext_bytes.data(), ext_bytes.size(), eflags);
            AddAutoSection(m_is_arm9 ? ".arm9i" : ".arm7i", ext.ram_address, ext_bytes.size(),
                           ReadOnlyCodeSectionSemantics);
            add_occupied(ext.ram_address, ext_bytes.size());
            code_ranges.emplace_back(ext.ram_address, ext.ram_address + ext_bytes.size());
          }
          for (const auto& lb : ltd_blocks) {
            if (!lb.data.empty()) {
              map_data_region(this, "nds.ltdal." + std::to_string(lb.index), lb.vma, lb.data.data(),
                              lb.data.size(), SegmentReadable | SegmentWritable | SegmentExecutable);
              AddAutoSection(".ltdautoload_" + std::to_string(lb.index), lb.vma, lb.data.size(),
                             ReadOnlyCodeSectionSemantics);
              add_occupied(lb.vma, lb.data.size());
              code_ranges.emplace_back(lb.vma, lb.vma + lb.data.size());
            }
            if (lb.bss_size > 0) {
              for (const auto& piece : subtract_ranges(lb.vma + lb.data.size(), lb.bss_size, occupied)) {
                AddAutoSegment(piece.start, piece.end - piece.start, 0, 0,
                               SegmentReadable | SegmentWritable);
                AddAutoSection(".ltdautoload_" + std::to_string(lb.index) + ".bss", piece.start,
                               piece.end - piece.start, ReadWriteDataSectionSemantics);
                add_occupied(piece.start, piece.end - piece.start);
              }
            }
            if (lb.ctor_table_va != 0) autoload_ctor_tables.push_back(lb.ctor_table_va);
          }
        }
      }
    }

    // 6. Overlays (FAT[entry.file_id], BLZ-8 bit 24, persisted `nds.overlays`, slot placeholders).
    std::vector<NdsOverlayEntry> all_overlays;
    const uint32_t ovl_off = m_is_arm9 ? hdr.arm9_ovl_offset : hdr.arm7_ovl_offset;
    const uint32_t ovl_sz = m_is_arm9 ? hdr.arm9_ovl_size : hdr.arm7_ovl_size;
    if (ovl_sz >= 32U && hdr.fat_size >= 8U &&
        static_cast<uint64_t>(ovl_off) + ovl_sz <= total_len &&
        static_cast<uint64_t>(hdr.fat_offset) + hdr.fat_size <= total_len) {
      DataBuffer ovl_db = raw->ReadBuffer(ovl_off, ovl_sz);
      DataBuffer fat_db = raw->ReadBuffer(hdr.fat_offset, hdr.fat_size);
      all_overlays = parse_nds_overlays(static_cast<const uint8_t*>(ovl_db.GetData()), ovl_db.GetLength(),
                                        static_cast<const uint8_t*>(fat_db.GetData()), fat_db.GetLength(),
                                        total_len);
    }

    std::vector<uint32_t> selected_ovl_ids;
    if (!all_overlays.empty()) {
      bool loaded_from_md = false;
      if (reopen) {
        if (auto md = QueryMetadata("nds.overlays"); md && md->IsArray()) {
          for (const auto& item : md->GetArray()) {
            if (!item) continue;
            if (item->IsUnsignedInteger()) {
              selected_ovl_ids.push_back(static_cast<uint32_t>(item->GetUnsignedInteger()));
            } else if (item->IsSignedInteger() && item->GetSignedInteger() >= 0) {
              selected_ovl_ids.push_back(static_cast<uint32_t>(item->GetSignedInteger()));
            }
          }
          loaded_from_md = true;
        }
      }
      if (!loaded_from_md) {
        std::string spec = "auto";
        if (auto settings = GetLoadSettings(GetTypeName())) {
          if (settings->Contains("loader.nds.overlay")) {
            spec = settings->Get<std::string>("loader.nds.overlay", this);
          }
        }
        selected_ovl_ids = select_nds_overlays(all_overlays, spec);
      }
    }

    std::set<uint32_t> selected_set(selected_ovl_ids.begin(), selected_ovl_ids.end());
    struct LoadedOverlaySinit {
      uint32_t overlay_id = 0;
      uint32_t sinit_start = 0;
      uint32_t sinit_end = 0;
    };
    std::vector<LoadedOverlaySinit> overlay_sinits;

    for (const auto& o : all_overlays) {
      if (!selected_set.count(o.overlay_id)) continue;
      if (o.rom_end <= o.rom_start || o.ram_size == 0) continue;

      const size_t raw_len = static_cast<size_t>(o.rom_end - o.rom_start);
      DataBuffer odb = raw->ReadBuffer(o.rom_start, raw_len);
      if (odb.GetLength() < raw_len) continue;
      std::vector<uint8_t> obytes(static_cast<const uint8_t*>(odb.GetData()),
                                  static_cast<const uint8_t*>(odb.GetData()) + odb.GetLength());

      bool blz_ok = true;
      if (o.is_compressed()) {
        const size_t csz = std::min<size_t>(o.compressed_size(), obytes.size());
        if (csz < 8U) {
          blz_ok = false;
        } else {
          if (auto dec = decompress_blz8(obytes.data(), csz)) {
            if (csz < obytes.size()) {
              dec->insert(dec->end(), obytes.begin() + static_cast<std::ptrdiff_t>(csz), obytes.end());
            }
            obytes = std::move(*dec);
          } else {
            blz_ok = false;
            LogWarn("NDS loader: BLZ-8 decompression failed for overlay %u; skipping .sinit.",
                    o.overlay_id);
          }
        }
      }

      const size_t map_len = std::min<size_t>(obytes.size(), o.ram_size);
      if (map_len > 0) {
        const std::string sec_name = ".ovl_" + std::to_string(o.overlay_id);
        map_data_region(this, "nds.ovl." + std::to_string(o.overlay_id), o.ram_address, obytes.data(),
                        map_len, SegmentReadable | SegmentWritable | SegmentExecutable);
        AddAutoSection(sec_name, o.ram_address, map_len, ReadOnlyCodeSectionSemantics);
        add_occupied(o.ram_address, map_len);
        code_ranges.emplace_back(o.ram_address, static_cast<uint64_t>(o.ram_address) + map_len);
      }
      if (o.bss_size > 0) {
        const uint64_t bss_base = static_cast<uint64_t>(o.ram_address) + o.ram_size;
        for (const auto& piece : subtract_ranges(bss_base, o.bss_size, occupied)) {
          AddAutoSegment(piece.start, piece.end - piece.start, 0, 0, SegmentReadable | SegmentWritable);
          AddAutoSection(".ovl_" + std::to_string(o.overlay_id) + ".bss", piece.start,
                         piece.end - piece.start, ReadWriteDataSectionSemantics);
          add_occupied(piece.start, piece.end - piece.start);
        }
      }
      if (blz_ok && o.sinit_end > o.sinit_start) {
        overlay_sinits.push_back({o.overlay_id, o.sinit_start, o.sinit_end});
      }
    }

    // Zero-backed placeholders for unloaded overlay RAM slots (e.g. `loader.nds.overlay = "none"`).
    std::map<uint32_t, uint64_t> unloaded_slots;
    for (const auto& o : all_overlays) {
      if (selected_set.count(o.overlay_id)) continue;
      auto& max_sz = unloaded_slots[o.ram_address];
      max_sz = std::max(max_sz, o.total_mem_size());
    }
    for (const auto& [slot_va, slot_sz] : unloaded_slots) {
      for (const auto& piece : subtract_ranges(slot_va, slot_sz, occupied)) {
        const uint64_t plen = piece.end - piece.start;
        AddAutoSegment(piece.start, plen, 0, 0, SegmentReadable | SegmentWritable);
        AddAutoSection(".ovl.unloaded_" + hex_u32(static_cast<uint32_t>(piece.start)), piece.start,
                       plen, ReadWriteDataSectionSemantics);
        add_occupied(piece.start, plen);
      }
    }

    // 7. Hardware memory map (carved cleanly around mapped binaries/autoloads/overlays).
    // ITCM (ARM9 only: 32 KiB at 0x01FF8000..0x01FFFFFF)
    if (m_is_arm9) {
      for (const auto& piece : subtract_ranges(0x01FF8000ULL, 0x8000ULL, occupied)) {
        AddAutoSegment(piece.start, piece.end - piece.start, 0, 0,
                       SegmentReadable | SegmentWritable | SegmentExecutable);
        AddAutoSection(".itcm.free", piece.start, piece.end - piece.start, ReadWriteDataSectionSemantics);
        add_occupied(piece.start, piece.end - piece.start);
      }
    }

    // DTCM (ARM9 only: 16 KiB at dtcm_base, default 0x027E0000)
    if (m_is_arm9 && dtcm_base != 0) {
      for (const auto& piece : subtract_ranges(dtcm_base, 0x4000ULL, occupied)) {
        AddAutoSegment(piece.start, piece.end - piece.start, 0, 0, SegmentReadable | SegmentWritable);
        AddAutoSection(".dtcm.free", piece.start, piece.end - piece.start, ReadWriteDataSectionSemantics);
        add_occupied(piece.start, piece.end - piece.start);
      }
    }

    // ROM Header copy in System RAM (`0x027FFE00` on NTR, `0x02FFFE00` on DSi — plus both on hybrid!)
    auto map_sysram_header = [&](uint64_t sys_base, const char* name_sfx) {
      const uint64_t hdr_va = sys_base + 0xE00ULL;
      const size_t copy_len = std::min<size_t>(hdr_buf.GetLength(), 0x200U);
      // Map only if free
      const auto free_hdr = subtract_ranges(hdr_va, copy_len, occupied);
      if (free_hdr.size() == 1 && free_hdr[0].start == hdr_va && free_hdr[0].end == hdr_va + copy_len) {
        map_data_region(this, std::string("nds.sysram.hdr") + name_sfx, hdr_va,
                        static_cast<const uint8_t*>(hdr_buf.GetData()), copy_len,
                        SegmentReadable | SegmentWritable);
        AddAutoSection(std::string(".sysram.hdr") + name_sfx, hdr_va, copy_len,
                       ReadWriteDataSectionSemantics);
        add_occupied(hdr_va, copy_len);
      }
    };
    if (hdr.is_dsi) {
      map_sysram_header(0x02FFF000ULL, ".dsi");
      if ((hdr.unit_code & 0x01U) == 0U) {
        map_sysram_header(0x027FF000ULL, ".ntr"); // Hybrid NTR+TWL cartridge
      }
    } else {
      map_sysram_header(0x027FF000ULL, "");
    }

    // Main RAM (4 MiB on NTR: 0x02000000..0x023FFFFF + 0x027FF000 SysRAM; 16 MiB on DSi: 0x02000000..0x02FFFFFF)
    const uint64_t main_ram_size = hdr.is_dsi ? 0x01000000ULL : 0x00400000ULL;
    for (const auto& piece : subtract_ranges(0x02000000ULL, main_ram_size, occupied)) {
      AddAutoSegment(piece.start, piece.end - piece.start, 0, 0,
                     SegmentReadable | SegmentWritable | SegmentExecutable);
      AddAutoSection(".ram", piece.start, piece.end - piece.start, ReadWriteDataSectionSemantics);
      add_occupied(piece.start, piece.end - piece.start);
    }
    if (!hdr.is_dsi) {
      // NTR SysRAM window at 0x027FF000..0x027FFFFF (shared IPC/header area)
      for (const auto& piece : subtract_ranges(0x027FF000ULL, 0x1000ULL, occupied)) {
        AddAutoSegment(piece.start, piece.end - piece.start, 0, 0, SegmentReadable | SegmentWritable);
        AddAutoSection(".sysram", piece.start, piece.end - piece.start, ReadWriteDataSectionSemantics);
        add_occupied(piece.start, piece.end - piece.start);
      }
    }

    // DSi NWRAM-A / B / C windows (priority Bank A > B > C > legacy WRAM)
    if (hdr.is_dsi) {
      for (const auto& nw : compute_dsi_nwram_windows(hdr, m_is_arm9)) {
        for (const auto& piece : subtract_ranges(nw.start, nw.size, occupied)) {
          AddAutoSegment(piece.start, piece.end - piece.start, 0, 0,
                         SegmentReadable | SegmentWritable | SegmentExecutable);
          AddAutoSection(std::string(".nwram_") + nw.bank, piece.start, piece.end - piece.start,
                         ReadWriteDataSectionSemantics);
          add_occupied(piece.start, piece.end - piece.start);
        }
      }
    }

    // Legacy Shared WRAM (32 KiB at 0x03000000 on ARM9; 64 KiB ARM7 WRAM at 0x03800000 + 32 KiB Shared at 0x037F8000 on ARM7)
    if (m_is_arm9) {
      for (const auto& piece : subtract_ranges(0x03000000ULL, 0x8000ULL, occupied)) {
        AddAutoSegment(piece.start, piece.end - piece.start, 0, 0,
                       SegmentReadable | SegmentWritable | SegmentExecutable);
        AddAutoSection(".wram", piece.start, piece.end - piece.start, ReadWriteDataSectionSemantics);
        add_occupied(piece.start, piece.end - piece.start);
      }
    } else {
      for (const auto& piece : subtract_ranges(0x037F8000ULL, 0x8000ULL, occupied)) {
        AddAutoSegment(piece.start, piece.end - piece.start, 0, 0,
                       SegmentReadable | SegmentWritable | SegmentExecutable);
        AddAutoSection(".wram.shared", piece.start, piece.end - piece.start, ReadWriteDataSectionSemantics);
        add_occupied(piece.start, piece.end - piece.start);
      }
      for (const auto& piece : subtract_ranges(0x03800000ULL, 0x10000ULL, occupied)) {
        AddAutoSegment(piece.start, piece.end - piece.start, 0, 0,
                       SegmentReadable | SegmentWritable | SegmentExecutable);
        AddAutoSection(".wram", piece.start, piece.end - piece.start, ReadWriteDataSectionSemantics);
        add_occupied(piece.start, piece.end - piece.start);
      }
    }

    // Hardware MMIO segments
    AddAutoSegment(0x04000000ULL, m_is_arm9 ? 0x1070ULL : 0x600ULL, 0, 0, SegmentReadable | SegmentWritable);
    AddAutoSection(".io", 0x04000000ULL, m_is_arm9 ? 0x1070ULL : 0x600ULL, ReadWriteDataSectionSemantics);

    if (hdr.is_dsi) {
      AddAutoSegment(0x04004000ULL, 0x1000ULL, 0, 0, SegmentReadable | SegmentWritable);
      AddAutoSection(".io.dsi", 0x04004000ULL, 0x1000ULL, ReadWriteDataSectionSemantics);
    }

    AddAutoSegment(0x04100000ULL, 0x20ULL, 0, 0, SegmentReadable | SegmentWritable);
    AddAutoSection(".io.fifo", 0x04100000ULL, 0x20ULL, ReadWriteDataSectionSemantics);

    if (m_is_arm9) {
      AddAutoSegment(0x05000000ULL, 0x800ULL, 0, 0, SegmentReadable | SegmentWritable);
      AddAutoSection(".palette", 0x05000000ULL, 0x800ULL, ReadWriteDataSectionSemantics);
      AddAutoSegment(0x06000000ULL, 0xA4000ULL, 0, 0, SegmentReadable | SegmentWritable);
      AddAutoSection(".vram", 0x06000000ULL, 0xA4000ULL, ReadWriteDataSectionSemantics);
      AddAutoSegment(0x07000000ULL, 0x800ULL, 0, 0, SegmentReadable | SegmentWritable);
      AddAutoSection(".oam", 0x07000000ULL, 0x800ULL, ReadWriteDataSectionSemantics);
    }

    // 8. One-time metadata, symbols, DataVars, entry points, and constructor seeding (guarded on reopen).
    if (!reopen) {
      armgame::platform::define_nds_types(this);
      define_mmio_regs(this, armgame::data::nds_mmio_regs(m_is_arm9, hdr.is_dsi));

      // Hardware IRQ vector + check-bits symbols in DTCM (ARM9) or WRAM (ARM7).
      auto fn_ptr_t = Type::PointerType(4, Type::FunctionType(Type::VoidType(), nullptr, {}));
      auto irq_mask_t = GetTypeByName(QualifiedName("NdsIrqMask"));
      if (!irq_mask_t) irq_mask_t = Type::IntegerType(4, false);

      const uint64_t irq_vec_va = m_is_arm9 ? (static_cast<uint64_t>(dtcm_base) + 0x3FFCULL) : 0x0380FFFCULL;
      const uint64_t irq_chk_va = m_is_arm9 ? (static_cast<uint64_t>(dtcm_base) + 0x3FF8ULL) : 0x0380FFF8ULL;
      if (IsValidOffset(irq_chk_va)) {
        DefineAutoSymbol(new Symbol(DataSymbol, "OS_IRQ_CHECK_BITS", irq_chk_va));
        DefineDataVariable(irq_chk_va, irq_mask_t);
      }
      if (IsValidOffset(irq_vec_va)) {
        DefineAutoSymbol(new Symbol(DataSymbol, "OS_IRQ_VECTOR", irq_vec_va));
        DefineDataVariable(irq_vec_va, fn_ptr_t);
      }

      // Type ROM header copy in SysRAM & BuildInfo / DsiBuildInfo structs.
      if (auto hdr_t = GetTypeByName(QualifiedName("NdsRomHeader"))) {
        const uint64_t sys_hdr_va = hdr.is_dsi ? 0x02FFFE00ULL : 0x027FFE00ULL;
        if (IsValidOffset(sys_hdr_va)) {
          DefineAutoSymbol(new Symbol(DataSymbol, "NDS_ROM_HEADER", sys_hdr_va));
          DefineDataVariable(sys_hdr_va, hdr_t);
        }
      }
      if (build_info && IsValidOffset(build_info->struct_va)) {
        DefineAutoSymbol(new Symbol(DataSymbol, "NDS_MODULE_PARAMS", build_info->struct_va));
        if (auto mp_t = GetTypeByName(
                QualifiedName(build_info->is_arm7_short ? "NdsArm7ModuleParams" : "NdsModuleParams"))) {
          DefineDataVariable(build_info->struct_va, mp_t);
        }
      }
      if (dsi_build_info && IsValidOffset(dsi_build_info->struct_va)) {
        DefineAutoSymbol(new Symbol(DataSymbol, "NDS_DSI_BUILD_INFO", dsi_build_info->struct_va));
        if (auto dt = GetTypeByName(QualifiedName("NdsDsiBuildInfo"))) {
          DefineDataVariable(dsi_build_info->struct_va, dt);
        }
      }

      // Seed entry point (respecting Thumb bit 0).
      auto entry_plat = entry_is_thumb ? thumb_plat : arm_plat;
      AddEntryPointForAnalysis(entry_plat, m_entry_point);
      DefineAutoSymbol(new Symbol(FunctionSymbol, m_is_arm9 ? "_start_arm9" : "_start_arm7", m_entry_point));

      auto seed_ctor_ptr = [&](uint32_t raw_ptr) {
        if (raw_ptr == 0U || raw_ptr == 0xFFFFFFFFU) return;
        const bool is_t = (raw_ptr & 1U) != 0U;
        const uint64_t va = static_cast<uint64_t>(raw_ptr & ~1U);
        if (!is_t && (va & 3ULL) != 0ULL) return;
        if (!IsOffsetExecutable(va)) return;
        AddFunctionForAnalysis(is_t ? thumb_plat : arm_plat, va);
      };

      // Walk 16-byte autoload `ctor_start` as NULL-terminated pointer tables!
      for (uint32_t tbl_va : autoload_ctor_tables) {
        if (!IsValidOffset(tbl_va)) continue;
        size_t count = 0;
        for (; count < 256U; ++count) {
          uint8_t b[4]{};
          if (Read(b, tbl_va + count * 4ULL, 4) != 4) break;
          const uint32_t p = rd_u32_le(b);
          if (p == 0U) break;
          seed_ctor_ptr(p);
        }
        if (count > 0) {
          DefineDataVariable(tbl_va, Type::ArrayType(fn_ptr_t, count + 1U));
        }
      }

      // Seed overlay `.sinit` tables & static constructors!
      for (const auto& os : overlay_sinits) {
        if (os.sinit_end <= os.sinit_start || ((os.sinit_end - os.sinit_start) & 3U) != 0U) continue;
        const size_t count = std::min<size_t>((os.sinit_end - os.sinit_start) / 4U, 1024U);
        if (IsValidOffset(os.sinit_start)) {
          DefineAutoSymbol(new Symbol(DataSymbol, "ovl" + std::to_string(os.overlay_id) + "_sinit",
                                      os.sinit_start));
          DefineDataVariable(os.sinit_start, Type::ArrayType(fn_ptr_t, count));
          for (size_t i = 0; i < count; ++i) {
            uint8_t b[4]{};
            if (Read(b, os.sinit_start + i * 4ULL, 4) != 4) break;
            seed_ctor_ptr(rd_u32_le(b));
          }
        }
      }

      if (sec_state == NdsSecureAreaState::Encrypted) {
        LogWarn("NDS ARM9 loader: Secure Area (0x4000..0x47FF) appears KEY1-encrypted.");
        add_data_tag_once(this, prog.ram_address, "Warning", "!",
                          "ARM9 Secure Area (first 2 KiB) is KEY1-encrypted");
      }
      if (modcrypt_skipped) {
        add_data_tag_once(this, m_entry_point, "Warning", "!",
                          "DSi extended binary skipped (Modcrypt-encrypted)");
      }

      // Entry summary comment & persistent metadata.
      std::ostringstream oss;
      oss << (hdr.is_dsi ? "NDS/DSi " : "NDS ") << (m_is_arm9 ? "ARM9" : "ARM7");
      if (!hdr.title.empty()) oss << " | Title: " << hdr.title;
      if (!hdr.game_code.empty()) oss << " | Code: " << hdr.game_code;
      if (!hdr.maker_code.empty()) oss << " | Maker: " << hdr.maker_code;
      if (build_info && build_info->sdk_version_id != 0) {
        oss << " | SDK: " << hex_u32(build_info->sdk_version_id);
      }
      if (!all_overlays.empty()) {
        oss << " | Overlays: " << selected_ovl_ids.size() << "/" << all_overlays.size();
      }
      SetCommentForAddress(m_entry_point, oss.str());

      StoreMetadata("nds.title", new Metadata(hdr.title), MetadataStorePersistent);
      StoreMetadata("nds.game_code", new Metadata(hdr.game_code), MetadataStorePersistent);
      StoreMetadata("nds.is_dsi", new Metadata(hdr.is_dsi), MetadataStorePersistent);
      if (m_is_arm9) {
        StoreMetadata("nds.dtcm_base", new Metadata(static_cast<uint64_t>(dtcm_base)),
                      MetadataStorePersistent);
      }
      std::vector<Ref<Metadata>> ovl_md;
      ovl_md.reserve(selected_ovl_ids.size());
      for (uint32_t id : selected_ovl_ids) ovl_md.push_back(new Metadata(static_cast<uint64_t>(id)));
      StoreMetadata("nds.overlays", new Metadata(ovl_md), MetadataStorePersistent);

      store_armgame_context(this, "nds", "soft", code_ranges, {irq_vec_va});
    }

    armgame::analysis::ensure_edit_notification(this);
    return true;
  }

  BNEndianness PerformGetDefaultEndianness() const override { return LittleEndian; }
  size_t PerformGetAddressSize() const override { return 4; }
  bool PerformIsExecutable() const override { return true; }
  uint64_t PerformGetEntryPoint() const override { return m_entry_point; }

 private:
  bool m_is_arm9 = true;
  uint64_t m_entry_point = 0;
};

class NdsViewType : public BinaryViewType {
 public:
  explicit NdsViewType(bool is_arm9)
      : BinaryViewType(is_arm9 ? kNdsArm9ViewName : kNdsArm7ViewName,
                       is_arm9 ? "Nintendo DS ARM9" : "Nintendo DS ARM7"),
        m_is_arm9(is_arm9) {}

  Ref<BinaryView> Create(BinaryView* data) override { return new NdsView(data, m_is_arm9); }
  Ref<BinaryView> Parse(BinaryView* data) override { return new NdsView(data, m_is_arm9); }

  bool IsTypeValidForData(BinaryView* data) override {
    if (!data || data->GetLength() < 0x160U) return false;
    DataBuffer hdr_buf = data->ReadBuffer(0, std::min<size_t>(static_cast<size_t>(data->GetLength()), 0x400U));
    NdsRomHeader hdr;
    return parse_nds_header(static_cast<const uint8_t*>(hdr_buf.GetData()), hdr_buf.GetLength(),
                            static_cast<size_t>(data->GetLength()), hdr);
  }

  Ref<Settings> GetLoadSettingsForData(BinaryView* data) override {
    Ref<Settings> settings = GetDefaultLoadSettingsForData(data);
    if (!settings || !data) return settings;

    std::string catalog = "Overlay selection: 'auto', 'none', '0,5,12-14', or 'auto+5,12'.";
    DataBuffer hdr_buf = data->ReadBuffer(0, std::min<size_t>(static_cast<size_t>(data->GetLength()), 0x400U));
    NdsRomHeader hdr;
    if (parse_nds_header(static_cast<const uint8_t*>(hdr_buf.GetData()), hdr_buf.GetLength(),
                         static_cast<size_t>(data->GetLength()), hdr)) {
      const uint32_t ovl_off = m_is_arm9 ? hdr.arm9_ovl_offset : hdr.arm7_ovl_offset;
      const uint32_t ovl_sz = m_is_arm9 ? hdr.arm9_ovl_size : hdr.arm7_ovl_size;
      const size_t total = static_cast<size_t>(data->GetLength());
      if (ovl_sz >= 32U && hdr.fat_size >= 8U &&
          static_cast<uint64_t>(ovl_off) + ovl_sz <= total &&
          static_cast<uint64_t>(hdr.fat_offset) + hdr.fat_size <= total) {
        DataBuffer ovl_db = data->ReadBuffer(ovl_off, ovl_sz);
        DataBuffer fat_db = data->ReadBuffer(hdr.fat_offset, hdr.fat_size);
        auto ovls = parse_nds_overlays(static_cast<const uint8_t*>(ovl_db.GetData()), ovl_db.GetLength(),
                                       static_cast<const uint8_t*>(fat_db.GetData()), fat_db.GetLength(),
                                       total);
        if (!ovls.empty()) {
          catalog += " " + format_nds_overlay_catalog(ovls);
        }
      }
    }

    // Escape quotes/backslashes for valid JSON setting schema.
    std::string escaped;
    escaped.reserve(catalog.size());
    for (char c : catalog) {
      if (c == '"' || c == '\\') escaped.push_back('\\');
      escaped.push_back(c);
    }
    const std::string schema = std::string(
        R"({"title":"NDS Overlays to Load","type":"string","default":"auto","description":")") +
        escaped + R"("})";
    settings->RegisterSetting("loader.nds.overlay", schema);
    return settings;
  }

 private:
  bool m_is_arm9 = true;
};

} // namespace

void register_nds_view_types() {
  static NdsViewType* s_arm9 = new NdsViewType(true);
  static NdsViewType* s_arm7 = new NdsViewType(false);
  BinaryViewType::Register(s_arm9);
  BinaryViewType::Register(s_arm7);
}

} // namespace armgame::loader

#pragma once

#include <cstdint>
#include <initializer_list>
#include <string>
#include <vector>

#include "binaryninjaapi.h"
#include "highlevelilinstruction.h"
#include "lowlevelilinstruction.h"
#include "mediumlevelilinstruction.h"

namespace armgame::test {

inline void put32(std::vector<uint8_t>& buf, size_t off, std::initializer_list<uint32_t> words) {
  if (off + words.size() * 4 > buf.size()) buf.resize(off + words.size() * 4, 0);
  for (uint32_t w : words) {
    buf[off + 0] = static_cast<uint8_t>(w & 0xFF);
    buf[off + 1] = static_cast<uint8_t>((w >> 8) & 0xFF);
    buf[off + 2] = static_cast<uint8_t>((w >> 16) & 0xFF);
    buf[off + 3] = static_cast<uint8_t>((w >> 24) & 0xFF);
    off += 4;
  }
}

inline void put16(std::vector<uint8_t>& buf, size_t off, std::initializer_list<uint16_t> halfs) {
  if (off + halfs.size() * 2 > buf.size()) buf.resize(off + halfs.size() * 2, 0);
  for (uint16_t h : halfs) {
    buf[off + 0] = static_cast<uint8_t>(h & 0xFF);
    buf[off + 1] = static_cast<uint8_t>((h >> 8) & 0xFF);
    off += 2;
  }
}

class TestBinaryView : public BinaryNinja::BinaryView {
  BinaryNinja::Ref<BinaryNinja::Platform> m_platform;
  uint64_t m_base;
  size_t m_size;
  bool m_writable;

 public:
  TestBinaryView(BinaryNinja::BinaryView* parent, BinaryNinja::Ref<BinaryNinja::Platform> plat,
                 uint64_t base, size_t size, bool writable = false)
      : BinaryView("ArmGameTestView", parent->GetFile(), parent),
        m_platform(std::move(plat)),
        m_base(base),
        m_size(size),
        m_writable(writable) {}

  bool Init() override {
    SetDefaultArchitecture(m_platform->GetArchitecture());
    SetDefaultPlatform(m_platform);
    uint32_t flags = SegmentReadable | SegmentExecutable | (m_writable ? SegmentWritable : 0);
    AddAutoSegment(m_base, m_size, 0, m_size, flags);
    AddAutoSection(".text", m_base, m_size, ReadOnlyCodeSectionSemantics);
    m_platform->BinaryViewInit(this);
    return true;
  }
};

inline BinaryNinja::Ref<BinaryNinja::BinaryView> make_view(
    BinaryNinja::Ref<BinaryNinja::Platform> plat, uint64_t base, const std::vector<uint8_t>& bytes,
    bool disable_sweeps = true) {
  auto raw = new BinaryNinja::BinaryData(new BinaryNinja::FileMetadata(), bytes.data(), bytes.size());
  BinaryNinja::Ref<BinaryNinja::BinaryView> view = new TestBinaryView(raw, plat, base, bytes.size());
  view->Init();
  if (disable_sweeps) {
    BinaryNinja::Settings::Instance()->Set("analysis.linearSweep.autorun", false, view);
    BinaryNinja::Settings::Instance()->Set("analysis.pointerSweep.autorun", false, view);
  }
  return view;
}

inline std::string dump_hlil(BinaryNinja::Ref<BinaryNinja::Function> fn) {
  if (!fn || !fn->GetHighLevelIL()) return {};
  std::string out;
  auto lines = fn->GetHighLevelIL()->GetExprText(fn->GetHighLevelIL()->GetRootExpr());
  for (const auto& l : lines) {
    for (const auto& t : l.tokens) out += t.text;
    out += "\n";
  }
  return out;
}

inline std::string dump_llil(BinaryNinja::Ref<BinaryNinja::Function> fn) {
  if (!fn || !fn->GetLowLevelIL()) return {};
  auto llil = fn->GetLowLevelIL();
  std::string out;
  for (size_t i = 0; i < llil->GetInstructionCount(); ++i) {
    std::vector<BinaryNinja::InstructionTextToken> toks;
    llil->GetInstructionText(fn, fn->GetArchitecture(), i, toks);
    for (const auto& t : toks) out += t.text;
    out += "\n";
  }
  return out;
}

inline std::string disasm_one(BinaryNinja::Ref<BinaryNinja::Architecture> arch,
                              const std::vector<uint8_t>& bytes, uint64_t addr = 0x100000) {
  size_t len = bytes.size();
  std::vector<BinaryNinja::InstructionTextToken> toks;
  if (!arch->GetInstructionText(bytes.data(), addr, len, toks)) return {};
  std::string s;
  for (const auto& t : toks) s += t.text;
  return s;
}

} // namespace armgame::test

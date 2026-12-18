#include "platform/ctr.hpp"

#include <initializer_list>
#include <string>
#include <utility>
#include <vector>

#include "arch/armv7_disasm.hpp"
#include "platform/clang_target.hpp"
#include "platform/types.hpp"

namespace armgame::platform {

using namespace BinaryNinja;
using namespace armv7;

namespace {

class CtrPlatform : public Platform {
 public:
  CtrPlatform(Architecture* arch, const std::string& name) : Platform(arch, name) {}

  void BinaryViewInit(BinaryView* view) override { define_ctr_types(view); }

  void AdjustTypeParserInput(Ref<TypeParser> parser, std::vector<std::string>& arguments,
                             std::vector<std::pair<std::string, std::string>>&) override {
    adjust_clang_target(std::move(parser), arguments, "armv6k-none-eabihf");
  }
};

FunctionParameter reg_param(const char* name, Ref<Type> type, uint32_t reg) {
  return FunctionParameter(name, std::move(type), CustomLocationSource,
                           ValueLocation(Variable::Register(reg)));
}

FunctionParameter pair_param(const char* name, Ref<Type> type, uint32_t lo_reg, uint32_t hi_reg) {
  return FunctionParameter(
      name, std::move(type), CustomLocationSource,
      ValueLocation({
          ValueLocationComponent(Variable::Register(lo_reg), 0, 4),
          ValueLocationComponent(Variable::Register(hi_reg), 4, 4),
      }));
}

Ref<Type> add_out_struct(Ref<TypeLibrary> tl, const char* name,
                         std::initializer_list<std::tuple<const char*, Ref<Type>, uint64_t>> fields,
                         uint64_t width) {
  StructureBuilder sb;
  for (const auto& [fname, ftype, off] : fields) sb.AddMemberAtOffset(ftype, fname, off);
  sb.SetWidth(width);
  auto st = Type::StructureType(sb.Finalize());
  tl->AddNamedType(QualifiedName(name), st);
  return Type::NamedType(QualifiedName(name), st);
}

Ref<Type> const_ptr(size_t width, Ref<Type> pointee) {
  return Type::PointerType(width, TypeBuilder(std::move(pointee)).SetConst(true).Finalize());
}

void register_ctr_syscalls(Ref<Architecture> arch, Ref<Platform> plat) {
  Ref<TypeLibrary> tl = new TypeLibrary(arch, "SYSCALLS");
  tl->AddPlatform(plat);

  auto v = Type::VoidType();
  auto b = Type::BoolType();
  auto u8 = Type::IntegerType(1, false);
  auto i8 = Type::IntegerType(1, true);
  auto u32 = Type::IntegerType(4, false);
  auto i32 = Type::IntegerType(4, true);
  auto u64 = Type::IntegerType(8, false);
  auto i64 = Type::IntegerType(8, true);
  auto pvoid = Type::PointerType(4, v);
  auto pcvoid = const_ptr(4, v);
  auto pcchar = const_ptr(4, Type::IntegerType(1, true));
  auto pu8 = Type::PointerType(4, u8);
  auto pcu8 = const_ptr(4, u8);
  auto pu32 = Type::PointerType(4, u32);
  auto pcu32 = const_ptr(4, u32);
  auto pi64 = Type::PointerType(4, i64);
  auto pci64 = const_ptr(4, i64);

  // Single source of truth for CtrResult & CtrHandle inside SYSCALLS (never duplicated in BinaryViewInit).
  tl->AddNamedType(QualifiedName("CtrResult"), u32);
  auto resT = Type::NamedType(QualifiedName("CtrResult"), u32);
  tl->AddNamedType(QualifiedName("CtrHandle"), u32);
  auto handleT = Type::NamedType(QualifiedName("CtrHandle"), u32);
  auto pchandle = const_ptr(4, handleT);

  auto outHandle = add_out_struct(tl, "CtrSvcHandleOut", {{"res", resT, 0}, {"handle", handleT, 4}}, 8);
  auto outHandlePair = add_out_struct(
      tl, "CtrSvcHandlePairOut", {{"res", resT, 0}, {"server", handleT, 4}, {"client", handleT, 8}}, 12);
  auto outAddr = add_out_struct(tl, "CtrSvcAddrOut", {{"res", resT, 0}, {"addr_out", u32, 4}}, 8);
  auto outI32 = add_out_struct(tl, "CtrSvcI32Out", {{"res", resT, 0}, {"value", i32, 4}}, 8);
  auto outU32 = add_out_struct(tl, "CtrSvcU32Out", {{"res", resT, 0}, {"value", u32, 4}}, 8);
  auto outI64 = add_out_struct(tl, "CtrSvcI64Out", {{"res", resT, 0}, {"value", i64, 4}}, 12);
  auto outU64 = add_out_struct(tl, "CtrSvcU64Out", {{"res", resT, 0}, {"value", u64, 4}}, 12);
  auto outQueryMem = add_out_struct(tl, "CtrSvcQueryMemOut",
                                    {{"res", resT, 0},
                                     {"base_addr", u32, 4},
                                     {"size", u32, 8},
                                     {"perm", u32, 12},
                                     {"state", u32, 16},
                                     {"page_flags", u32, 20}},
                                    24);
  auto outDebugParam = add_out_struct(
      tl, "CtrSvcDebugParamOut", {{"res", resT, 0}, {"unused", i64, 4}, {"out", u32, 12}}, 16);

  auto sys_cc = plat->GetSystemCallConvention();
  auto add = [&](uint32_t id, const char* name, Ref<Type> ret,
                 std::initializer_list<FunctionParameter> params, bool noreturn = false) {
    std::vector<FunctionParameter> pvec(params);
    // Attach the arch-bound syscall calling convention so BNDB deserialization has an Architecture
    // for CustomLocationSource register IDs instead of logging "null arch" translation errors.
    TypeBuilder tb = TypeBuilder::FunctionType(std::move(ret), sys_cc, pvec);
    tb.SetSystemCall(true, id);
    if (noreturn) tb.SetFunctionCanReturn(false);
    tl->AddNamedObject(QualifiedName(name), tb.Finalize());
  };

  // Authoritative 3DS Horizon CTR kernel SVC table (0x01 .. 0x7D), exact register locations.
  add(0x01, "svcControlMemory", outAddr,
      {reg_param("op", u32, REG_R0), reg_param("addr0", u32, REG_R1), reg_param("addr1", u32, REG_R2),
       reg_param("size", u32, REG_R3), reg_param("perm", u32, REG_R4)});
  add(0x02, "svcQueryMemory", outQueryMem, {reg_param("addr", u32, REG_R2)});
  add(0x03, "svcExitProcess", v, {}, true);
  add(0x04, "svcGetProcessAffinityMask", resT,
      {reg_param("affinity_mask", pu8, REG_R0), reg_param("process", handleT, REG_R1),
       reg_param("processor_count", i32, REG_R2)});
  add(0x05, "svcSetProcessAffinityMask", resT,
      {reg_param("process", handleT, REG_R0), reg_param("affinity_mask", pcu8, REG_R1),
       reg_param("processor_count", i32, REG_R2)});
  add(0x06, "svcGetProcessIdealProcessor", outI32, {reg_param("process", handleT, REG_R1)});
  add(0x07, "svcSetProcessIdealProcessor", resT,
      {reg_param("process", handleT, REG_R0), reg_param("processor_id", i32, REG_R1)});
  add(0x08, "svcCreateThread", outHandle,
      {reg_param("priority", i32, REG_R0), reg_param("entrypoint", pvoid, REG_R1),
       reg_param("arg", u32, REG_R2), reg_param("stack_top", pu32, REG_R3),
       reg_param("processor_id", i32, REG_R4)});
  add(0x09, "svcExitThread", v, {}, true);
  add(0x0A, "svcSleepThread", v, {pair_param("ns", i64, REG_R0, REG_R1)});
  add(0x0B, "svcGetThreadPriority", outI32, {reg_param("thread", handleT, REG_R1)});
  add(0x0C, "svcSetThreadPriority", resT,
      {reg_param("thread", handleT, REG_R0), reg_param("priority", i32, REG_R1)});
  add(0x0D, "svcGetThreadAffinityMask", resT,
      {reg_param("affinity_mask", pu8, REG_R0), reg_param("thread", handleT, REG_R1),
       reg_param("processor_count", i32, REG_R2)});
  add(0x0E, "svcSetThreadAffinityMask", resT,
      {reg_param("thread", handleT, REG_R0), reg_param("affinity_mask", pcu8, REG_R1),
       reg_param("processor_count", i32, REG_R2)});
  add(0x0F, "svcGetThreadIdealProcessor", outI32, {reg_param("thread", handleT, REG_R1)});
  add(0x10, "svcSetThreadIdealProcessor", resT,
      {reg_param("thread", handleT, REG_R0), reg_param("processor_id", i32, REG_R1)});
  add(0x11, "svcGetProcessorID", i32, {});
  add(0x12, "svcRun", resT, {reg_param("process", handleT, REG_R0), reg_param("info", pcvoid, REG_R1)});
  add(0x13, "svcCreateMutex", outHandle, {reg_param("initially_locked", b, REG_R1)});
  add(0x14, "svcReleaseMutex", resT, {reg_param("handle", handleT, REG_R0)});
  add(0x15, "svcCreateSemaphore", outHandle,
      {reg_param("initial_count", i32, REG_R1), reg_param("max_count", i32, REG_R2)});
  add(0x16, "svcReleaseSemaphore", outI32,
      {reg_param("semaphore", handleT, REG_R1), reg_param("release_count", i32, REG_R2)});
  add(0x17, "svcCreateEvent", outHandle, {reg_param("reset_type", u32, REG_R1)});
  add(0x18, "svcSignalEvent", resT, {reg_param("handle", handleT, REG_R0)});
  add(0x19, "svcClearEvent", resT, {reg_param("handle", handleT, REG_R0)});
  add(0x1A, "svcCreateTimer", outHandle, {reg_param("reset_type", u32, REG_R1)});
  add(0x1B, "svcSetTimer", resT,
      {reg_param("timer", handleT, REG_R0), pair_param("initial_ns", i64, REG_R2, REG_R3),
       pair_param("interval_ns", i64, REG_R1, REG_R4)});
  add(0x1C, "svcCancelTimer", resT, {reg_param("timer", handleT, REG_R0)});
  add(0x1D, "svcClearTimer", resT, {reg_param("timer", handleT, REG_R0)});
  add(0x1E, "svcCreateMemoryBlock", outHandle,
      {reg_param("addr", u32, REG_R1), reg_param("size", u32, REG_R2),
       reg_param("my_perm", u32, REG_R3), reg_param("other_perm", u32, REG_R0)});
  add(0x1F, "svcMapMemoryBlock", resT,
      {reg_param("memblock", handleT, REG_R0), reg_param("addr", u32, REG_R1),
       reg_param("my_perm", u32, REG_R2), reg_param("other_perm", u32, REG_R3)});
  add(0x20, "svcUnmapMemoryBlock", resT,
      {reg_param("memblock", handleT, REG_R0), reg_param("addr", u32, REG_R1)});
  add(0x21, "svcCreateAddressArbiter", outHandle, {});
  add(0x22, "svcArbitrateAddress", resT,
      {reg_param("arbiter", handleT, REG_R0), reg_param("addr", u32, REG_R1),
       reg_param("type", u32, REG_R2), reg_param("value", i32, REG_R3),
       pair_param("timeout_ns", i64, REG_R4, REG_R5)});
  add(0x23, "svcCloseHandle", resT, {reg_param("handle", handleT, REG_R0)});
  add(0x24, "svcWaitSynchronization", resT,
      {reg_param("handle", handleT, REG_R0), pair_param("timeout_ns", i64, REG_R2, REG_R3)});
  add(0x25, "svcWaitSynchronizationN", outI32,
      {reg_param("handles", pchandle, REG_R1), reg_param("handles_num", i32, REG_R2),
       reg_param("wait_all", b, REG_R3), pair_param("timeout_ns", i64, REG_R0, REG_R4)});
  add(0x27, "svcDuplicateHandle", outHandle, {reg_param("original", handleT, REG_R1)});
  add(0x28, "svcGetSystemTick", u64, {});
  add(0x29, "svcGetHandleInfo", outI64,
      {reg_param("handle", handleT, REG_R1), reg_param("param", u32, REG_R2)});
  add(0x2A, "svcGetSystemInfo", outI64,
      {reg_param("type", u32, REG_R1), reg_param("param", i32, REG_R2)});
  add(0x2B, "svcGetProcessInfo", outI64,
      {reg_param("process", handleT, REG_R1), reg_param("type", u32, REG_R2)});
  add(0x2C, "svcGetThreadInfo", outI64,
      {reg_param("thread", handleT, REG_R1), reg_param("type", u32, REG_R2)});
  add(0x2D, "svcConnectToPort", outHandle, {reg_param("port_name", pcchar, REG_R1)});
  add(0x32, "svcSendSyncRequest", resT, {reg_param("session", handleT, REG_R0)});
  add(0x33, "svcOpenProcess", outHandle, {reg_param("process_id", u32, REG_R1)});
  add(0x34, "svcOpenThread", outHandle,
      {reg_param("process", handleT, REG_R1), reg_param("thread_id", u32, REG_R2)});
  add(0x35, "svcGetProcessId", outU32, {reg_param("handle", handleT, REG_R1)});
  add(0x36, "svcGetProcessIdOfThread", outU32, {reg_param("handle", handleT, REG_R1)});
  add(0x37, "svcGetThreadId", outU32, {reg_param("handle", handleT, REG_R1)});
  add(0x38, "svcGetResourceLimit", outHandle, {reg_param("process", handleT, REG_R1)});
  add(0x39, "svcGetResourceLimitLimitValues", resT,
      {reg_param("values", pi64, REG_R0), reg_param("resource_limit", handleT, REG_R1),
       reg_param("names", pu32, REG_R2), reg_param("name_count", i32, REG_R3)});
  add(0x3A, "svcGetResourceLimitCurrentValues", resT,
      {reg_param("values", pi64, REG_R0), reg_param("resource_limit", handleT, REG_R1),
       reg_param("names", pu32, REG_R2), reg_param("name_count", i32, REG_R3)});
  add(0x3C, "svcBreak", v, {reg_param("break_reason", u32, REG_R0)}, true);
  add(0x3D, "svcOutputDebugString", resT,
      {reg_param("str", pcchar, REG_R0), reg_param("length", i32, REG_R1)});
  add(0x3E, "svcControlPerformanceCounter", outU64,
      {reg_param("op", u32, REG_R1), reg_param("param1", u32, REG_R2),
       pair_param("param2", u64, REG_R0, REG_R3)});
  add(0x47, "svcCreatePort", outHandlePair,
      {reg_param("name", pcchar, REG_R2), reg_param("max_sessions", i32, REG_R3)});
  add(0x48, "svcCreateSessionToPort", outHandle, {reg_param("client_port", handleT, REG_R1)});
  add(0x49, "svcCreateSession", outHandlePair, {});
  add(0x4A, "svcAcceptSession", outHandle, {reg_param("port", handleT, REG_R1)});
  add(0x4F, "svcReplyAndReceive", outI32,
      {reg_param("handles", pchandle, REG_R1), reg_param("handle_count", i32, REG_R2),
       reg_param("reply_target", handleT, REG_R3)});
  add(0x50, "svcBindInterrupt", resT,
      {reg_param("interrupt_id", u32, REG_R0), reg_param("handle", handleT, REG_R1),
       reg_param("priority", i32, REG_R2), reg_param("is_manual_clear", b, REG_R3)});
  add(0x51, "svcUnbindInterrupt", resT,
      {reg_param("interrupt_id", u32, REG_R0), reg_param("handle", handleT, REG_R1)});
  add(0x52, "svcInvalidateProcessDataCache", resT,
      {reg_param("process", handleT, REG_R0), reg_param("addr", u32, REG_R1),
       reg_param("size", u32, REG_R2)});
  add(0x53, "svcStoreProcessDataCache", resT,
      {reg_param("process", handleT, REG_R0), reg_param("addr", u32, REG_R1),
       reg_param("size", u32, REG_R2)});
  add(0x54, "svcFlushProcessDataCache", resT,
      {reg_param("process", handleT, REG_R0), reg_param("addr", u32, REG_R1),
       reg_param("size", u32, REG_R2)});
  add(0x55, "svcStartInterProcessDma", outHandle,
      {reg_param("dst_process", handleT, REG_R1), reg_param("dst_addr", u32, REG_R2),
       reg_param("src_process", handleT, REG_R3), reg_param("src_addr", u32, REG_R0),
       reg_param("size", u32, REG_R4), reg_param("cfg", pcvoid, REG_R5)});
  add(0x56, "svcStopDma", resT, {reg_param("dma", handleT, REG_R0)});
  add(0x57, "svcGetDmaState", outU32, {reg_param("dma", handleT, REG_R1)});
  add(0x58, "svcRestartDma", resT,
      {reg_param("dma", handleT, REG_R0), reg_param("dst_addr", u32, REG_R1),
       reg_param("src_addr", u32, REG_R2), reg_param("size", u32, REG_R3),
       reg_param("flags", i8, REG_R4)});
  add(0x59, "svcSetGpuProt", resT, {reg_param("use_app_restriction", b, REG_R0)});
  add(0x5A, "svcSetWifiEnabled", resT, {reg_param("enabled", b, REG_R0)});
  add(0x60, "svcDebugActiveProcess", outHandle, {reg_param("process_id", u32, REG_R1)});
  add(0x61, "svcBreakDebugProcess", resT, {reg_param("debug", handleT, REG_R0)});
  add(0x62, "svcTerminateDebugProcess", resT, {reg_param("debug", handleT, REG_R0)});
  add(0x63, "svcGetProcessDebugEvent", resT,
      {reg_param("info", pvoid, REG_R0), reg_param("debug", handleT, REG_R1)});
  add(0x64, "svcContinueDebugEvent", resT,
      {reg_param("debug", handleT, REG_R0), reg_param("flags", u32, REG_R1)});
  add(0x65, "svcGetProcessList", outI32,
      {reg_param("process_ids", pu32, REG_R1), reg_param("max_count", i32, REG_R2)});
  add(0x66, "svcGetThreadList", outI32,
      {reg_param("thread_ids", pu32, REG_R1), reg_param("max_count", i32, REG_R2),
       reg_param("process", handleT, REG_R3)});
  add(0x67, "svcGetDebugThreadContext", resT,
      {reg_param("context", pvoid, REG_R0), reg_param("debug", handleT, REG_R1),
       reg_param("thread_id", u32, REG_R2), reg_param("flags", u32, REG_R3)});
  add(0x68, "svcSetDebugThreadContext", resT,
      {reg_param("debug", handleT, REG_R0), reg_param("thread_id", u32, REG_R1),
       reg_param("context", pcvoid, REG_R2), reg_param("flags", u32, REG_R3)});
  add(0x69, "svcQueryDebugProcessMemory", outQueryMem,
      {reg_param("debug", handleT, REG_R2), reg_param("addr", u32, REG_R3)});
  add(0x6A, "svcReadProcessMemory", resT,
      {reg_param("buffer", pvoid, REG_R0), reg_param("debug", handleT, REG_R1),
       reg_param("addr", u32, REG_R2), reg_param("size", u32, REG_R3)});
  add(0x6B, "svcWriteProcessMemory", resT,
      {reg_param("debug", handleT, REG_R0), reg_param("buffer", pcvoid, REG_R1),
       reg_param("addr", u32, REG_R2), reg_param("size", u32, REG_R3)});
  add(0x6C, "svcSetHardwareBreakPoint", resT,
      {reg_param("register_id", i32, REG_R0), reg_param("control", u32, REG_R1),
       reg_param("value", u32, REG_R2)});
  add(0x6D, "svcGetDebugThreadParam", outDebugParam,
      {reg_param("debug", handleT, REG_R2), reg_param("thread_id", u32, REG_R3),
       reg_param("parameter", u32, REG_R0)});
  add(0x70, "svcControlProcessMemory", resT,
      {reg_param("process", handleT, REG_R0), reg_param("addr0", u32, REG_R1),
       reg_param("addr1", u32, REG_R2), reg_param("size", u32, REG_R3),
       reg_param("op", u32, REG_R4), reg_param("perm", u32, REG_R5)});
  add(0x71, "svcMapProcessMemory", resT,
      {reg_param("process", handleT, REG_R0), reg_param("dest_addr", u32, REG_R1),
       reg_param("size", u32, REG_R2)});
  add(0x72, "svcUnmapProcessMemory", resT,
      {reg_param("process", handleT, REG_R0), reg_param("dest_addr", u32, REG_R1),
       reg_param("size", u32, REG_R2)});
  add(0x73, "svcCreateCodeSet", outHandle,
      {reg_param("info", pcvoid, REG_R1), reg_param("text_lma", u32, REG_R2),
       reg_param("ro_lma", u32, REG_R3), reg_param("data_lma", u32, REG_R0)});
  add(0x75, "svcCreateProcess", outHandle,
      {reg_param("codeset", handleT, REG_R1), reg_param("caps", pcu32, REG_R2),
       reg_param("num_caps", i32, REG_R3)});
  add(0x76, "svcTerminateProcess", resT, {reg_param("process", handleT, REG_R0)});
  add(0x77, "svcSetProcessResourceLimits", resT,
      {reg_param("process", handleT, REG_R0), reg_param("resource_limit", handleT, REG_R1)});
  add(0x78, "svcCreateResourceLimit", outHandle, {});
  add(0x79, "svcSetResourceLimitValues", resT,
      {reg_param("resource_limit", handleT, REG_R0), reg_param("names", pcu32, REG_R1),
       reg_param("values", pci64, REG_R2), reg_param("name_count", i32, REG_R3)});
  add(0x7B, "svcBackdoor", resT, {reg_param("callback", pvoid, REG_R0)});
  add(0x7C, "svcKernelSetState", resT,
      {reg_param("type", u32, REG_R0), reg_param("param0", u32, REG_R1),
       reg_param("param1", u32, REG_R2), reg_param("param2", u32, REG_R3)});
  add(0x7D, "svcQueryProcessMemory", outQueryMem,
      {reg_param("process", handleT, REG_R2), reg_param("addr", u32, REG_R3)});

  tl->Finalize();
  tl->Register();
}

} // namespace

void register_ctr_platforms(Ref<Architecture> arm6, Ref<Architecture> thumb6) {
  auto armVfp = arm6->GetCallingConventionByName("aapcs-vfp");
  auto armEabi = arm6->GetCallingConventionByName("aapcs-eabi");
  auto armSvc = arm6->GetCallingConventionByName("ctr-svc");

  auto thumbVfp = thumb6->GetCallingConventionByName("aapcs-vfp");
  auto thumbEabi = thumb6->GetCallingConventionByName("aapcs-eabi");
  auto thumbSvc = thumb6->GetCallingConventionByName("ctr-svc");

  Ref<Platform> ctrArm = new CtrPlatform(arm6, "ctr-arm11");
  ctrArm->RegisterDefaultCallingConvention(armVfp);
  ctrArm->RegisterCdeclCallingConvention(armVfp);
  ctrArm->RegisterCallingConvention(armEabi);
  ctrArm->RegisterCallingConvention(armSvc);
  ctrArm->SetSystemCallConvention(armSvc);
  Platform::Register("ctr", ctrArm);

  Ref<Platform> ctrThumb = new CtrPlatform(thumb6, "ctr-arm11-thumb");
  ctrThumb->RegisterDefaultCallingConvention(thumbVfp);
  ctrThumb->RegisterCdeclCallingConvention(thumbVfp);
  ctrThumb->RegisterCallingConvention(thumbEabi);
  ctrThumb->RegisterCallingConvention(thumbSvc);
  ctrThumb->SetSystemCallConvention(thumbSvc);
  Platform::Register("ctr", ctrThumb);

  ctrArm->AddRelatedPlatform(thumb6, ctrThumb);
  ctrThumb->AddRelatedPlatform(arm6, ctrArm);

  register_ctr_syscalls(arm6, ctrArm);
  register_ctr_syscalls(thumb6, ctrThumb);
}

} // namespace armgame::platform

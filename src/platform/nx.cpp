#include "platform/nx.hpp"

#include <initializer_list>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "arch/armv7_disasm.hpp"
#include "platform/clang_target.hpp"
#include "platform/types.hpp"

namespace armgame::platform {

using namespace BinaryNinja;

namespace {

class Nx64Platform : public Platform {
 public:
  Nx64Platform(Architecture* arch, const std::string& name) : Platform(arch, name) {}

  void BinaryViewInit(BinaryView* view) override { define_nx64_types(view); }

  void AdjustTypeParserInput(Ref<TypeParser> parser, std::vector<std::string>& arguments,
                             std::vector<std::pair<std::string, std::string>>&) override {
    adjust_clang_target(std::move(parser), arguments, "aarch64-none-elf");
  }
};

class Nx32Platform : public Platform {
 public:
  Nx32Platform(Architecture* arch, const std::string& name) : Platform(arch, name) {}

  void BinaryViewInit(BinaryView* view) override { define_nx32_types(view); }

  void AdjustTypeParserInput(Ref<TypeParser> parser, std::vector<std::string>& arguments,
                             std::vector<std::pair<std::string, std::string>>&) override {
    adjust_clang_target(std::move(parser), arguments, "armv7a-none-eabihf");
  }
};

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

void register_nx64_syscalls(Ref<Architecture> arch, Ref<Platform> plat) {
  Ref<TypeLibrary> tl = new TypeLibrary(arch, "SYSCALLS");
  tl->AddPlatform(plat);

  auto v = Type::VoidType();
  auto b = Type::BoolType();
  auto u32 = Type::IntegerType(4, false);
  auto i32 = Type::IntegerType(4, true);
  auto u64 = Type::IntegerType(8, false);
  auto i64 = Type::IntegerType(8, true);
  auto pvoid = Type::PointerType(8, v);
  auto pcvoid = const_ptr(8, v);
  auto pcchar = const_ptr(8, Type::IntegerType(1, true));
  auto pu32 = Type::PointerType(8, u32);
  auto pcu32 = const_ptr(8, u32);
  auto pu64 = Type::PointerType(8, u64);

  // Single source of truth for NxResult & NxHandle inside SYSCALLS.
  tl->AddNamedType(QualifiedName("NxResult"), u32);
  auto resT = Type::NamedType(QualifiedName("NxResult"), u32);
  tl->AddNamedType(QualifiedName("NxHandle"), u32);
  auto handleT = Type::NamedType(QualifiedName("NxHandle"), u32);
  auto pchandle = const_ptr(8, handleT);

  auto outHandle = add_out_struct(tl, "NxSvcHandleOut", {{"res", resT, 0}, {"handle", handleT, 4}}, 8);
  auto outHandlePair = add_out_struct(
      tl, "NxSvcHandlePairOut", {{"res", resT, 0}, {"server", handleT, 4}, {"client", handleT, 8}}, 12);
  auto outU32 = add_out_struct(tl, "NxSvcU32Out", {{"res", resT, 0}, {"value", u32, 4}}, 8);
  auto outI32 = add_out_struct(tl, "NxSvcI32Out", {{"res", resT, 0}, {"value", i32, 4}}, 8);
  auto outU64 = add_out_struct(tl, "NxSvcU64Out", {{"res", resT, 0}, {"value", u64, 8}}, 16);
  auto outI64 = add_out_struct(tl, "NxSvcI64Out", {{"res", resT, 0}, {"value", i64, 8}}, 16);
  auto outPtr = add_out_struct(tl, "NxSvcPtrOut", {{"res", resT, 0}, {"addr", pvoid, 8}}, 16);
  auto outCoreMask = add_out_struct(
      tl, "NxSvcCoreMaskOut", {{"res", resT, 0}, {"preferred_core", i32, 4}, {"affinity_mask", u64, 8}}, 16);
  auto outQueryMap = add_out_struct(
      tl, "NxSvcQueryMapOut", {{"res", resT, 0}, {"virt_addr", u64, 8}, {"size", u64, 16}}, 24);
  auto outQueryPhys = add_out_struct(
      tl, "NxSvcQueryPhysOut",
      {{"res", resT, 0}, {"phys_addr", u64, 8}, {"virt_addr", u64, 16}, {"size", u64, 24}}, 32);
  auto outDebugParam = add_out_struct(
      tl, "NxSvcDebugParamOut", {{"res", resT, 0}, {"out64", u64, 8}, {"out32", u32, 16}}, 24);
  auto outFutureThread = add_out_struct(
      tl, "NxSvcFutureThreadOut",
      {{"res", resT, 0}, {"fp", u64, 8}, {"sp", u64, 16}, {"lr", u64, 24}, {"pc", u64, 32}, {"tid", u64, 40}}, 48);
  auto outLastThread = add_out_struct(tl, "NxSvcLastThreadOut",
                                      {{"res", resT, 0},
                                       {"fp", u64, 8},
                                       {"sp", u64, 16},
                                       {"lr", u64, 24},
                                       {"pc", u64, 32},
                                       {"tls", u64, 40},
                                       {"flags", u32, 48}},
                                      56);
  auto outSecmon = add_out_struct(tl, "NxSvcSecmonOut",
                                  {{"x0", u64, 0},
                                   {"x1", u64, 8},
                                   {"x2", u64, 16},
                                   {"x3", u64, 24},
                                   {"x4", u64, 32},
                                   {"x5", u64, 40},
                                   {"x6", u64, 48},
                                   {"x7", u64, 56}},
                                  64);

  // Always bind full-width x0..x7 (matching Nx64SvcCallingConvention::GetIntegerArgumentRegisters);
  // sub-registers w0..w7 are rejected as custom parameter locations.
  auto rx = [&](const char* name, Ref<Type> type, int reg_num) {
    const std::string rname = "x" + std::to_string(reg_num);
    return FunctionParameter(name, std::move(type), CustomLocationSource,
                             ValueLocation(Variable::Register(arch->GetRegisterByName(rname))));
  };

  auto sys_cc = plat->GetSystemCallConvention();
  auto add = [&](uint32_t id, const char* name, Ref<Type> ret,
                 std::initializer_list<FunctionParameter> params, bool noreturn = false) {
    std::vector<FunctionParameter> pvec(params);
    TypeBuilder tb = TypeBuilder::FunctionType(std::move(ret), sys_cc, pvec);
    // arch_arm64 encodes `svc #imm` into FAKEREG_SYSCALL_INFO as `0x40000000 | imm`.
    tb.SetSystemCall(true, 0x40000000U | id);
    if (noreturn) tb.SetFunctionCanReturn(false);
    tl->AddNamedObject(QualifiedName(name), tb.Finalize());
  };

  // Authoritative Switch Horizon NX kernel SVC table (0x01 .. 0x91).
  add(0x01, "svcSetHeapSize", outPtr, {rx("size", u64, 1)});
  add(0x02, "svcSetMemoryPermission", resT, {rx("addr", pvoid, 0), rx("size", u64, 1), rx("perm", u32, 2)});
  add(0x03, "svcSetMemoryAttribute", resT,
      {rx("addr", pvoid, 0), rx("size", u64, 1), rx("mask", u32, 2), rx("attr", u32, 3)});
  add(0x04, "svcMapMemory", resT, {rx("dst_addr", pvoid, 0), rx("src_addr", pvoid, 1), rx("size", u64, 2)});
  add(0x05, "svcUnmapMemory", resT, {rx("dst_addr", pvoid, 0), rx("src_addr", pvoid, 1), rx("size", u64, 2)});
  add(0x06, "svcQueryMemory", outU32, {rx("meminfo", pvoid, 0), rx("addr", u64, 2)});
  add(0x07, "svcExitProcess", v, {}, true);
  add(0x08, "svcCreateThread", outHandle,
      {rx("entry", pvoid, 1), rx("arg", pvoid, 2), rx("stack_top", pvoid, 3), rx("prio", i32, 4), rx("cpuid", i32, 5)});
  add(0x09, "svcStartThread", resT, {rx("thread", handleT, 0)});
  add(0x0A, "svcExitThread", v, {}, true);
  add(0x0B, "svcSleepThread", v, {rx("ns", i64, 0)});
  add(0x0C, "svcGetThreadPriority", outI32, {rx("thread", handleT, 1)});
  add(0x0D, "svcSetThreadPriority", resT, {rx("thread", handleT, 0), rx("priority", u32, 1)});
  add(0x0E, "svcGetThreadCoreMask", outCoreMask, {rx("thread", handleT, 2)});
  add(0x0F, "svcSetThreadCoreMask", resT,
      {rx("thread", handleT, 0), rx("preferred_core", i32, 1), rx("affinity_mask", u64, 2)});
  add(0x10, "svcGetCurrentProcessorNumber", u32, {});
  add(0x11, "svcSignalEvent", resT, {rx("event", handleT, 0)});
  add(0x12, "svcClearEvent", resT, {rx("event", handleT, 0)});
  add(0x13, "svcMapSharedMemory", resT,
      {rx("handle", handleT, 0), rx("addr", pvoid, 1), rx("size", u64, 2), rx("perm", u32, 3)});
  add(0x14, "svcUnmapSharedMemory", resT, {rx("handle", handleT, 0), rx("addr", pvoid, 1), rx("size", u64, 2)});
  add(0x15, "svcCreateTransferMemory", outHandle,
      {rx("addr", pvoid, 1), rx("size", u64, 2), rx("perm", u32, 3)});
  add(0x16, "svcCloseHandle", resT, {rx("handle", handleT, 0)});
  add(0x17, "svcResetSignal", resT, {rx("handle", handleT, 0)});
  add(0x18, "svcWaitSynchronization", outI32,
      {rx("handles", pchandle, 1), rx("handle_count", i32, 2), rx("timeout", i64, 3)});
  add(0x19, "svcCancelSynchronization", resT, {rx("thread", handleT, 0)});
  add(0x1A, "svcArbitrateLock", resT,
      {rx("wait_tag", u32, 0), rx("tag_location", pu32, 1), rx("self_tag", u32, 2)});
  add(0x1B, "svcArbitrateUnlock", resT, {rx("tag_location", pu32, 0)});
  add(0x1C, "svcWaitProcessWideKeyAtomic", resT,
      {rx("key", pu32, 0), rx("tag_location", pu32, 1), rx("self_tag", u32, 2), rx("timeout", u64, 3)});
  add(0x1D, "svcSignalProcessWideKey", v, {rx("key", pu32, 0), rx("num", i32, 1)});
  add(0x1E, "svcGetSystemTick", u64, {});
  add(0x1F, "svcConnectToNamedPort", outHandle, {rx("name", pcchar, 1)});
  add(0x20, "svcSendSyncRequestLight", resT, {rx("session", handleT, 0)});
  add(0x21, "svcSendSyncRequest", resT, {rx("session", handleT, 0)});
  add(0x22, "svcSendSyncRequestWithUserBuffer", resT,
      {rx("usr_buffer", pvoid, 0), rx("size", u64, 1), rx("session", handleT, 2)});
  add(0x23, "svcSendAsyncRequestWithUserBuffer", outHandle,
      {rx("usr_buffer", pvoid, 1), rx("size", u64, 2), rx("session", handleT, 3)});
  add(0x24, "svcGetProcessId", outU64, {rx("handle", handleT, 1)});
  add(0x25, "svcGetThreadId", outU64, {rx("handle", handleT, 1)});
  add(0x26, "svcBreak", v, {rx("break_reason", u32, 0), rx("address", u64, 1), rx("size", u64, 2)}, true);
  add(0x27, "svcOutputDebugString", resT, {rx("str", pcchar, 0), rx("size", u64, 1)});
  add(0x28, "svcReturnFromException", v, {rx("res", resT, 0)}, true);
  add(0x29, "svcGetInfo", outU64, {rx("id0", u32, 1), rx("handle", handleT, 2), rx("id1", u64, 3)});
  add(0x2A, "svcFlushEntireDataCache", v, {});
  add(0x2B, "svcFlushDataCache", resT, {rx("address", pvoid, 0), rx("size", u64, 1)});
  add(0x2C, "svcMapPhysicalMemory", resT, {rx("address", pvoid, 0), rx("size", u64, 1)});
  add(0x2D, "svcUnmapPhysicalMemory", resT, {rx("address", pvoid, 0), rx("size", u64, 1)});
  add(0x2E, "svcGetDebugFutureThreadInfo", outFutureThread, {rx("debug", handleT, 2), rx("ns", i64, 3)});
  add(0x2F, "svcGetLastThreadInfo", outLastThread, {});
  add(0x30, "svcGetResourceLimitLimitValue", outI64, {rx("reslimit", handleT, 1), rx("which", u32, 2)});
  add(0x31, "svcGetResourceLimitCurrentValue", outI64, {rx("reslimit", handleT, 1), rx("which", u32, 2)});
  add(0x32, "svcSetThreadActivity", resT, {rx("thread", handleT, 0), rx("paused", u32, 1)});
  add(0x33, "svcGetThreadContext3", resT, {rx("ctx", pvoid, 0), rx("thread", handleT, 1)});
  add(0x34, "svcWaitForAddress", resT,
      {rx("address", pvoid, 0), rx("arb_type", u32, 1), rx("value", u32, 2), rx("timeout", i64, 3)});
  add(0x35, "svcSignalToAddress", resT,
      {rx("address", pvoid, 0), rx("signal_type", u32, 1), rx("value", i32, 2), rx("count", i32, 3)});
  add(0x36, "svcSynchronizePreemptionState", v, {});
  add(0x37, "svcGetResourceLimitPeakValue", outI64, {rx("reslimit", handleT, 1), rx("which", u32, 2)});
  add(0x39, "svcCreateIoPool", outHandle, {rx("pool_type", u32, 1)});
  add(0x3A, "svcCreateIoRegion", outHandle,
      {rx("io_pool", handleT, 1), rx("phys_addr", u64, 2), rx("size", u64, 3),
       rx("mem_mapping", u32, 4), rx("perm", u32, 5)});
  add(0x3B, "svcDumpInfo", v, {rx("dump_type", u32, 0), rx("arg0", u64, 1)});
  add(0x3C, "svcKernelDebug", v,
      {rx("debug_type", u32, 0), rx("arg0", u64, 1), rx("arg1", u64, 2), rx("arg2", u64, 3)});
  add(0x3D, "svcChangeKernelTraceState", v, {rx("state", u32, 0)});
  add(0x40, "svcCreateSession", outHandlePair, {rx("is_light", b, 2), rx("name", u64, 3)});
  add(0x41, "svcAcceptSession", outHandle, {rx("port", handleT, 1)});
  add(0x42, "svcReplyAndReceiveLight", resT, {rx("handle", handleT, 0)});
  add(0x43, "svcReplyAndReceive", outI32,
      {rx("handles", pchandle, 1), rx("handle_count", i32, 2), rx("reply_target", handleT, 3), rx("timeout", u64, 4)});
  add(0x44, "svcReplyAndReceiveWithUserBuffer", outI32,
      {rx("usr_buffer", pvoid, 1), rx("size", u64, 2), rx("handles", pchandle, 3),
       rx("handle_count", i32, 4), rx("reply_target", handleT, 5), rx("timeout", u64, 6)});
  add(0x45, "svcCreateEvent", outHandlePair, {});
  add(0x46, "svcMapIoRegion", resT,
      {rx("io_region", handleT, 0), rx("address", pvoid, 1), rx("size", u64, 2), rx("perm", u32, 3)});
  add(0x47, "svcUnmapIoRegion", resT, {rx("io_region", handleT, 0), rx("address", pvoid, 1), rx("size", u64, 2)});
  add(0x48, "svcMapPhysicalMemoryUnsafe", resT, {rx("address", pvoid, 0), rx("size", u64, 1)});
  add(0x49, "svcUnmapPhysicalMemoryUnsafe", resT, {rx("address", pvoid, 0), rx("size", u64, 1)});
  add(0x4A, "svcSetUnsafeLimit", resT, {rx("size", u64, 0)});
  add(0x4B, "svcCreateCodeMemory", outHandle, {rx("src_addr", pvoid, 1), rx("size", u64, 2)});
  add(0x4C, "svcControlCodeMemory", resT,
      {rx("code_handle", handleT, 0), rx("op", u32, 1), rx("dst_addr", pvoid, 2), rx("size", u64, 3), rx("perm", u64, 4)});
  add(0x4D, "svcSleepSystem", v, {});
  add(0x4E, "svcReadWriteRegister", outU32, {rx("reg_addr", u64, 1), rx("rw_mask", u32, 2), rx("in_val", u32, 3)});
  add(0x4F, "svcSetProcessActivity", resT, {rx("process", handleT, 0), rx("paused", u32, 1)});
  add(0x50, "svcCreateSharedMemory", outHandle,
      {rx("size", u64, 1), rx("local_perm", u32, 2), rx("other_perm", u32, 3)});
  add(0x51, "svcMapTransferMemory", resT,
      {rx("tmem", handleT, 0), rx("addr", pvoid, 1), rx("size", u64, 2), rx("perm", u32, 3)});
  add(0x52, "svcUnmapTransferMemory", resT, {rx("tmem", handleT, 0), rx("addr", pvoid, 1), rx("size", u64, 2)});
  add(0x53, "svcCreateInterruptEvent", outHandle, {rx("irq_num", u64, 1), rx("flag", u32, 2)});
  add(0x54, "svcQueryPhysicalAddress", outQueryPhys, {rx("virt_addr", u64, 1)});
  add(0x55, "svcQueryMemoryMapping", outQueryMap, {rx("phys_addr", u64, 2), rx("size", u64, 3)});
  add(0x56, "svcCreateDeviceAddressSpace", outHandle, {rx("dev_addr", u64, 1), rx("dev_size", u64, 2)});
  add(0x57, "svcAttachDeviceAddressSpace", resT, {rx("device", u64, 0), rx("handle", handleT, 1)});
  add(0x58, "svcDetachDeviceAddressSpace", resT, {rx("device", u64, 0), rx("handle", handleT, 1)});
  add(0x59, "svcMapDeviceAddressSpaceByForce", resT,
      {rx("handle", handleT, 0), rx("proc", handleT, 1), rx("map_addr", u64, 2),
       rx("dev_size", u64, 3), rx("dev_addr", u64, 4), rx("option", u32, 5)});
  add(0x5A, "svcMapDeviceAddressSpaceAligned", resT,
      {rx("handle", handleT, 0), rx("proc", handleT, 1), rx("map_addr", u64, 2),
       rx("dev_size", u64, 3), rx("dev_addr", u64, 4), rx("option", u32, 5)});
  add(0x5B, "svcMapDeviceAddressSpace", outU64,
      {rx("handle", handleT, 1), rx("proc", handleT, 2), rx("map_addr", u64, 3),
       rx("dev_size", u64, 4), rx("dev_addr", u64, 5), rx("perm", u32, 6)});
  add(0x5C, "svcUnmapDeviceAddressSpace", resT,
      {rx("handle", handleT, 0), rx("proc", handleT, 1), rx("map_addr", u64, 2),
       rx("map_size", u64, 3), rx("dev_addr", u64, 4)});
  add(0x5D, "svcInvalidateProcessDataCache", resT, {rx("process", handleT, 0), rx("address", u64, 1), rx("size", u64, 2)});
  add(0x5E, "svcStoreProcessDataCache", resT, {rx("process", handleT, 0), rx("address", u64, 1), rx("size", u64, 2)});
  add(0x5F, "svcFlushProcessDataCache", resT, {rx("process", handleT, 0), rx("address", u64, 1), rx("size", u64, 2)});
  add(0x60, "svcDebugActiveProcess", outHandle, {rx("process_id", u64, 1)});
  add(0x61, "svcBreakDebugProcess", resT, {rx("debug", handleT, 0)});
  add(0x62, "svcTerminateDebugProcess", resT, {rx("debug", handleT, 0)});
  add(0x63, "svcGetDebugEvent", resT, {rx("event_out", pvoid, 0), rx("debug", handleT, 1)});
  add(0x64, "svcContinueDebugEvent", resT,
      {rx("debug", handleT, 0), rx("flags", u32, 1), rx("tid_list", pu64, 2), rx("num_tids", u32, 3)});
  add(0x65, "svcGetProcessList", outI32, {rx("pids_out", pu64, 1), rx("max_pids", u32, 2)});
  add(0x66, "svcGetThreadList", outI32, {rx("tids_out", pu64, 1), rx("max_tids", u32, 2), rx("debug", handleT, 3)});
  add(0x67, "svcGetDebugThreadContext", resT,
      {rx("ctx", pvoid, 0), rx("debug", handleT, 1), rx("thread_id", u64, 2), rx("flags", u32, 3)});
  add(0x68, "svcSetDebugThreadContext", resT,
      {rx("debug", handleT, 0), rx("thread_id", u64, 1), rx("ctx", pcvoid, 2), rx("flags", u32, 3)});
  add(0x69, "svcQueryDebugProcessMemory", outU32,
      {rx("meminfo", pvoid, 0), rx("debug", handleT, 2), rx("addr", u64, 3)});
  add(0x6A, "svcReadDebugProcessMemory", resT,
      {rx("buffer", pvoid, 0), rx("debug", handleT, 1), rx("addr", u64, 2), rx("size", u64, 3)});
  add(0x6B, "svcWriteDebugProcessMemory", resT,
      {rx("debug", handleT, 0), rx("buffer", pcvoid, 1), rx("addr", u64, 2), rx("size", u64, 3)});
  add(0x6C, "svcSetHardwareBreakPoint", resT, {rx("which", u32, 0), rx("flags", u64, 1), rx("value", u64, 2)});
  add(0x6D, "svcGetDebugThreadParam", outDebugParam,
      {rx("debug", handleT, 2), rx("thread_id", u64, 3), rx("param", u32, 4)});
  add(0x6F, "svcGetSystemInfo", outU64, {rx("id0", u64, 1), rx("handle", handleT, 2), rx("id1", u64, 3)});
  add(0x70, "svcCreatePort", outHandlePair,
      {rx("max_sessions", i32, 2), rx("is_light", b, 3), rx("name", pcchar, 4)});
  add(0x71, "svcManageNamedPort", outHandle, {rx("name", pcchar, 1), rx("max_sessions", i32, 2)});
  add(0x72, "svcConnectToPort", outHandle, {rx("port", handleT, 1)});
  add(0x73, "svcSetProcessMemoryPermission", resT,
      {rx("proc", handleT, 0), rx("addr", u64, 1), rx("size", u64, 2), rx("perm", u32, 3)});
  add(0x74, "svcMapProcessMemory", resT,
      {rx("dst", pvoid, 0), rx("proc", handleT, 1), rx("src", u64, 2), rx("size", u64, 3)});
  add(0x75, "svcUnmapProcessMemory", resT,
      {rx("dst", pvoid, 0), rx("proc", handleT, 1), rx("src", u64, 2), rx("size", u64, 3)});
  add(0x76, "svcQueryProcessMemory", outU32,
      {rx("meminfo", pvoid, 0), rx("proc", handleT, 2), rx("addr", u64, 3)});
  add(0x77, "svcMapProcessCodeMemory", resT,
      {rx("proc", handleT, 0), rx("dst", u64, 1), rx("src", u64, 2), rx("size", u64, 3)});
  add(0x78, "svcUnmapProcessCodeMemory", resT,
      {rx("proc", handleT, 0), rx("dst", u64, 1), rx("src", u64, 2), rx("size", u64, 3)});
  add(0x79, "svcCreateProcess", outHandle,
      {rx("proc_info", pcvoid, 1), rx("caps", pcu32, 2), rx("cap_num", u64, 3)});
  add(0x7A, "svcStartProcess", resT,
      {rx("proc", handleT, 0), rx("main_prio", i32, 1), rx("default_cpu", i32, 2), rx("stack_size", u32, 3)});
  add(0x7B, "svcTerminateProcess", resT, {rx("proc", handleT, 0)});
  add(0x7C, "svcGetProcessInfo", outI64, {rx("proc", handleT, 1), rx("which", u32, 2)});
  add(0x7D, "svcCreateResourceLimit", outHandle, {});
  add(0x7E, "svcSetResourceLimitLimitValue", resT,
      {rx("reslimit", handleT, 0), rx("which", u32, 1), rx("value", u64, 2)});
  add(0x7F, "svcCallSecureMonitor", outSecmon,
      {rx("x0", u64, 0), rx("x1", u64, 1), rx("x2", u64, 2), rx("x3", u64, 3),
       rx("x4", u64, 4), rx("x5", u64, 5), rx("x6", u64, 6), rx("x7", u64, 7)});
  add(0x90, "svcMapInsecurePhysicalMemory", resT, {rx("address", pvoid, 0), rx("size", u64, 1)});
  add(0x91, "svcUnmapInsecurePhysicalMemory", resT, {rx("address", pvoid, 0), rx("size", u64, 1)});

  tl->Finalize();
  tl->Register();
}

void register_nx32_syscalls(Ref<Architecture> arch, Ref<Platform> plat) {
  using namespace armv7;
  Ref<TypeLibrary> tl = new TypeLibrary(arch, "SYSCALLS");
  tl->AddPlatform(plat);

  auto v = Type::VoidType();
  auto b = Type::BoolType();
  auto u32 = Type::IntegerType(4, false);
  auto i32 = Type::IntegerType(4, true);
  auto u64 = Type::IntegerType(8, false);
  auto i64 = Type::IntegerType(8, true);
  auto pvoid = Type::PointerType(4, v);
  auto pcvoid = const_ptr(4, v);
  auto pcchar = const_ptr(4, Type::IntegerType(1, true));
  auto pu32 = Type::PointerType(4, u32);
  auto pcu32 = const_ptr(4, u32);
  auto pu64 = Type::PointerType(4, u64);

  tl->AddNamedType(QualifiedName("NxResult"), u32);
  auto resT = Type::NamedType(QualifiedName("NxResult"), u32);
  tl->AddNamedType(QualifiedName("NxHandle"), u32);
  auto handleT = Type::NamedType(QualifiedName("NxHandle"), u32);
  auto pchandle = const_ptr(4, handleT);

  auto outHandle = add_out_struct(tl, "NxSvcHandleOut", {{"res", resT, 0}, {"handle", handleT, 4}}, 8);
  auto outHandlePair = add_out_struct(
      tl, "NxSvcHandlePairOut", {{"res", resT, 0}, {"server", handleT, 4}, {"client", handleT, 8}}, 12);
  auto outU32 = add_out_struct(tl, "NxSvcU32Out", {{"res", resT, 0}, {"value", u32, 4}}, 8);
  auto outI32 = add_out_struct(tl, "NxSvcI32Out", {{"res", resT, 0}, {"value", i32, 4}}, 8);
  auto outU64 = add_out_struct(tl, "NxSvcU64Out", {{"res", resT, 0}, {"value", u64, 4}}, 12);
  auto outI64 = add_out_struct(tl, "NxSvcI64Out", {{"res", resT, 0}, {"value", i64, 4}}, 12);
  auto outPtr = add_out_struct(tl, "NxSvcPtrOut", {{"res", resT, 0}, {"addr", pvoid, 4}}, 8);
  auto outCoreMask = add_out_struct(
      tl, "NxSvcCoreMaskOut", {{"res", resT, 0}, {"preferred_core", i32, 4}, {"affinity_mask", u64, 8}}, 16);
  auto outQueryMap = add_out_struct(
      tl, "NxSvcQueryMapOut", {{"res", resT, 0}, {"virt_addr", u32, 4}, {"size", u32, 8}}, 12);
  auto outQueryPhys = add_out_struct(
      tl, "NxSvcQueryPhysOut",
      {{"res", resT, 0}, {"phys_addr", u64, 4}, {"virt_addr", u32, 12}, {"size", u32, 16}}, 20);
  auto outDebugParam = add_out_struct(
      tl, "NxSvcDebugParamOut", {{"res", resT, 0}, {"out64", u64, 4}, {"out32", u32, 12}}, 16);
  auto outFutureThread = add_out_struct(
      tl, "NxSvcFutureThreadOut",
      {{"res", resT, 0}, {"fp", u32, 4}, {"sp", u32, 8}, {"lr", u32, 12}, {"pc", u32, 16}, {"tid", u64, 20}}, 28);
  auto outLastThread = add_out_struct(tl, "NxSvcLastThreadOut",
                                      {{"res", resT, 0},
                                       {"fp", u32, 4},
                                       {"sp", u32, 8},
                                       {"lr", u32, 12},
                                       {"pc", u32, 16},
                                       {"tls", u32, 20},
                                       {"flags", u32, 24}},
                                      28);
  auto outSecmon = add_out_struct(tl, "NxSvcSecmonOut",
                                  {{"r0", u32, 0},
                                   {"r1", u32, 4},
                                   {"r2", u32, 8},
                                   {"r3", u32, 12},
                                   {"r4", u32, 16},
                                   {"r5", u32, 20},
                                   {"r6", u32, 24},
                                   {"r7", u32, 28}},
                                  32);

  auto rr = [&](const char* name, Ref<Type> type, uint32_t reg) {
    return FunctionParameter(name, std::move(type), CustomLocationSource,
                             ValueLocation(Variable::Register(reg)));
  };
  auto rp = [&](const char* name, Ref<Type> type, uint32_t lo, uint32_t hi) {
    return FunctionParameter(name, std::move(type), CustomLocationSource,
                             ValueLocation({
                                 ValueLocationComponent(Variable::Register(lo), 0, 4),
                                 ValueLocationComponent(Variable::Register(hi), 4, 4),
                             }));
  };

  auto sys_cc = plat->GetSystemCallConvention();
  auto add = [&](uint32_t id, const char* name, Ref<Type> ret,
                 std::initializer_list<FunctionParameter> params, bool noreturn = false) {
    std::vector<FunctionParameter> pvec(params);
    TypeBuilder tb = TypeBuilder::FunctionType(std::move(ret), sys_cc, pvec);
    tb.SetSystemCall(true, id);
    if (noreturn) tb.SetFunctionCanReturn(false);
    tl->AddNamedObject(QualifiedName(name), tb.Finalize());
  };

  // Core + complete Horizon NX AArch32 SVC table (0x01 .. 0x91).
  add(0x01, "svcSetHeapSize", outPtr, {rr("size", u32, REG_R1)});
  add(0x02, "svcSetMemoryPermission", resT, {rr("addr", pvoid, REG_R0), rr("size", u32, REG_R1), rr("perm", u32, REG_R2)});
  add(0x03, "svcSetMemoryAttribute", resT,
      {rr("addr", pvoid, REG_R0), rr("size", u32, REG_R1), rr("mask", u32, REG_R2), rr("attr", u32, REG_R3)});
  add(0x04, "svcMapMemory", resT, {rr("dst_addr", pvoid, REG_R0), rr("src_addr", pvoid, REG_R1), rr("size", u32, REG_R2)});
  add(0x05, "svcUnmapMemory", resT, {rr("dst_addr", pvoid, REG_R0), rr("src_addr", pvoid, REG_R1), rr("size", u32, REG_R2)});
  add(0x06, "svcQueryMemory", outU32, {rr("meminfo", pvoid, REG_R0), rr("addr", u32, REG_R2)});
  add(0x07, "svcExitProcess", v, {}, true);
  add(0x08, "svcCreateThread", outHandle,
      {rr("entry", pvoid, REG_R1), rr("arg", pvoid, REG_R2), rr("stack_top", pvoid, REG_R3),
       rr("prio", i32, REG_R0), rr("cpuid", i32, REG_R4)});
  add(0x09, "svcStartThread", resT, {rr("thread", handleT, REG_R0)});
  add(0x0A, "svcExitThread", v, {}, true);
  add(0x0B, "svcSleepThread", v, {rp("ns", i64, REG_R0, REG_R1)});
  add(0x0C, "svcGetThreadPriority", outI32, {rr("thread", handleT, REG_R1)});
  add(0x0D, "svcSetThreadPriority", resT, {rr("thread", handleT, REG_R0), rr("priority", u32, REG_R1)});
  add(0x0E, "svcGetThreadCoreMask", outCoreMask, {rr("thread", handleT, REG_R2)});
  add(0x0F, "svcSetThreadCoreMask", resT,
      {rr("thread", handleT, REG_R0), rr("preferred_core", i32, REG_R1), rp("affinity_mask", u64, REG_R2, REG_R3)});
  add(0x10, "svcGetCurrentProcessorNumber", u32, {});
  add(0x11, "svcSignalEvent", resT, {rr("event", handleT, REG_R0)});
  add(0x12, "svcClearEvent", resT, {rr("event", handleT, REG_R0)});
  add(0x13, "svcMapSharedMemory", resT,
      {rr("handle", handleT, REG_R0), rr("addr", pvoid, REG_R1), rr("size", u32, REG_R2), rr("perm", u32, REG_R3)});
  add(0x14, "svcUnmapSharedMemory", resT, {rr("handle", handleT, REG_R0), rr("addr", pvoid, REG_R1), rr("size", u32, REG_R2)});
  add(0x15, "svcCreateTransferMemory", outHandle,
      {rr("addr", pvoid, REG_R1), rr("size", u32, REG_R2), rr("perm", u32, REG_R3)});
  add(0x16, "svcCloseHandle", resT, {rr("handle", handleT, REG_R0)});
  add(0x17, "svcResetSignal", resT, {rr("handle", handleT, REG_R0)});
  add(0x18, "svcWaitSynchronization", outI32,
      {rr("handles", pchandle, REG_R1), rr("handle_count", i32, REG_R2), rp("timeout", i64, REG_R0, REG_R3)});
  add(0x19, "svcCancelSynchronization", resT, {rr("thread", handleT, REG_R0)});
  add(0x1A, "svcArbitrateLock", resT,
      {rr("wait_tag", u32, REG_R0), rr("tag_location", pu32, REG_R1), rr("self_tag", u32, REG_R2)});
  add(0x1B, "svcArbitrateUnlock", resT, {rr("tag_location", pu32, REG_R0)});
  add(0x1C, "svcWaitProcessWideKeyAtomic", resT,
      {rr("key", pu32, REG_R0), rr("tag_location", pu32, REG_R1), rr("self_tag", u32, REG_R2),
       rp("timeout", u64, REG_R3, REG_R4)});
  add(0x1D, "svcSignalProcessWideKey", v, {rr("key", pu32, REG_R0), rr("num", i32, REG_R1)});
  add(0x1E, "svcGetSystemTick", u64, {});
  add(0x1F, "svcConnectToNamedPort", outHandle, {rr("name", pcchar, REG_R1)});
  add(0x20, "svcSendSyncRequestLight", resT, {rr("session", handleT, REG_R0)});
  add(0x21, "svcSendSyncRequest", resT, {rr("session", handleT, REG_R0)});
  add(0x22, "svcSendSyncRequestWithUserBuffer", resT,
      {rr("usr_buffer", pvoid, REG_R0), rr("size", u32, REG_R1), rr("session", handleT, REG_R2)});
  add(0x23, "svcSendAsyncRequestWithUserBuffer", outHandle,
      {rr("usr_buffer", pvoid, REG_R1), rr("size", u32, REG_R2), rr("session", handleT, REG_R3)});
  add(0x24, "svcGetProcessId", outU64, {rr("handle", handleT, REG_R1)});
  add(0x25, "svcGetThreadId", outU64, {rr("handle", handleT, REG_R1)});
  add(0x26, "svcBreak", v, {rr("break_reason", u32, REG_R0), rr("address", u32, REG_R1), rr("size", u32, REG_R2)}, true);
  add(0x27, "svcOutputDebugString", resT, {rr("str", pcchar, REG_R0), rr("size", u32, REG_R1)});
  add(0x28, "svcReturnFromException", v, {rr("res", resT, REG_R0)}, true);
  add(0x29, "svcGetInfo", outU64,
      {rr("id0", u32, REG_R1), rr("handle", handleT, REG_R2), rp("id1", u64, REG_R0, REG_R3)});
  add(0x2A, "svcFlushEntireDataCache", v, {});
  add(0x2B, "svcFlushDataCache", resT, {rr("address", pvoid, REG_R0), rr("size", u32, REG_R1)});
  add(0x2C, "svcMapPhysicalMemory", resT, {rr("address", pvoid, REG_R0), rr("size", u32, REG_R1)});
  add(0x2D, "svcUnmapPhysicalMemory", resT, {rr("address", pvoid, REG_R0), rr("size", u32, REG_R1)});
  add(0x2E, "svcGetDebugFutureThreadInfo", outFutureThread, {rr("debug", handleT, REG_R2), rp("ns", i64, REG_R0, REG_R3)});
  add(0x2F, "svcGetLastThreadInfo", outLastThread, {});
  add(0x30, "svcGetResourceLimitLimitValue", outI64, {rr("reslimit", handleT, REG_R1), rr("which", u32, REG_R2)});
  add(0x31, "svcGetResourceLimitCurrentValue", outI64, {rr("reslimit", handleT, REG_R1), rr("which", u32, REG_R2)});
  add(0x32, "svcSetThreadActivity", resT, {rr("thread", handleT, REG_R0), rr("paused", u32, REG_R1)});
  add(0x33, "svcGetThreadContext3", resT, {rr("ctx", pvoid, REG_R0), rr("thread", handleT, REG_R1)});
  add(0x34, "svcWaitForAddress", resT,
      {rr("address", pvoid, REG_R0), rr("arb_type", u32, REG_R1), rr("value", u32, REG_R2),
       rp("timeout", i64, REG_R3, REG_R4)});
  add(0x35, "svcSignalToAddress", resT,
      {rr("address", pvoid, REG_R0), rr("signal_type", u32, REG_R1), rr("value", i32, REG_R2), rr("count", i32, REG_R3)});
  add(0x36, "svcSynchronizePreemptionState", v, {});
  add(0x37, "svcGetResourceLimitPeakValue", outI64, {rr("reslimit", handleT, REG_R1), rr("which", u32, REG_R2)});
  add(0x39, "svcCreateIoPool", outHandle, {rr("pool_type", u32, REG_R1)});
  add(0x3A, "svcCreateIoRegion", outHandle,
      {rr("io_pool", handleT, REG_R1), rp("phys_addr", u64, REG_R2, REG_R3), rr("size", u32, REG_R0),
       rr("mem_mapping", u32, REG_R4), rr("perm", u32, REG_R5)});
  add(0x3B, "svcDumpInfo", v, {rr("dump_type", u32, REG_R0), rr("arg0", u32, REG_R1)});
  add(0x3C, "svcKernelDebug", v,
      {rr("debug_type", u32, REG_R0), rr("arg0", u32, REG_R1), rr("arg1", u32, REG_R2), rr("arg2", u32, REG_R3)});
  add(0x3D, "svcChangeKernelTraceState", v, {rr("state", u32, REG_R0)});
  add(0x40, "svcCreateSession", outHandlePair, {rr("is_light", b, REG_R2), rr("name", u32, REG_R3)});
  add(0x41, "svcAcceptSession", outHandle, {rr("port", handleT, REG_R1)});
  add(0x42, "svcReplyAndReceiveLight", resT, {rr("handle", handleT, REG_R0)});
  add(0x43, "svcReplyAndReceive", outI32,
      {rr("handles", pchandle, REG_R1), rr("handle_count", i32, REG_R2), rr("reply_target", handleT, REG_R3),
       rp("timeout", u64, REG_R0, REG_R4)});
  add(0x44, "svcReplyAndReceiveWithUserBuffer", outI32,
      {rr("usr_buffer", pvoid, REG_R1), rr("size", u32, REG_R2), rr("handles", pchandle, REG_R3),
       rr("handle_count", i32, REG_R0), rr("reply_target", handleT, REG_R4), rp("timeout", i64, REG_R5, REG_R6)});
  add(0x45, "svcCreateEvent", outHandlePair, {});
  add(0x46, "svcMapIoRegion", resT,
      {rr("io_region", handleT, REG_R0), rr("address", pvoid, REG_R1), rr("size", u32, REG_R2), rr("perm", u32, REG_R3)});
  add(0x47, "svcUnmapIoRegion", resT,
      {rr("io_region", handleT, REG_R0), rr("address", pvoid, REG_R1), rr("size", u32, REG_R2)});
  add(0x48, "svcMapPhysicalMemoryUnsafe", resT, {rr("address", pvoid, REG_R0), rr("size", u32, REG_R1)});
  add(0x49, "svcUnmapPhysicalMemoryUnsafe", resT, {rr("address", pvoid, REG_R0), rr("size", u32, REG_R1)});
  add(0x4A, "svcSetUnsafeLimit", resT, {rr("size", u32, REG_R0)});
  add(0x4B, "svcCreateCodeMemory", outHandle, {rr("src_addr", pvoid, REG_R1), rr("size", u32, REG_R2)});
  add(0x4C, "svcControlCodeMemory", resT,
      {rr("code_handle", handleT, REG_R0), rr("op", u32, REG_R1), rr("dst_addr", pvoid, REG_R2),
       rr("size", u32, REG_R3), rr("perm", u32, REG_R4)});
  add(0x4D, "svcSleepSystem", v, {});
  add(0x4E, "svcReadWriteRegister", outU32, {rp("reg_addr", u64, REG_R2, REG_R3), rr("rw_mask", u32, REG_R0), rr("in_val", u32, REG_R1)});
  add(0x4F, "svcSetProcessActivity", resT, {rr("process", handleT, REG_R0), rr("paused", u32, REG_R1)});
  add(0x50, "svcCreateSharedMemory", outHandle,
      {rr("size", u32, REG_R1), rr("local_perm", u32, REG_R2), rr("other_perm", u32, REG_R3)});
  add(0x51, "svcMapTransferMemory", resT,
      {rr("tmem", handleT, REG_R0), rr("addr", pvoid, REG_R1), rr("size", u32, REG_R2), rr("perm", u32, REG_R3)});
  add(0x52, "svcUnmapTransferMemory", resT,
      {rr("tmem", handleT, REG_R0), rr("addr", pvoid, REG_R1), rr("size", u32, REG_R2)});
  add(0x53, "svcCreateInterruptEvent", outHandle, {rr("irq_num", u32, REG_R1), rr("flag", u32, REG_R2)});
  add(0x54, "svcQueryPhysicalAddress", outQueryPhys, {rr("virt_addr", u32, REG_R1)});
  add(0x55, "svcQueryMemoryMapping", outQueryMap, {rp("phys_addr", u64, REG_R2, REG_R3), rr("size", u32, REG_R0)});
  add(0x56, "svcCreateDeviceAddressSpace", outHandle, {rr("dev_addr", u32, REG_R1), rr("dev_size", u32, REG_R2)});
  add(0x57, "svcAttachDeviceAddressSpace", resT, {rr("device", u32, REG_R0), rr("handle", handleT, REG_R1)});
  add(0x58, "svcDetachDeviceAddressSpace", resT, {rr("device", u32, REG_R0), rr("handle", handleT, REG_R1)});
  add(0x59, "svcMapDeviceAddressSpaceByForce", resT,
      {rr("handle", handleT, REG_R0), rr("proc", handleT, REG_R1), rr("map_addr", u32, REG_R2),
       rr("dev_size", u32, REG_R3), rr("dev_addr", u32, REG_R4), rr("option", u32, REG_R5)});
  add(0x5A, "svcMapDeviceAddressSpaceAligned", resT,
      {rr("handle", handleT, REG_R0), rr("proc", handleT, REG_R1), rr("map_addr", u32, REG_R2),
       rr("dev_size", u32, REG_R3), rr("dev_addr", u32, REG_R4), rr("option", u32, REG_R5)});
  add(0x5B, "svcMapDeviceAddressSpace", outU32,
      {rr("handle", handleT, REG_R1), rr("proc", handleT, REG_R2), rr("map_addr", u32, REG_R3),
       rr("dev_size", u32, REG_R0), rr("dev_addr", u32, REG_R4), rr("perm", u32, REG_R5)});
  add(0x5C, "svcUnmapDeviceAddressSpace", resT,
      {rr("handle", handleT, REG_R0), rr("proc", handleT, REG_R1), rr("map_addr", u32, REG_R2),
       rr("map_size", u32, REG_R3), rr("dev_addr", u32, REG_R4)});
  add(0x5D, "svcInvalidateProcessDataCache", resT,
      {rr("process", handleT, REG_R0), rr("address", u32, REG_R1), rr("size", u32, REG_R2)});
  add(0x5E, "svcStoreProcessDataCache", resT,
      {rr("process", handleT, REG_R0), rr("address", u32, REG_R1), rr("size", u32, REG_R2)});
  add(0x5F, "svcFlushProcessDataCache", resT,
      {rr("process", handleT, REG_R0), rr("address", u32, REG_R1), rr("size", u32, REG_R2)});
  add(0x60, "svcDebugActiveProcess", outHandle, {rp("process_id", u64, REG_R2, REG_R3)});
  add(0x61, "svcBreakDebugProcess", resT, {rr("debug", handleT, REG_R0)});
  add(0x62, "svcTerminateDebugProcess", resT, {rr("debug", handleT, REG_R0)});
  add(0x63, "svcGetDebugEvent", resT, {rr("event_out", pvoid, REG_R0), rr("debug", handleT, REG_R1)});
  add(0x64, "svcContinueDebugEvent", resT,
      {rr("debug", handleT, REG_R0), rr("flags", u32, REG_R1), rr("tid_list", pu64, REG_R2), rr("num_tids", u32, REG_R3)});
  add(0x65, "svcGetProcessList", outI32, {rr("pids_out", pu64, REG_R1), rr("max_pids", u32, REG_R2)});
  add(0x66, "svcGetThreadList", outI32,
      {rr("tids_out", pu64, REG_R1), rr("max_tids", u32, REG_R2), rr("debug", handleT, REG_R3)});
  add(0x67, "svcGetDebugThreadContext", resT,
      {rr("ctx", pvoid, REG_R0), rr("debug", handleT, REG_R1), rp("thread_id", u64, REG_R2, REG_R3),
       rr("flags", u32, REG_R4)});
  add(0x68, "svcSetDebugThreadContext", resT,
      {rr("debug", handleT, REG_R0), rp("thread_id", u64, REG_R2, REG_R3), rr("ctx", pcvoid, REG_R1),
       rr("flags", u32, REG_R4)});
  add(0x69, "svcQueryDebugProcessMemory", outU32,
      {rr("meminfo", pvoid, REG_R0), rr("debug", handleT, REG_R2), rr("addr", u32, REG_R3)});
  add(0x6A, "svcReadDebugProcessMemory", resT,
      {rr("buffer", pvoid, REG_R0), rr("debug", handleT, REG_R1), rr("addr", u32, REG_R2), rr("size", u32, REG_R3)});
  add(0x6B, "svcWriteDebugProcessMemory", resT,
      {rr("debug", handleT, REG_R0), rr("buffer", pcvoid, REG_R1), rr("addr", u32, REG_R2), rr("size", u32, REG_R3)});
  add(0x6C, "svcSetHardwareBreakPoint", resT, {rr("which", u32, REG_R0), rr("flags", u32, REG_R1), rr("value", u32, REG_R2)});
  add(0x6D, "svcGetDebugThreadParam", outDebugParam,
      {rr("debug", handleT, REG_R2), rp("thread_id", u64, REG_R3, REG_R4), rr("param", u32, REG_R0)});
  add(0x6F, "svcGetSystemInfo", outU64,
      {rr("id0", u32, REG_R1), rr("handle", handleT, REG_R2), rp("id1", u64, REG_R0, REG_R3)});
  add(0x70, "svcCreatePort", outHandlePair,
      {rr("max_sessions", i32, REG_R2), rr("is_light", b, REG_R3), rr("name", pcchar, REG_R0)});
  add(0x71, "svcManageNamedPort", outHandle, {rr("name", pcchar, REG_R1), rr("max_sessions", i32, REG_R2)});
  add(0x72, "svcConnectToPort", outHandle, {rr("port", handleT, REG_R1)});
  add(0x73, "svcSetProcessMemoryPermission", resT,
      {rr("proc", handleT, REG_R0), rr("addr", u32, REG_R1), rr("size", u32, REG_R2), rr("perm", u32, REG_R3)});
  add(0x74, "svcMapProcessMemory", resT,
      {rr("dst", pvoid, REG_R0), rr("proc", handleT, REG_R1), rr("src", u32, REG_R2), rr("size", u32, REG_R3)});
  add(0x75, "svcUnmapProcessMemory", resT,
      {rr("dst", pvoid, REG_R0), rr("proc", handleT, REG_R1), rr("src", u32, REG_R2), rr("size", u32, REG_R3)});
  add(0x76, "svcQueryProcessMemory", outU32,
      {rr("meminfo", pvoid, REG_R0), rr("proc", handleT, REG_R2), rr("addr", u32, REG_R3)});
  add(0x77, "svcMapProcessCodeMemory", resT,
      {rr("proc", handleT, REG_R0), rr("dst", u32, REG_R1), rr("src", u32, REG_R2), rr("size", u32, REG_R3)});
  add(0x78, "svcUnmapProcessCodeMemory", resT,
      {rr("proc", handleT, REG_R0), rr("dst", u32, REG_R1), rr("src", u32, REG_R2), rr("size", u32, REG_R3)});
  add(0x79, "svcCreateProcess", outHandle,
      {rr("proc_info", pcvoid, REG_R1), rr("caps", pcu32, REG_R2), rr("cap_num", u32, REG_R3)});
  add(0x7A, "svcStartProcess", resT,
      {rr("proc", handleT, REG_R0), rr("main_prio", i32, REG_R1), rr("default_cpu", i32, REG_R2),
       rr("stack_size", u32, REG_R3)});
  add(0x7B, "svcTerminateProcess", resT, {rr("proc", handleT, REG_R0)});
  add(0x7C, "svcGetProcessInfo", outI64, {rr("proc", handleT, REG_R1), rr("which", u32, REG_R2)});
  add(0x7D, "svcCreateResourceLimit", outHandle, {});
  add(0x7E, "svcSetResourceLimitLimitValue", resT,
      {rr("reslimit", handleT, REG_R0), rr("which", u32, REG_R1), rp("value", u64, REG_R2, REG_R3)});
  add(0x7F, "svcCallSecureMonitor", outSecmon,
      {rr("r0", u32, REG_R0), rr("r1", u32, REG_R1), rr("r2", u32, REG_R2), rr("r3", u32, REG_R3),
       rr("r4", u32, REG_R4), rr("r5", u32, REG_R5), rr("r6", u32, REG_R6), rr("r7", u32, REG_R7)});
  add(0x90, "svcMapInsecurePhysicalMemory", resT, {rr("address", pvoid, REG_R0), rr("size", u32, REG_R1)});
  add(0x91, "svcUnmapInsecurePhysicalMemory", resT, {rr("address", pvoid, REG_R0), rr("size", u32, REG_R1)});

  tl->Finalize();
  tl->Register();
}

} // namespace

void register_nx_platforms(Ref<Architecture> arm64, Ref<Architecture> arm32, Ref<Architecture> thumb32) {
  // Switch AArch64 (native AAPCS64 with callee-saved v8..v15 and HFA/HVA layout)
  auto arm64Cc = arm64->GetCallingConventionByName("aapcs64");
  if (!arm64Cc) arm64Cc = arm64->GetDefaultCallingConvention();
  auto arm64Svc = arm64->GetCallingConventionByName("nx-svc64");
  Ref<Platform> nx64 = new Nx64Platform(arm64, "nx-aarch64");
  if (arm64Cc) {
    nx64->RegisterDefaultCallingConvention(arm64Cc);
    nx64->RegisterCdeclCallingConvention(arm64Cc);
  }
  nx64->RegisterCallingConvention(arm64Svc);
  nx64->SetSystemCallConvention(arm64Svc);
  Platform::Register("nx", nx64);
  register_nx64_syscalls(arm64, nx64);

  // Switch AArch32 (hard-float ARMv8 AArch32 + Thumb-2 with full-width q4..q7 & r9 callee-saved)
  auto arm32Cc = arm32->GetCallingConventionByName("aapcs-vfp");
  if (!arm32Cc) arm32Cc = arm32->GetDefaultCallingConvention();
  auto thumb32Cc = thumb32->GetCallingConventionByName("aapcs-vfp");
  if (!thumb32Cc) thumb32Cc = thumb32->GetDefaultCallingConvention();
  auto arm32Svc = arm32->GetCallingConventionByName("nx-svc32");
  auto thumb32Svc = thumb32->GetCallingConventionByName("nx-svc32");

  Ref<Platform> nx32 = new Nx32Platform(arm32, "nx-aarch32");
  if (arm32Cc) {
    nx32->RegisterDefaultCallingConvention(arm32Cc);
    nx32->RegisterCdeclCallingConvention(arm32Cc);
  }
  nx32->RegisterCallingConvention(arm32Svc);
  nx32->SetSystemCallConvention(arm32Svc);
  Platform::Register("nx", nx32);

  Ref<Platform> nx32Thumb = new Nx32Platform(thumb32, "nx-aarch32-thumb");
  if (thumb32Cc) {
    nx32Thumb->RegisterDefaultCallingConvention(thumb32Cc);
    nx32Thumb->RegisterCdeclCallingConvention(thumb32Cc);
  }
  nx32Thumb->RegisterCallingConvention(thumb32Svc);
  nx32Thumb->SetSystemCallConvention(thumb32Svc);
  Platform::Register("nx", nx32Thumb);

  nx32->AddRelatedPlatform(thumb32, nx32Thumb);
  nx32Thumb->AddRelatedPlatform(arm32, nx32);

  register_nx32_syscalls(arm32, nx32);
  register_nx32_syscalls(thumb32, nx32Thumb);
}

} // namespace armgame::platform

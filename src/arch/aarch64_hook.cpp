#include "arch/aarch64_hook.hpp"

#include "arch/cp15_intrinsics.hpp"

namespace armgame {

using namespace BinaryNinja;

Aarch64TlsHook::Aarch64TlsHook(Architecture* base) : ArchitectureHook(base) {}

std::vector<uint32_t> Aarch64TlsHook::GetAllIntrinsics() {
  auto v = ArchitectureHook::GetAllIntrinsics();
  v.push_back(cp15::INTRIN_NX_GET_TLS);
  return v;
}

std::string Aarch64TlsHook::GetIntrinsicName(uint32_t intrinsic) {
  if (intrinsic == cp15::INTRIN_NX_GET_TLS) return "__nx_get_tls";
  return ArchitectureHook::GetIntrinsicName(intrinsic);
}

std::vector<NameAndType> Aarch64TlsHook::GetIntrinsicInputs(uint32_t intrinsic) {
  if (intrinsic == cp15::INTRIN_NX_GET_TLS) return {};
  return ArchitectureHook::GetIntrinsicInputs(intrinsic);
}

std::vector<Confidence<Ref<Type>>> Aarch64TlsHook::GetIntrinsicOutputs(uint32_t intrinsic) {
  if (intrinsic == cp15::INTRIN_NX_GET_TLS) {
    auto ntr = new NamedTypeReference(StructNamedTypeClass, "nx.NxThreadLocalRegion",
                                      QualifiedName("NxThreadLocalRegion"));
    return {Type::PointerType(8, Type::NamedType(ntr))};
  }
  return ArchitectureHook::GetIntrinsicOutputs(intrinsic);
}

} // namespace armgame

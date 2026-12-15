#pragma once

#include <cstdint>

namespace armgame {

enum class IsaProfile : uint8_t {
  Armv4T,
  Armv5TE,
  Armv6KVfpv2,
};

constexpr const char* arm_arch_name(IsaProfile profile) {
  switch (profile) {
    case IsaProfile::Armv4T: return "arm-v4t";
    case IsaProfile::Armv5TE: return "arm-v5te";
    case IsaProfile::Armv6KVfpv2: return "arm-v6k-vfpv2";
  }
  return "arm-v4t";
}

constexpr const char* thumb_arch_name(IsaProfile profile) {
  switch (profile) {
    case IsaProfile::Armv4T: return "thumb-v4t";
    case IsaProfile::Armv5TE: return "thumb-v5te";
    case IsaProfile::Armv6KVfpv2: return "thumb-v6k-vfpv2";
  }
  return "thumb-v4t";
}

constexpr bool has_vfpv2(IsaProfile profile) {
  return profile == IsaProfile::Armv6KVfpv2;
}

constexpr bool has_v5_interworking_loads(IsaProfile profile) {
  return profile != IsaProfile::Armv4T;
}

} // namespace armgame

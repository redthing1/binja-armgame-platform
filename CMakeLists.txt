cmake_minimum_required(VERSION 3.20)
project(binja_armgame_platform VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")

option(ARMGAME_SANITIZE "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(ARMGAME_WERROR "Treat compiler warnings as errors" OFF)

find_path(BN_API_PATH NAMES binaryninjaapi.h HINTS "$ENV{BN_API_PATH}" REQUIRED)
set(HEADLESS ON CACHE BOOL "Build without Binary Ninja UI support")
add_subdirectory("${BN_API_PATH}" "${CMAKE_BINARY_DIR}/api" EXCLUDE_FROM_ALL)
get_target_property(_bn_api_incs binaryninjaapi INTERFACE_INCLUDE_DIRECTORIES)
if(_bn_api_incs)
  set_target_properties(binaryninjaapi PROPERTIES INTERFACE_SYSTEM_INCLUDE_DIRECTORIES "${_bn_api_incs}")
endif()

set(ARMV7_DIR "${BN_API_PATH}/arch/armv7")
add_library(armv7_upstream STATIC
  "${ARMV7_DIR}/armv7_disasm/armv7.c"
  "${ARMV7_DIR}/il.cpp"
  "${ARMV7_DIR}/thumb2_disasm/disassembler.cpp"
  "${ARMV7_DIR}/thumb2_disasm/spec.cpp"
  "${ARMV7_DIR}/thumb2_disasm/il_thumb2.cpp"
)
target_include_directories(armv7_upstream SYSTEM PUBLIC
  "${ARMV7_DIR}"
  "${ARMV7_DIR}/armv7_disasm"
  "${ARMV7_DIR}/thumb2_disasm"
)
target_link_libraries(armv7_upstream PUBLIC binaryninjaapi)
set_target_properties(armv7_upstream PROPERTIES
  POSITION_INDEPENDENT_CODE ON
  C_VISIBILITY_PRESET hidden
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON
)
if(MSVC)
  target_compile_options(armv7_upstream PRIVATE /W0)
else()
  target_compile_options(armv7_upstream PRIVATE -w)
endif()

add_library(armgame_backend STATIC
  src/arch/isa_filter.cpp
  src/arch/vfpv2.cpp
  src/arch/cp15_intrinsics.cpp
  src/arch/arm32_arch.cpp
  src/arch/thumb1_arch.cpp
  src/arch/aarch64_hook.cpp
  src/arch/armv7_hook.cpp
  src/abi/aapcs_common.cpp
  src/abi/aapcs_eabi.cpp
  src/abi/aapcs_vfp.cpp
  src/abi/aapcs64.cpp
  src/abi/syscall_cc.cpp
  src/platform/clang_target.cpp
  src/platform/types.cpp
  src/platform/gba.cpp
  src/platform/nds.cpp
  src/platform/ctr.cpp
  src/platform/nx.cpp
  src/analysis/metadata.cpp
  src/analysis/switch_helpers.cpp
  src/analysis/veneers.cpp
  src/analysis/lifted_rewrites.cpp
  src/analysis/svc_wrappers.cpp
  src/analysis/ipc_annotate.cpp
  src/analysis/gba_discover.cpp
  src/analysis/nds_discover.cpp
  src/analysis/arm_switch_workflow.cpp
  src/data/ctr_services.cpp
  src/data/mmio_db.cpp
  src/loader/common.cpp
  src/loader/decompress.cpp
  src/loader/gba_format.cpp
  src/loader/gba_view.cpp
  src/loader/nds_format.cpp
  src/loader/nds_view.cpp
  src/loader/ctr_format.cpp
  src/loader/ctr_view.cpp
  src/loader/nx_format.cpp
  src/loader/nx_view.cpp
  src/render/hlil_type_match.cpp
  src/render/ctr_renderers.cpp
  src/render/nx_renderers.cpp
  src/render/gba_nds_renderers.cpp
)
target_include_directories(armgame_backend PUBLIC src)
target_link_libraries(armgame_backend PUBLIC armv7_upstream binaryninjaapi)
set_target_properties(armgame_backend PROPERTIES
  POSITION_INDEPENDENT_CODE ON
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON
)
if(MSVC)
  target_compile_options(armgame_backend PRIVATE /W4 $<$<BOOL:${ARMGAME_WERROR}>:/WX>)
else()
  target_compile_options(armgame_backend PRIVATE -Wall -Wextra $<$<BOOL:${ARMGAME_WERROR}>:-Werror>)
endif()

if(ARMGAME_SANITIZE)
  if(MSVC)
    target_compile_options(armgame_backend PUBLIC /fsanitize=address)
    foreach(_asan_dep IN ITEMS armv7_upstream binaryninjaapi binaryninjabase fmt)
      if(TARGET "${_asan_dep}")
        target_compile_options("${_asan_dep}" PRIVATE /fsanitize=address)
      endif()
    endforeach()
  else()
    target_compile_options(armgame_backend PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(armgame_backend PUBLIC -fsanitize=address,undefined)
    foreach(_asan_dep IN ITEMS armv7_upstream binaryninjaapi binaryninjabase fmt)
      if(TARGET "${_asan_dep}")
        target_compile_options("${_asan_dep}" PRIVATE -fsanitize=address -fno-omit-frame-pointer)
      endif()
    endforeach()
  endif()
endif()

add_library(binja_armgame_platform SHARED src/plugin.cpp)
target_link_libraries(binja_armgame_platform PRIVATE armgame_backend)
if(MSVC)
  target_compile_options(binja_armgame_platform PRIVATE /W4 $<$<BOOL:${ARMGAME_WERROR}>:/WX>)
else()
  target_compile_options(binja_armgame_platform PRIVATE -Wall -Wextra $<$<BOOL:${ARMGAME_WERROR}>:-Werror>)
endif()
set_target_properties(binja_armgame_platform PROPERTIES
  PREFIX ""
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON
)
bn_install_plugin(binja_armgame_platform)

include(CTest)
if(BUILD_TESTING)
  add_executable(armgame_platform_test
    test/test_main.cpp
    test/test_arch_isa.cpp
    test/test_vfpv2.cpp
    test/test_cp15.cpp
    test/test_abi.cpp
    test/test_syscalls.cpp
    test/test_switches_veneers.cpp
    test/test_horizon.cpp
    test/test_gba_discover.cpp
    test/test_renderers.cpp
    test/test_persistence.cpp
    test/test_gba_loader.cpp
    test/test_nds_loader.cpp
    test/test_ctr_loader.cpp
    test/test_nx_loader.cpp
    src/plugin.cpp
  )
  target_include_directories(armgame_platform_test PRIVATE test)
  target_link_libraries(armgame_platform_test PRIVATE armgame_backend)
  if(MSVC)
    target_compile_options(armgame_platform_test PRIVATE /W4 $<$<BOOL:${ARMGAME_WERROR}>:/WX>)
  else()
    target_compile_options(armgame_platform_test PRIVATE -Wall -Wextra $<$<BOOL:${ARMGAME_WERROR}>:-Werror>)
  endif()
  set_target_properties(armgame_platform_test PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/test"
  )
  get_filename_component(bn_runtime_dir "${CORE_LIBRARY}" DIRECTORY)
  add_test(NAME armgame_platform COMMAND armgame_platform_test "${bn_runtime_dir}/plugins")
endif()

find_program(CLANG_FORMAT NAMES clang-format clang-format-23 clang-format-22 clang-format-21)
if(CLANG_FORMAT)
  file(GLOB_RECURSE format_sources CONFIGURE_DEPENDS src/*.cpp src/*.hpp test/*.cpp test/*.hpp)
  add_custom_target(binja_armgame_platform-format
    COMMAND "${CLANG_FORMAT}" -i ${format_sources}
    VERBATIM
  )
endif()

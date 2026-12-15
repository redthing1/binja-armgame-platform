# ARM Game Platform for Binary Ninja

Native ARM architecture, ABI, OS platform, and analysis support for GBA, Nintendo DS, Nintendo 3DS, and Nintendo Switch. Container parsing and executable loading live in [binja_gameroms_plugin](https://github.com/redthing1/binja_gameroms_plugin).

| Target | Architectures | Platforms | Highlights |
| --- | --- | --- | --- |
| GBA | `arm-v4t`, `thumb-v4t` | `gba-arm`, `gba-thumb` | ARMv4T/Thumb-1 gating, non-interworking `ldr pc`/`pop {pc}`, base AAPCS (`r9` preserved), BIOS SWIs (`0x00..0x2A`), ARM `SWI >> 16`, `_call_via_rN`, veneers, Thumb-1 switch helpers, IRQ & pointer-table discovery. |
| NDS | `arm-v5te`, `thumb-v5te`, `arm-v4t`, `thumb-v4t` | `nds-arm9`, `nds-arm9-thumb`, `nds-arm7`, `nds-arm7-thumb` | Separate ARM9/ARM7 BIOS SWI tables, ARM946E-S CP15 intrinsics, base AAPCS, Thumb-1 switch helpers, veneers. |
| 3DS (CTR) | `arm-v6k-vfpv2`, `thumb-v6k-vfpv2` | `ctr-arm11`, `ctr-arm11-thumb` | Full ARM VFPv2 disassembler and split-`S` lifter, hard-float `aapcs-vfp` (CPRC backfilling, HFAs), Horizon CTR SVCs (`0x01..0x7D`), `__ctr_get_tls`, SVC wrapper recognition, IPC tagging, `CTR_IPC_CMD` & `CTR_RESULT` constant renderers. |
| Switch (NX) | `aarch64`, `armv7`, `thumb2` | `nx-aarch64`, `nx-aarch32`, `nx-aarch32-thumb` | Additive TLS hooks, ARMv7 VFP/syscall fixes, Horizon NX SVCs (`0x01..0x91`), `__nx_get_tls`/`__nx32_get_tls`, SVC wrapper recognition, CMIF IPC tagging, `NX_RESULT` & `NX_HIPC_HDR` constant renderers. |

Architecture implementations live in [src/arch](src/arch), calling conventions in [src/abi](src/abi), platforms and syscall tables in [src/platform](src/platform), workflows in [src/analysis](src/analysis), and HLIL constant renderers in [src/render](src/render), with integration tests in [test](test).

## Build and install

Requires CMake 3.20+, Ninja, a C++20 compiler, and a Binary Ninja installation with its matching `binaryninja-api` checkout (tested with Binary Ninja 6.0.10905):

```sh
git clone https://github.com/Vector35/binaryninja-api.git ../binaryninja-api
git -C ../binaryninja-api checkout 775c3b5eed8598217b20e1087afe7aa092a9b4b1
git -C ../binaryninja-api submodule update --init vendor/fmt

cmake -G Ninja -B build-release -DCMAKE_BUILD_TYPE=Release \
  -DBN_API_PATH=../binaryninja-api -DBN_INSTALL_DIR=/path/to/binaryninja
cmake --build build-release --parallel
ctest --test-dir build-release --output-on-failure
cmake --install build-release
```

The plugin builds into `build-release/lib`. Set `BN_USER_PLUGINS_DIR` at configure time to choose an installation directory, or pass `-DARMGAME_SANITIZE=ON` for an AddressSanitizer + UndefinedBehaviorSanitizer test build. The stock `arch_armv7` and `arch_arm64` plugins are required.

## Loader integration

Loaders only need to select one of the registered platforms. Optional loader-supplied facts and edit invalidation semantics are documented in [doc/loader-api.md](doc/loader-api.md).

## References

- [binaryninja-api](https://github.com/Vector35/binaryninja-api)
- [GBATEK](https://problemkaputt.de/gbatek.htm)
- [3DBrew](https://www.3dbrew.org/) and [devkitPro/libctru](https://github.com/devkitPro/libctru)
- [SwitchBrew](https://switchbrew.org/) and [switchbrew/libnx](https://github.com/switchbrew/libnx)

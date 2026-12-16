# ARM Game Platform for Binary Ninja

Native ARM architectures, ABIs, OS platforms, and analysis workflows for GBA, Nintendo DS, Nintendo 3DS, and Nintendo Switch. Container loading and annotations live in [binja_gameroms_plugin](https://github.com/redthing1/binja_gameroms_plugin).

| Console | Platforms | Support |
| --- | --- | --- |
| GBA | `gba-arm`, `gba-thumb` | ARMv4T/Thumb-1, base AAPCS, BIOS SWIs, veneers, Thumb-1 switch recovery, IRQ and pointer-table discovery. |
| NDS | `nds-arm9`, `nds-arm7` (`-thumb`) | ARMv5TE/ARMv4T, ARM946E-S CP15 intrinsics, base AAPCS, separate ARM9/ARM7 BIOS SWIs, veneers and switches. |
| 3DS | `ctr-arm11` (`-thumb`) | ARMv6K + VFPv2, hard-float AAPCS-VFP, Horizon CTR SVCs, TLS/IPC analysis, `CTR_IPC_CMD` and `CTR_RESULT` rendering. |
| Switch | `nx-aarch64`, `nx-aarch32` (`-thumb`) | Stock AArch64/ARMv7 hooks, Horizon NX SVCs, local PLT veneers, TLS/CMIF IPC analysis, `NX_RESULT` and `NX_HIPC_HDR` rendering. |

Architectures live in [src/arch](src/arch), calling conventions in [src/abi](src/abi), platforms in [src/platform](src/platform), workflows in [src/analysis](src/analysis), and HLIL constant renderers in [src/render](src/render), with headless tests in [test](test).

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

Set `BN_USER_PLUGINS_DIR` at configure time to choose an install directory, or `-DARMGAME_SANITIZE=ON` for ASan/UBSan test builds. The stock `arch_armv7` and `arch_arm64` plugins are required.

## Loader integration

Loaders only need to select one of the registered platforms. Optional loader metadata (`armgame.context`) is documented in [doc/loader-api.md](doc/loader-api.md).

## References

- [binaryninja-api](https://github.com/Vector35/binaryninja-api)
- [GBATEK](https://problemkaputt.de/gbatek.htm)
- [3DBrew](https://www.3dbrew.org/) and [devkitPro/libctru](https://github.com/devkitPro/libctru)
- [SwitchBrew](https://switchbrew.org/) and [switchbrew/libnx](https://github.com/switchbrew/libnx)

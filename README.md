# ARM Game Platform for Binary Ninja

Native loaders, ARM architectures, ABIs, OS platforms, analysis workflows, and constant renderers for GBA, Nintendo DS/DSi, Nintendo 3DS, and Nintendo Switch. Container prep scripts live in [binja_gameroms_plugin](https://github.com/redthing1/binja_gameroms_plugin).

| Console | Platforms | Loaders | Highlights |
| --- | --- | --- | --- |
| GBA | `gba-arm`, `gba-thumb` | `GBA` (`.gba`, `.mb`) | ARMv4T/Thumb-1, base AAPCS, BIOS SWIs, veneers, switches, IRQ/DMA/pointer-table discovery, MMIO & VRAM/IWRAM/EWRAM mapping. |
| NDS / DSi | `nds-arm9`, `nds-arm7` (`-thumb`) | `NDS ARM9`, `NDS ARM7` (`.nds`) | ARMv5TE/ARMv4T, ARM946E-S CP15 intrinsics, separate ARM9/ARM7 BIOS SWIs, BLZ-8, autoloads, DSi `arm9i`/`arm7i` + `MBK` NWRAM, overlays, IRQ/ctor discovery. |
| 3DS | `ctr-arm11` (`-thumb`) | `3DS CXIEXE`, `3DS CRO0`, `3DSX` | ARMv6K + VFPv2, hard-float AAPCS-VFP, Horizon CTR SVCs, ARMCC PIC veneers, TLS/IPC service decode, `CTR_IPC_CMD` & `CTR_RESULT` rendering, multi-module CXI+CRS+CRO bundles. |
| Switch | `nx-aarch64`, `nx-aarch32` (`-thumb`) | `Switch NSO0`, `Switch NRO0`, `Switch KIP1`, `Switch NXEXE` | Stock AArch64/ARMv7 hooks, `aapcs64`/`aapcs-vfp`, Horizon NX SVCs, multi-NSO `rtld` cross-module linking, DWARF `.eh_frame`/`.ARM.exidx` discovery, CMIF/Domain/TIPC IPC tagging, `NX_RESULT` & `NX_HIPC_HDR` rendering. |

Architectures live in [src/arch](src/arch), calling conventions in [src/abi](src/abi), platforms in [src/platform](src/platform), native loaders in [src/loader](src/loader), hardware/service tables in [src/data](src/data), workflows in [src/analysis](src/analysis), and HLIL constant renderers in [src/render](src/render), with headless tests in [test](test).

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

## Container prep and loader metadata

Direct binaries (`.gba`, `.mb`, `.nds`, `.cro`/`.crs`, `.3dsx`, `NSO0`, `NRO0`, `KIP1`) open directly. For encrypted 3DS containers (`.cia`/`.3ds`/`.cxi`) or multi-NSO Switch ExeFS bundles, use `tools/ctr_prep.py` or `tools/nx_prep.py` from [binja_gameroms_plugin](https://github.com/redthing1/binja_gameroms_plugin).

External loaders targeting the registered platforms can supply optional `armgame.context` metadata; see [doc/loader-api.md](doc/loader-api.md).

## References

- [binaryninja-api](https://github.com/Vector35/binaryninja-api)
- [GBATEK](https://problemkaputt.de/gbatek.htm)
- [3DBrew](https://www.3dbrew.org/) and [devkitPro/libctru](https://github.com/devkitPro/libctru)
- [SwitchBrew](https://switchbrew.org/) and [switchbrew/libnx](https://github.com/switchbrew/libnx)

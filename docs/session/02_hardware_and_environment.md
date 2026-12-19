# Hardware & Environment Inventory (`spinoza`)

Captured at session start (`unix=1797716504`, `2026-12-19T15:41:44-06:00`).

## Host System
- **Hostname:** `spinoza`
- **OS:** Ubuntu 22.04.5 LTS (`Linux 6.8.0-149-generic x86_64`)
- **CPU:** 16 logical cores (`AVX2`, `FMA`)
- **Memory:** 61 GiB RAM (53 GiB available), 2× 1 GiB Hugepages + 2048× 2 MiB Hugepages
- **Compilers:** `/usr/bin/clang++-17` (with LLVM `libc++`, required for `tt-metal v0.55.0` ABI), `/usr/bin/g++`, `rustc`/`cargo`
- **Active Network Interfaces:** `lo`, `enp12s0f1` (`UP`), `enp12s0f0`, `enp15s0`, `wlp14s0`

## Dual Tenstorrent Grayskull Accelerators

Verified live via `tt-smi -ls` and `fuser /dev/tenstorrent/0 /dev/tenstorrent/1` (`DEVICES_FREE`):

| Property | Device 0 (`/dev/tenstorrent/0`) | Device 1 (`/dev/tenstorrent/1`) |
|---|---|---|
| **ASIC / Board** | Grayskull **e150** | Grayskull **e75** |
| **PCI Bus ID** | `0000:01:00.0` (`1e52:faca` / `0003`) | `0000:10:00.0` (`1e52:faca` / `0007`) |
| **PCIe Link** | Gen4 ×16 | Gen3 ×4 (chipset) |
| **Tensix Worker Grid** | `12×9` (**108** cores; 540 RISC-V) | `11×8` (**88** cores; 440 RISC-V) |
| **On-Chip L1 SRAM** | `108 MiB` (`~850 KiB`/core usable) | `88 MiB` (`~850 KiB`/core usable) |
| **Off-Chip LPDDR4** | `8 GiB` @ `3700 MHz` (`102.4 GB/s`) | `8 GiB` @ `3200 MHz` (`~85 GB/s`) |
| **AICLK Fmax / TDP** | `1202 MHz` / `170 W` | `1000 MHz` / `56 W` |
| **Firmware / Driver** | `fw_pack-80.17.0.0`, `tt-kmd 1.33` | `fw_pack-80.17.0.0`, `tt-kmd 1.33` |

## Safety & Concurrency Guardrails
1. **Single-Process UMD Lock:** Every hardware execution acquires an exclusive `flock()` on `/tmp/grayskull_tt_metal_umd.lock` to prevent UMD spinlock deadlocks from concurrent `/dev/tenstorrent/*` opens.
2. **Tile Geometry Alignment:** All tensor dimensions used in `TILE` layout are strict multiples of `32` (`TILE_SZ = 32`), and DRAM-sharded matrices are aligned to `512` (`8 DRAM banks × 32`, `16 L1 cores × 32`).
3. **Lock-Free Telemetry:** Power, temperature, AICLK, and PCIe AER counters are read directly from `/sys/class/tenstorrent/tenstorrent!{0,1}` and `/sys/bus/pci/devices/*` with zero `tt-smi` contention.
4. **Clean Device Lifecycle:** Every intermediate `ttnn::Tensor` is explicitly deallocated and `ttnn::close_device()` is guaranteed via RAII on exit.

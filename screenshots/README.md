# `tt-neuro-tui` Live Dual-Grayskull Ratatui Screenshots

All six vector SVG terminal screenshots below were captured directly from our Rust **Ratatui (`v0.30.2`)** `TestBackend` while executing live 5-expert neuromorphic inference on physical **Dual-Card Tenstorrent Grayskull** silicon (`Device 0: e150 108c @ 1202 MHz` + `Device 1: e75 88c @ 1000 MHz` = `196` Tensix cores) with live **Intel X540-T2 10GbE** hardware NIC telemetry via `bin/tt-neuro-tui-tt --tt --export-svg screenshots`.

| View | Theme | Screenshot |
|---|---|---|
| **1: Overview** | `Tenstorrent` | [01-overview-tenstorrent.svg](01-overview-tenstorrent.svg) |
| **2: Alerts & Forensics** | `Cyberpunk` | [02-alerts-forensics-cyberpunk.svg](02-alerts-forensics-cyberpunk.svg) |
| **3: Neuromorphic Experts** | `Dracula` | [03-experts-dracula.svg](03-experts-dracula.svg) |
| **4: Grayskull Silicon** | `Phosphor` | [04-grayskull-silicon-phosphor.svg](04-grayskull-silicon-phosphor.svg) |
| **5: NIC Telemetry & PCIe Inspector** | `Tenstorrent` | [05-nic-telemetry-tenstorrent.svg](05-nic-telemetry-tenstorrent.svg) |
| **6: Live Audit & Controls** | `Nord` | [06-audit-controls-nord.svg](06-audit-controls-nord.svg) |

## Regenerate Locally

```sh
# Portable CPU AVX2 mode
./bin/tt-neuro-tui --export-svg screenshots

# Live Dual-Card Tenstorrent Grayskull silicon mode
export TT_METAL_HOME="/path/to/tt-metal" ARCH_NAME="grayskull"
./bin/tt-neuro-tui-tt --tt --export-svg screenshots
```

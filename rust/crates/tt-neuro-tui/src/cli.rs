use clap::Parser;

#[derive(Debug, Clone, Parser)]
#[command(
    name = "tt-neuro-tui",
    version = "1.3.0",
    about = "Real-time Ratatui TUI for the tt-neuro-netsec Tenstorrent Grayskull neuromorphic security ensemble"
)]
pub struct Cli {
    /// Input .pcap file to replay into the 5-expert neuromorphic ensemble
    #[arg(long)]
    pub pcap: Option<String>,

    /// Live Linux network interface for zero-copy TPACKET_V3 capture (e.g. enp12s0f0, enp12s0f1)
    #[arg(long)]
    pub iface: Option<String>,

    /// Multi-queue PACKET_FANOUT_HASH worker count for --iface capture (1..16)
    #[arg(long, default_value_t = 2)]
    pub fanout: u32,

    /// Path to .ttneuro trained model weights (auto-trains baseline if absent)
    #[arg(long, default_value = "models/default.ttneuro")]
    pub model: String,

    /// Path to bare-metal RISC-V Tensix kernel directory
    #[arg(long, default_value = "kernels")]
    pub kernels: String,

    /// Enable physical Tenstorrent Grayskull silicon execution (Dual 196-Core when built with tt-metal)
    #[arg(long, default_value_t = false)]
    pub tt: bool,

    /// Select card(s) to scan with: auto | both | 0 | e150 | 1 | e75 | cpu (implies --tt for card modes)
    #[arg(long, default_value = "auto")]
    pub cards: String,

    /// Primary Tenstorrent PCI device ID (0 = e150, 1 = e75)
    #[arg(long, default_value_t = 0)]
    pub device: i32,

    /// Disable Dual-Card sharding (use single card only when --tt is set)
    #[arg(long, default_value_t = false)]
    pub single_card: bool,

    /// Live refresh interval in milliseconds
    #[arg(long, default_value_t = 450)]
    pub interval_ms: u64,

    /// Initial color theme: tenstorrent | cyberpunk | phosphor | dracula | nord
    #[arg(long, default_value = "tenstorrent")]
    pub theme: String,

    /// Initial tab index (1..6): 1=Overview, 2=Alerts, 3=Experts, 4=Silicon, 5=NICs, 6=Audit/Help
    #[arg(long, default_value_t = 1)]
    pub tab: u8,

    /// Disable automatic cyber-attack simulation ticks (benign-only baseline unless [x] is pressed)
    #[arg(long, default_value_t = false)]
    pub no_sim_attacks: bool,

    /// Start simulator completely idle (no synthetic traffic generated until [x]/[b]/[s] is pressed)
    #[arg(long, default_value_t = false)]
    pub sim_idle: bool,

    /// Export JSONL alerts path (when pressing 'e' in TUI)
    #[arg(long, default_value = "tt_neuro_alerts.jsonl")]
    pub export_jsonl: String,

    /// Headless render verification across multiple terminal sizes (80x24, 120x36, 160x45) and exit
    #[arg(long, default_value_t = false)]
    pub check_render: bool,

    /// Headless SVG screenshot export directory (renders all 5 tabs via Ratatui TestBackend and exits)
    #[arg(long)]
    pub export_svg: Option<String>,
}

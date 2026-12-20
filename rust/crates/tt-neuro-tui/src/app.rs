//! Reactive application state & live neuromorphic telemetry engine for `tt-neuro-tui`.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::Write;
use std::time::Instant;

use anyhow::Result;

use crate::cli::Cli;
use crate::ffi::{CardScanMode, CardTelemetry, NeuroEngine, NicTelemetry, SketchStats, Verdict};
use crate::theme::{Theme, ThemeKind};

pub const HISTORY_LEN: usize = 80;
pub const MAX_VERDICTS_LOG: usize = 500;
pub const SPEED_STEPS_MS: [u64; 10] = [50, 100, 150, 250, 450, 750, 1000, 1500, 2000, 3000];

pub const ATTACK_SHORT_NAMES: [&str; 10] = [
    "SYN_FLD", "SCAN", "DNS_TUN", "C2_BCN", "SLWLRS",
    "EXFIL", "UDP_AMP", "ICMP_CV", "BRUTE", "MIMIC",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimMode {
    All,
    BenignOnly,
    Idle,
}

impl SimMode {
    pub fn next(self) -> Self {
        match self {
            Self::All => Self::BenignOnly,
            Self::BenignOnly => Self::Idle,
            Self::Idle => Self::All,
        }
    }

    pub fn footer_tag(self) -> &'static str {
        match self {
            Self::All => " Sim:All  ",
            Self::BenignOnly => " Sim:Benign  ",
            Self::Idle => " Sim:Idle  ",
        }
    }

    pub fn desc(self) -> &'static str {
        match self {
            Self::All => "ALL (Benign + 10-Class Attack Waves)",
            Self::BenignOnly => "BENIGN ONLY (No Simulated Attacks)",
            Self::Idle => "IDLE (Zero Synthetic Traffic; manual [x]/[b] only)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Overview = 0,
    Alerts = 1,
    Experts = 2,
    Silicon = 3,
    Nics = 4,
    AuditHelp = 5,
}

impl ActiveTab {
    pub const ALL: [Self; 6] = [
        Self::Overview,
        Self::Alerts,
        Self::Experts,
        Self::Silicon,
        Self::Nics,
        Self::AuditHelp,
    ];

    pub fn from_1based(n: u8) -> Self {
        match n {
            2 => Self::Alerts,
            3 => Self::Experts,
            4 => Self::Silicon,
            5 => Self::Nics,
            6 => Self::AuditHelp,
            _ => Self::Overview,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::Overview => "1:Overview",
            Self::Alerts => "2:Alerts & Forensics",
            Self::Experts => "3:Neuromorphic Experts",
            Self::Silicon => "4:Grayskull Silicon",
            Self::Nics => "5:NIC Telemetry",
            Self::AuditHelp => "6:Live Audit & Keys",
        }
    }

    pub fn next(self) -> Self {
        Self::ALL[((self as usize) + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        Self::ALL[((self as usize) + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

#[derive(Debug, Clone)]
pub struct NicLiveStats {
    pub last_sample: Instant,
    pub prev_rx_bytes: u64,
    pub prev_tx_bytes: u64,
    pub prev_rx_pkts: u64,
    pub prev_tx_pkts: u64,
    pub prev_q_pkts: [u64; 16],
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub rx_pps: f64,
    pub tx_pps: f64,
    pub peak_rx_bps: f64,
    pub peak_tx_bps: f64,
    pub rx_q_delta: [u64; 16],
    pub rx_kbps_hist: VecDeque<u64>,
    pub tx_kbps_hist: VecDeque<u64>,
}

impl NicLiveStats {
    fn from_initial(nic: &NicTelemetry, now: Instant) -> Self {
        Self {
            last_sample: now,
            prev_rx_bytes: nic.rx_bytes,
            prev_tx_bytes: nic.tx_bytes,
            prev_rx_pkts: nic.rx_packets,
            prev_tx_pkts: nic.tx_packets,
            prev_q_pkts: nic.rx_queue_pkts,
            rx_bps: 0.0,
            tx_bps: 0.0,
            rx_pps: 0.0,
            tx_pps: 0.0,
            peak_rx_bps: 0.0,
            peak_tx_bps: 0.0,
            rx_q_delta: [0; 16],
            rx_kbps_hist: VecDeque::with_capacity(HISTORY_LEN),
            tx_kbps_hist: VecDeque::with_capacity(HISTORY_LEN),
        }
    }

    fn update(&mut self, nic: &NicTelemetry, now: Instant) {
        let dt = now.duration_since(self.last_sample).as_secs_f64();
        if dt >= 0.02 {
            let drx_b = nic.rx_bytes.saturating_sub(self.prev_rx_bytes);
            let dtx_b = nic.tx_bytes.saturating_sub(self.prev_tx_bytes);
            let drx_p = nic.rx_packets.saturating_sub(self.prev_rx_pkts);
            let dtx_p = nic.tx_packets.saturating_sub(self.prev_tx_pkts);
            self.rx_bps = (drx_b as f64) * 8.0 / dt;
            self.tx_bps = (dtx_b as f64) * 8.0 / dt;
            self.rx_pps = (drx_p as f64) / dt;
            self.tx_pps = (dtx_p as f64) / dt;
            if self.rx_bps > self.peak_rx_bps {
                self.peak_rx_bps = self.rx_bps;
            }
            if self.tx_bps > self.peak_tx_bps {
                self.peak_tx_bps = self.tx_bps;
            }
            for q in 0..16 {
                self.rx_q_delta[q] = nic.rx_queue_pkts[q].saturating_sub(self.prev_q_pkts[q]);
                self.prev_q_pkts[q] = nic.rx_queue_pkts[q];
            }
            push_ring(&mut self.rx_kbps_hist, (self.rx_bps / 1000.0).round() as u64);
            push_ring(&mut self.tx_kbps_hist, (self.tx_bps / 1000.0).round() as u64);
            self.prev_rx_bytes = nic.rx_bytes;
            self.prev_tx_bytes = nic.tx_bytes;
            self.prev_rx_pkts = nic.rx_packets;
            self.prev_tx_pkts = nic.tx_packets;
            self.last_sample = now;
        }
    }
}

pub fn format_rate_bps(bps: f64) -> String {
    if bps >= 1e9 {
        format!("{:.2} Gbps", bps / 1e9)
    } else if bps >= 1e6 {
        format!("{:.2} Mbps", bps / 1e6)
    } else if bps >= 1e3 {
        format!("{:.1} Kbps", bps / 1e3)
    } else {
        format!("{:.0} bps", bps)
    }
}

pub fn format_bytes_human(bytes: u64) -> String {
    let b = bytes as f64;
    if b >= 1e12 {
        format!("{:.2} TB", b / 1e12)
    } else if b >= 1e9 {
        format!("{:.2} GB", b / 1e9)
    } else if b >= 1e6 {
        format!("{:.2} MB", b / 1e6)
    } else if b >= 1e3 {
        format!("{:.1} KB", b / 1e3)
    } else {
        format!("{bytes} B")
    }
}

pub struct App {
    pub engine: NeuroEngine,
    pub version: String,
    pub backend_desc: String,
    pub grayskull_active: bool,
    pub card_mode: CardScanMode,
    pub avail_card_mask: i32,
    pub source_label: String,
    pub pcap_path: Option<String>,
    pub iface_name: Option<String>,
    pub fanout_workers: u32,
    pub total_kernel_drops: u64,
    pub export_path: String,

    pub tab: ActiveTab,
    pub theme: Theme,
    pub tick_interval_ms: u64,
    pub sim_mode: SimMode,
    pub paused: bool,
    pub show_help_overlay: bool,
    pub anomalies_only: bool,
    pub search_mode: bool,
    pub search_query: String,
    pub selected_row: usize,
    pub status_banner: String,

    // Cumulative counters
    pub tick_count: u64,
    pub total_packets: u64,
    pub total_flows: u64,
    pub total_alerts: u64,
    pub last_batch_flows: usize,
    pub last_batch_alerts: usize,
    pub last_eval_ms: f64,
    pub last_flows_per_sec: f64,
    pub class_counts: [u64; 11],

    // Consensus breakdown across experts + Research Telemetry (TRANSCENDENT ICE, HorusEye, Elastic Sketch)
    pub votes_unanimous_5: u64,
    pub votes_majority_3_4: u64,
    pub votes_specialist_1_2: u64,
    pub total_drift_uncertain: u64,
    pub total_fast_path_screened: u64,
    pub sketch_stats: SketchStats,

    // CUSUM Homeostasis state
    pub homeostasis_theta: f32,
    pub homeostasis_frozen: bool,

    // Rolling histories for Sparklines
    pub fps_hist: VecDeque<u64>,
    pub alert_rate_hist: VecDeque<u64>,
    pub expert_mean_p: [f32; 5],
    pub expert_hist: [VecDeque<u64>; 5],
    pub card0_temp_hist: VecDeque<u64>,
    pub card1_temp_hist: VecDeque<u64>,

    // Live hardware telemetry
    pub cards: Vec<CardTelemetry>,
    pub nics: Vec<NicTelemetry>,
    pub nic_stats: HashMap<String, NicLiveStats>,
    pub selected_nic: usize,

    // Ring buffer of latest verdicts (newest first)
    pub verdicts: VecDeque<Verdict>,
    seed_counter: u64,
}

impl App {
    pub fn new(cli: &Cli) -> Result<Self> {
        let cards_arg = cli.cards.to_ascii_lowercase();
        let (use_tt, init_dev, init_dual, desired_mode) = match cards_arg.as_str() {
            "cpu" => (false, 0, false, Some(CardScanMode::CpuOnly)),
            "0" | "e150" | "dev0" => (true, 0, true, Some(CardScanMode::Card0Only)),
            "1" | "e75" | "dev1" => (true, 0, true, Some(CardScanMode::Card1Only)),
            "both" | "dual" | "all" | "0,1" => (true, 0, true, Some(CardScanMode::DualBoth)),
            _ => (cli.tt, cli.device, !cli.single_card, None),
        };
        // Open both cards when dual is possible so live [d] switching between e150/e75/Both is instantaneous!
        let mut engine = NeuroEngine::new(
            &cli.model,
            use_tt,
            init_dev,
            init_dual && !cli.single_card,
            &cli.kernels,
        )?;
        if let Some(m) = desired_mode {
            let _ = engine.set_card_mode(m);
        }
        let version = engine.version();
        let backend_desc = engine.backend_description();
        let grayskull_active = engine.is_grayskull_active();
        let card_mode = engine.card_mode();
        let avail_card_mask = engine.available_card_mask();
        let (theta, frozen) = engine.homeostasis();
        let cards = NeuroEngine::read_cards_telemetry();
        let nics = NeuroEngine::read_all_nics_telemetry();
        let now = Instant::now();
        let mut nic_stats = HashMap::new();
        for n in &nics {
            nic_stats.insert(n.ifname.clone(), NicLiveStats::from_initial(n, now));
        }
        let selected_nic = cli
            .iface
            .as_ref()
            .and_then(|ifn| nics.iter().position(|n| &n.ifname == ifn))
            .unwrap_or(0);
        let sim_mode = if cli.sim_idle {
            SimMode::Idle
        } else if cli.no_sim_attacks {
            SimMode::BenignOnly
        } else {
            SimMode::All
        };
        let source_label = if let Some(ref p) = cli.pcap {
            format!("PCAP: {p}")
        } else if let Some(ref iface) = cli.iface {
            format!("LIVE X540 TPACKET_V3: {iface} ({}w)", cli.fanout.clamp(1, 16))
        } else {
            match sim_mode {
                SimMode::All => "LIVE WIRE SIMULATOR (10-Class Cyber + Benign)".to_string(),
                SimMode::BenignOnly => "LIVE WIRE SIMULATOR (Benign Baseline Only)".to_string(),
                SimMode::Idle => "SIMULATOR IDLE (No Synthetic Traffic — Press [x]/[b] or --iface)".to_string(),
            }
        };

        let mut app = Self {
            engine,
            version,
            backend_desc,
            grayskull_active,
            card_mode,
            avail_card_mask,
            source_label,
            pcap_path: cli.pcap.clone(),
            iface_name: cli.iface.clone(),
            fanout_workers: cli.fanout.clamp(1, 16),
            total_kernel_drops: 0,
            export_path: cli.export_jsonl.clone(),
            tab: ActiveTab::from_1based(cli.tab),
            theme: Theme::from_kind(ThemeKind::from_name(&cli.theme)),
            tick_interval_ms: cli.interval_ms.clamp(SPEED_STEPS_MS[0], SPEED_STEPS_MS[SPEED_STEPS_MS.len() - 1]),
            sim_mode,
            paused: false,
            show_help_overlay: false,
            anomalies_only: true,
            search_mode: false,
            search_query: String::new(),
            selected_row: 0,
            status_banner: "Ready — Press [1-6] tabs, [x] inject attack wave, [b] benign CDN burst, [t] theme, [?] help, [q] quit".to_string(),
            tick_count: 0,
            total_packets: 0,
            total_flows: 0,
            total_alerts: 0,
            last_batch_flows: 0,
            last_batch_alerts: 0,
            last_eval_ms: 0.0,
            last_flows_per_sec: 0.0,
            class_counts: [0; 11],
            votes_unanimous_5: 0,
            votes_majority_3_4: 0,
            votes_specialist_1_2: 0,
            total_drift_uncertain: 0,
            total_fast_path_screened: 0,
            sketch_stats: SketchStats::default(),
            homeostasis_theta: theta,
            homeostasis_frozen: frozen,
            fps_hist: VecDeque::with_capacity(HISTORY_LEN),
            alert_rate_hist: VecDeque::with_capacity(HISTORY_LEN),
            expert_mean_p: [0.0; 5],
            expert_hist: [
                VecDeque::with_capacity(HISTORY_LEN),
                VecDeque::with_capacity(HISTORY_LEN),
                VecDeque::with_capacity(HISTORY_LEN),
                VecDeque::with_capacity(HISTORY_LEN),
                VecDeque::with_capacity(HISTORY_LEN),
            ],
            card0_temp_hist: VecDeque::with_capacity(HISTORY_LEN),
            card1_temp_hist: VecDeque::with_capacity(HISTORY_LEN),
            cards,
            nics,
            nic_stats,
            selected_nic,
            verdicts: VecDeque::with_capacity(MAX_VERDICTS_LOG + 64),
            seed_counter: 1000,
        };

        // Prime initial PCAP, live X540 capture, or demo traffic wave so dashboard opens rich immediately!
        if let Some(ref p) = cli.pcap {
            app.ingest_pcap_file(p)?;
        } else if cli.iface.is_some() {
            app.step_tick(false);
        } else if sim_mode != SimMode::Idle {
            for _ in 0..4 {
                app.step_tick(false);
            }
        }
        Ok(app)
    }

    pub fn ingest_pcap_file(&mut self, path: &str) -> Result<()> {
        let t0 = Instant::now();
        let stats = tt_neuro_dpi::stream_pcap(path, |ts, raw, _parsed| {
            self.engine.ingest_ethernet(raw, ts);
        })?;
        self.total_packets += stats.packets_read;
        let verdicts = self.engine.flush_and_evaluate(65536);
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        self.record_batch_results(verdicts, ms);
        self.status_banner = format!(
            "Loaded PCAP '{path}': {} pkts (DNS={}, TLS={}, HTTP={}) -> {} flows, {} alerts in {:.2} ms",
            stats.packets_read, stats.dns_packets, stats.tls_handshakes, stats.http_packets,
            self.last_batch_flows, self.last_batch_alerts, ms
        );
        Ok(())
    }

    pub fn step_tick(&mut self, force_attack_wave: bool) {
        self.tick_count += 1;
        self.seed_counter = self.seed_counter.wrapping_add(7919);

        let pkts = if force_attack_wave {
            self.engine.ingest_demo_wave(32, 4, self.seed_counter)
        } else if self.pcap_path.is_some() {
            // In PCAP mode, refresh hardware telemetry without injecting synthetic traffic
            self.refresh_telemetry();
            return;
        } else if let Some(ref iface) = self.iface_name.clone() {
            match self.engine.capture_tpacket_v3(iface, 0.25, self.fanout_workers, 4096) {
                Ok((p, drops)) => {
                    self.total_kernel_drops += drops;
                    self.status_banner = format!(
                        "[X540 TPACKET_V3 {iface}] Captured {p} live wire pkts (drops={drops}, total_drops={})",
                        self.total_kernel_drops
                    );
                    p
                }
                Err(e) => {
                    self.status_banner = format!("[X540 {iface}] {e}");
                    self.refresh_telemetry();
                    return;
                }
            }
        } else {
            match self.sim_mode {
                SimMode::Idle => {
                    self.refresh_telemetry();
                    return;
                }
                SimMode::BenignOnly => {
                    self.engine.ingest_demo_wave(48, 0, self.seed_counter)
                }
                SimMode::All => {
                    let atk_per_cls = if self.tick_count % 5 == 0 {
                        2
                    } else if self.tick_count % 2 == 0 {
                        1
                    } else {
                        0
                    };
                    self.engine.ingest_demo_wave(48, atk_per_cls, self.seed_counter)
                }
            }
        };
        self.total_packets += pkts;

        let t0 = Instant::now();
        let verdicts = self.engine.flush_and_evaluate(4096);
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        self.record_batch_results(verdicts, ms);
        if force_attack_wave {
            self.status_banner = format!(
                "[INJECTED] 10-Class Cyber Attack Wave: {} flows, {} alerts ({:.2} ms) | CUSUM Frozen={}",
                self.last_batch_flows, self.last_batch_alerts, ms,
                if self.homeostasis_frozen { "YES" } else { "NO" }
            );
        }
    }

    pub fn inject_benign_cdn_burst(&mut self) {
        self.tick_count += 1;
        self.seed_counter = self.seed_counter.wrapping_add(104729);
        let pkts = self.engine.ingest_benign_burst(40, self.seed_counter);
        self.total_packets += pkts;
        let t0 = Instant::now();
        let verdicts = self.engine.flush_and_evaluate(4096);
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        self.record_batch_results(verdicts, ms);
        self.status_banner = format!(
            "[OOD BENIGN BURST] 40 Heavy 4K/CDN TCP Downloads ({} pkts) -> False Positives = {}/{} ({:.1}% FPR!)",
            pkts, self.last_batch_alerts, self.last_batch_flows,
            if self.last_batch_flows > 0 {
                100.0 * self.last_batch_alerts as f64 / self.last_batch_flows as f64
            } else { 0.0 }
        );
    }

    fn record_batch_results(&mut self, verdicts: Vec<Verdict>, eval_ms: f64) {
        let n = verdicts.len();
        self.last_batch_flows = n;
        self.last_eval_ms = eval_ms;
        self.last_flows_per_sec = if eval_ms > 1e-4 {
            (n as f64) / (eval_ms / 1000.0)
        } else {
            0.0
        };

        let mut alerts = 0usize;
        let mut sum_p = [0.0f64; 5];
        for v in verdicts {
            self.total_flows += 1;
            let cid = (v.class_id as usize).min(10);
            self.class_counts[cid] += 1;
            sum_p[0] += v.p_snn as f64;
            sum_p[1] += v.p_lsm as f64;
            sum_p[2] += v.p_ae as f64;
            sum_p[3] += v.p_hdc as f64;
            sum_p[4] += v.p_dpi as f64;
            if v.drift_uncertain {
                self.total_drift_uncertain += 1;
            }
            if v.fast_path_screened {
                self.total_fast_path_screened += 1;
            }
            if v.is_anomaly {
                alerts += 1;
                self.total_alerts += 1;
                let vc = (v.p_snn >= 0.5) as u8
                    + (v.p_lsm >= 0.5) as u8
                    + (v.p_ae >= 0.5) as u8
                    + (v.p_hdc >= 0.5) as u8
                    + (v.p_dpi >= 0.5) as u8;
                match vc {
                    5 => self.votes_unanimous_5 += 1,
                    3 | 4 => self.votes_majority_3_4 += 1,
                    _ => self.votes_specialist_1_2 += 1,
                }
            }
            self.verdicts.push_front(v);
            if self.verdicts.len() > MAX_VERDICTS_LOG {
                self.verdicts.pop_back();
            }
        }
        self.last_batch_alerts = alerts;

        if n > 0 {
            for e in 0..5 {
                let m = (sum_p[e] / n as f64) as f32;
                self.expert_mean_p[e] = m;
                push_ring(&mut self.expert_hist[e], (m * 100.0).round() as u64);
            }
            let ar_pct = (100.0 * alerts as f64 / n as f64).round() as u64;
            push_ring(&mut self.alert_rate_hist, ar_pct);
        }
        push_ring(&mut self.fps_hist, self.last_flows_per_sec.round() as u64);

        let (theta, frozen) = self.engine.homeostasis();
        self.homeostasis_theta = theta;
        self.homeostasis_frozen = frozen;
        self.sketch_stats = self.engine.sketch_stats();
        self.refresh_telemetry();
    }

    pub fn refresh_telemetry(&mut self) {
        self.cards = NeuroEngine::read_cards_telemetry();
        self.nics = NeuroEngine::read_all_nics_telemetry();
        let now = Instant::now();
        for n in &self.nics {
            self.nic_stats
                .entry(n.ifname.clone())
                .and_modify(|s| s.update(n, now))
                .or_insert_with(|| NicLiveStats::from_initial(n, now));
        }
        if self.nics.is_empty() {
            self.selected_nic = 0;
        } else if self.selected_nic >= self.nics.len() {
            self.selected_nic = self.nics.len() - 1;
        }
        if let Some(c0) = self.cards.first() {
            push_ring(&mut self.card0_temp_hist, c0.temp_c.round().max(0.0) as u64);
        }
        if let Some(c1) = self.cards.get(1) {
            push_ring(&mut self.card1_temp_hist, c1.temp_c.round().max(0.0) as u64);
        }
    }

    pub fn aggregate_nic_rates(&self) -> (f64, f64, f64, f64) {
        let mut rx_bps = 0.0;
        let mut tx_bps = 0.0;
        let mut rx_pps = 0.0;
        let mut tx_pps = 0.0;
        for n in &self.nics {
            if let Some(s) = self.nic_stats.get(&n.ifname) {
                rx_bps += s.rx_bps;
                tx_bps += s.tx_bps;
                rx_pps += s.rx_pps;
                tx_pps += s.tx_pps;
            }
        }
        (rx_bps, tx_bps, rx_pps, tx_pps)
    }

    pub fn nic_select_next(&mut self) {
        if !self.nics.is_empty() && self.selected_nic + 1 < self.nics.len() {
            self.selected_nic += 1;
        }
    }

    pub fn nic_select_prev(&mut self) {
        self.selected_nic = self.selected_nic.saturating_sub(1);
    }

    pub fn filtered_verdicts(&self) -> Vec<&Verdict> {
        let q = self.search_query.to_ascii_lowercase();
        self.verdicts
            .iter()
            .filter(|v| !self.anomalies_only || v.is_anomaly)
            .filter(|v| {
                if q.is_empty() {
                    return true;
                }
                v.src.to_ascii_lowercase().contains(&q)
                    || v.dst.to_ascii_lowercase().contains(&q)
                    || v.class_name.to_ascii_lowercase().contains(&q)
                    || v.proto.to_ascii_lowercase().contains(&q)
                    || v.top_features.iter().any(|f| f.to_ascii_lowercase().contains(&q))
            })
            .collect()
    }

    pub fn clamp_selection(&mut self) {
        let len = self.filtered_verdicts().len();
        if len == 0 {
            self.selected_row = 0;
        } else if self.selected_row >= len {
            self.selected_row = len - 1;
        }
    }

    pub fn export_alerts_jsonl(&mut self) {
        let list = self.filtered_verdicts();
        match File::create(&self.export_path) {
            Ok(mut f) => {
                let mut count = 0usize;
                for v in list {
                    if let Ok(line) = serde_json::to_string(v) {
                        let _ = writeln!(f, "{line}");
                        count += 1;
                    }
                }
                self.status_banner = format!("Exported {count} verdicts -> {}", self.export_path);
            }
            Err(e) => {
                self.status_banner = format!("Export failed ({}): {e}", self.export_path);
            }
        }
    }

    pub fn reset_stats(&mut self) {
        self.total_packets = 0;
        self.total_flows = 0;
        self.total_alerts = 0;
        self.class_counts = [0; 11];
        self.votes_unanimous_5 = 0;
        self.votes_majority_3_4 = 0;
        self.votes_specialist_1_2 = 0;
        self.total_drift_uncertain = 0;
        self.total_fast_path_screened = 0;
        self.verdicts.clear();
        self.selected_row = 0;
        self.status_banner = "Counters & alert ring reset cleanly.".to_string();
    }

    pub fn cycle_theme(&mut self) {
        self.theme = Theme::from_kind(self.theme.kind.next());
        self.status_banner = format!("Switched palette -> {}", self.theme.kind.name());
    }

    pub fn cycle_sim_mode(&mut self) {
        self.sim_mode = self.sim_mode.next();
        if self.pcap_path.is_none() && self.iface_name.is_none() {
            self.source_label = match self.sim_mode {
                SimMode::All => "LIVE WIRE SIMULATOR (10-Class Cyber + Benign)".to_string(),
                SimMode::BenignOnly => "LIVE WIRE SIMULATOR (Benign Baseline Only)".to_string(),
                SimMode::Idle => "SIMULATOR IDLE (No Synthetic Traffic — Press [x]/[b] or --iface)".to_string(),
            };
        }
        self.status_banner = format!("Simulator mode -> {} [press 's' to cycle, 'r' to clear]", self.sim_mode.desc());
    }

    /// Press '[' / ']' -> lower / raise anomaly threshold theta live (0.10 .. 0.95)
    pub fn adjust_threshold(&mut self, delta: f32) {
        let target = (self.homeostasis_theta + delta).clamp(0.10, 0.95);
        let (theta, frozen) = self.engine.set_threshold(target);
        self.homeostasis_theta = theta;
        self.homeostasis_frozen = frozen;
        self.status_banner = format!(
            "Anomaly threshold θ = {:.2} ({}) — press '[' / ']' to tune",
            self.homeostasis_theta,
            if delta > 0.0 { "stricter / fewer FPs" } else { "more sensitive" }
        );
    }

    /// Press 'c' -> quick live LAN calibration (4s TPACKET_V3 on --iface, or 600-flow baseline in sim mode)
    pub fn quick_calibrate(&mut self) {
        let t0 = Instant::now();
        let iface = self.iface_name.clone();
        let save_path = if iface.is_some() {
            Some("models/lan_calibrated.ttneuro")
        } else {
            None
        };
        match self.engine.calibrate_live(iface.as_deref(), 4.0, self.fanout_workers, save_path) {
            Ok((flows, theta)) => {
                self.homeostasis_theta = theta;
                self.homeostasis_frozen = false;
                self.reset_stats();
                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                if let Some(ifn) = iface {
                    self.status_banner = format!(
                        "[CALIBRATED LAN {ifn}] Learned {flows} live flows -> θ={theta:.3} ({ms:.0}ms) | Saved models/lan_calibrated.ttneuro"
                    );
                } else {
                    self.status_banner = format!(
                        "[CALIBRATED BASELINE] Recalibrated 5 experts on {flows} benign flows -> θ={theta:.3} ({ms:.0}ms)"
                    );
                }
            }
            Err(e) => {
                self.status_banner = format!("[CALIBRATE] {e}");
            }
        }
    }

    /// Press 'd' -> cycle active scanning card(s): DualBoth -> Card0 (e150) -> Card1 (e75) -> CPU
    pub fn cycle_card_mode(&mut self) {
        let mask = self.avail_card_mask;
        let mut candidates = Vec::new();
        if (mask & 3) == 3 {
            candidates.push(CardScanMode::DualBoth);
        }
        if (mask & 1) != 0 {
            candidates.push(CardScanMode::Card0Only);
        }
        if (mask & 2) != 0 {
            candidates.push(CardScanMode::Card1Only);
        }
        candidates.push(CardScanMode::CpuOnly);

        if candidates.len() <= 1 {
            self.status_banner =
                "Card switch unavailable in CPU-only build (launch bin/tt-neuro-tui-tt --tt to select e150 / e75 / Both)"
                    .to_string();
            return;
        }
        let pos = candidates.iter().position(|&m| m == self.card_mode).unwrap_or(0);
        let next = candidates[(pos + 1) % candidates.len()];
        if self.engine.set_card_mode(next) {
            self.card_mode = self.engine.card_mode();
            self.grayskull_active = self.engine.is_grayskull_active();
            self.backend_desc = self.engine.backend_description();
            self.status_banner = format!(
                "Active scanner switched -> {} [press 'd' to cycle]",
                self.card_mode.label()
            );
        }
    }

    pub fn update_hz(&self) -> f64 {
        1000.0 / (self.tick_interval_ms.max(1) as f64)
    }

    /// Press '+' / '=' -> faster updates (smaller tick interval in ms)
    pub fn speed_up(&mut self) {
        let next = SPEED_STEPS_MS
            .iter()
            .rev()
            .copied()
            .find(|&ms| ms < self.tick_interval_ms)
            .unwrap_or(SPEED_STEPS_MS[0]);
        self.tick_interval_ms = next;
        let bound = if next == SPEED_STEPS_MS[0] { " (MAX SPEED)" } else { "" };
        self.status_banner = format!(
            "Update speed: {} ms ({:.1} Hz){bound} — press [+/-] to adjust",
            self.tick_interval_ms,
            self.update_hz()
        );
    }

    /// Press '-' / '_' -> slower updates (larger tick interval in ms)
    pub fn speed_down(&mut self) {
        let next = SPEED_STEPS_MS
            .iter()
            .copied()
            .find(|&ms| ms > self.tick_interval_ms)
            .unwrap_or(SPEED_STEPS_MS[SPEED_STEPS_MS.len() - 1]);
        self.tick_interval_ms = next;
        let bound = if next == SPEED_STEPS_MS[SPEED_STEPS_MS.len() - 1] { " (MIN SPEED)" } else { "" };
        self.status_banner = format!(
            "Update speed: {} ms ({:.1} Hz){bound} — press [+/-] to adjust",
            self.tick_interval_ms,
            self.update_hz()
        );
    }
}

fn push_ring(q: &mut VecDeque<u64>, val: u64) {
    if q.len() >= HISTORY_LEN {
        q.pop_front();
    }
    q.push_back(val);
}

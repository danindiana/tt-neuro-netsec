//! Safe Rust FFI wrapper over `libtt_neuro_capi.so` / `libtt_neuro_capi_tt.so`.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::path::Path;

use anyhow::{bail, Result};
use serde::Serialize;

#[repr(C)]
struct TtNeuroCtx {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TtNeuroVerdictC {
    pub flow_id: u64,
    pub ip_version: u8,
    pub proto: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub is_anomaly: u8,
    pub predicted_class: u8,
    pub anomaly_prob: f32,
    pub p_snn: f32,
    pub p_lsm: f32,
    pub p_ae: f32,
    pub p_hdc: f32,
    pub p_dpi: f32,
    pub top_feat_idx: [u32; 3],
    pub top_feat_delta: [f32; 3],
    pub conformal_p_val: f32,
    pub conformal_conf: f32,
    pub drift_uncertain: u8,
    pub deepaid_ref_proto: u8,
    pub fast_path_screened: u8,
    pub _pad0: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TtNeuroSketchStatsC {
    pub total_pkts: u64,
    pub heavy_pkts: u64,
    pub light_pkts: u64,
    pub ostracisms: u64,
    pub active_elephants: u32,
    pub top_elephant_pkts: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TtNeuroTelemetryC {
    pub dev_id: i32,
    pub temp_c: f64,
    pub power_w: f64,
    pub aiclk_mhz: f64,
    pub aer_total: u64,
    pub board_type: [c_char; 64],
}

impl Default for TtNeuroTelemetryC {
    fn default() -> Self {
        Self {
            dev_id: -1,
            temp_c: 0.0,
            power_w: 0.0,
            aiclk_mhz: 0.0,
            aer_total: 0,
            board_type: [0; 64],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TtNeuroNicTelemetryC {
    pub ifname: [c_char; 32],
    pub driver: [c_char; 32],
    pub fw_version: [c_char; 32],
    pub pci_bdf: [c_char; 32],
    pub mac_addr: [c_char; 24],
    pub ipv4_addr: [c_char; 24],
    pub operstate: [c_char; 16],
    pub duplex: [c_char; 16],
    pub pcie_speed: [c_char; 24],
    pub pcie_max_speed: [c_char; 24],
    pub rss_key_prefix: [c_char; 24],
    pub tt_locality: [c_char; 128],
    pub pcie_advisory: [c_char; 128],
    pub mtu: u32,
    pub numa_node: i32,
    pub pcie_width: u32,
    pub pcie_max_width: u32,
    pub link_mbps: i32,
    pub rss_queues: u32,
    pub rss_queues_max: u32,
    pub rx_ring_cur: u32,
    pub rx_ring_max: u32,
    pub tx_ring_cur: u32,
    pub tx_ring_max: u32,
    pub is_x540: u8,
    pub link_up: u8,
    pub hw_timestamping: u8,
    pub rss_symmetric: u8,
    pub shares_tt1_switch: u8,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub rx_dropped: u64,
    pub rx_missed_errors: u64,
    pub rx_crc_errors: u64,
    pub fdir_match: u64,
    pub fdir_miss: u64,
    pub fdir_overflow: u64,
    pub aer_total: u64,
    pub rx_queue_pkts: [u64; 16],
}

impl Default for TtNeuroNicTelemetryC {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

extern "C" {
    fn tt_neuro_create() -> *mut TtNeuroCtx;
    fn tt_neuro_destroy(ctx: *mut TtNeuroCtx);
    fn tt_neuro_load_model(ctx: *mut TtNeuroCtx, model_path: *const c_char) -> c_int;
    fn tt_neuro_train_synthetic(ctx: *mut TtNeuroCtx, benign_flows: u32, epochs: u32, seed: u64) -> c_int;
    fn tt_neuro_enable_grayskull(ctx: *mut TtNeuroCtx, primary_dev: c_int, enable_dual: c_int, kdir: *const c_char) -> c_int;
    fn tt_neuro_ingest_ethernet(ctx: *mut TtNeuroCtx, frame: *const u8, len: usize, ts_sec: f64) -> c_int;
    fn tt_neuro_ingest_demo_wave(ctx: *mut TtNeuroCtx, benign_flows: u32, attacks_per_class: u32, seed: u64) -> u64;
    fn tt_neuro_ingest_benign_burst(ctx: *mut TtNeuroCtx, burst_flows: u32, seed: u64) -> u64;
    fn tt_neuro_flush_and_evaluate(ctx: *mut TtNeuroCtx, out: *mut TtNeuroVerdictC, max_out: usize) -> usize;
    fn tt_neuro_get_homeostasis(ctx: *mut TtNeuroCtx, theta_out: *mut f32, frozen_out: *mut c_int) -> c_int;
    fn tt_neuro_get_sketch_stats(ctx: *mut TtNeuroCtx, out: *mut TtNeuroSketchStatsC) -> c_int;
    fn tt_neuro_set_threshold(ctx: *mut TtNeuroCtx, theta: f32) -> c_int;
    fn tt_neuro_calibrate_live(
        ctx: *mut TtNeuroCtx,
        iface: *const c_char,
        duration_sec: f64,
        workers: u32,
        save_path: *const c_char,
        out_flows: *mut u32,
        out_theta: *mut f32,
    ) -> c_int;
    fn tt_neuro_is_grayskull_active(ctx: *mut TtNeuroCtx) -> c_int;
    fn tt_neuro_set_card_mode(ctx: *mut TtNeuroCtx, mode: c_int) -> c_int;
    fn tt_neuro_get_card_mode(ctx: *mut TtNeuroCtx) -> c_int;
    fn tt_neuro_get_available_card_mask(ctx: *mut TtNeuroCtx) -> c_int;
    fn tt_neuro_backend_describe(ctx: *mut TtNeuroCtx, buf: *mut c_char, buf_len: usize) -> c_int;
    fn tt_neuro_read_telemetry(dev_id: c_int, out: *mut TtNeuroTelemetryC) -> c_int;
    fn tt_neuro_read_all_nics_telemetry(out_arr: *mut TtNeuroNicTelemetryC, max_out: usize) -> usize;
    fn tt_neuro_capture_tpacket_v3(
        ctx: *mut TtNeuroCtx,
        iface: *const c_char,
        duration_sec: f64,
        workers: u32,
        max_pkts: u64,
        out_pkts: *mut u64,
        out_drops: *mut u64,
    ) -> c_int;
    fn tt_neuro_class_name(cls_id: u8) -> *const c_char;
    fn tt_neuro_feature_name(feat_idx: u32) -> *const c_char;
    fn tt_neuro_version() -> *const c_char;
}

fn c_str(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(p).to_string_lossy().into_owned() }
}

pub fn fmt_ip(ip: &[u8; 16], ver: u8) -> String {
    if ver == 4 {
        format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
    } else {
        format!(
            "{:02x}{:02x}:{:02x}{:02x}::{:02x}{:02x}",
            ip[0], ip[1], ip[2], ip[3], ip[14], ip[15]
        )
    }
}

pub fn proto_name(proto: u8) -> &'static str {
    match proto {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMP",
        58 => "ICMPv6",
        _ => "OTHER",
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Verdict {
    pub seq_id: u64,
    pub timestamp: String,
    pub src: String,
    pub dst: String,
    pub proto: String,
    pub is_anomaly: bool,
    pub class_id: u8,
    pub class_name: String,
    pub anomaly_prob: f32,
    pub p_snn: f32,
    pub p_lsm: f32,
    pub p_ae: f32,
    pub p_hdc: f32,
    pub p_dpi: f32,
    pub top_features: [String; 3],
    pub top_feature_deltas: [f32; 3],
    pub conformal_p_val: f32,
    pub conformal_conf: f32,
    pub drift_uncertain: bool,
    pub deepaid_ref_proto: u8,
    pub fast_path_screened: bool,
    pub vote_mask: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SketchStats {
    pub total_pkts: u64,
    pub heavy_pkts: u64,
    pub light_pkts: u64,
    pub ostracisms: u64,
    pub active_elephants: u32,
    pub top_elephant_pkts: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardScanMode {
    CpuOnly = 0,
    Card0Only = 1,
    Card1Only = 2,
    DualBoth = 3,
}

impl CardScanMode {
    pub fn from_raw(v: i32) -> Self {
        match v {
            1 => Self::Card0Only,
            2 => Self::Card1Only,
            3 => Self::DualBoth,
            _ => Self::CpuOnly,
        }
    }

    pub fn badge(self) -> &'static str {
        match self {
            Self::DualBoth => "DUAL 196c",
            Self::Card0Only => "CARD 0: e150",
            Self::Card1Only => "CARD 1: e75",
            Self::CpuOnly => "CPU AVX2",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::DualBoth => "Both Cards (e150 108c + e75 88c = 196 cores)",
            Self::Card0Only => "Card 0 Solo (Grayskull e150, 108 cores)",
            Self::Card1Only => "Card 1 Solo (Grayskull e75, 88 cores)",
            Self::CpuOnly => "CPU AVX2 (Grayskull cards on standby)",
        }
    }

    pub fn uses_card0(self) -> bool {
        matches!(self, Self::Card0Only | Self::DualBoth)
    }

    pub fn uses_card1(self) -> bool {
        matches!(self, Self::Card1Only | Self::DualBoth)
    }
}

#[derive(Debug, Clone, Default)]
pub struct CardTelemetry {
    pub dev_id: i32,
    pub board_type: String,
    pub temp_c: f64,
    pub power_w: f64,
    pub aiclk_mhz: f64,
    pub aer_total: u64,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct NicTelemetry {
    pub ifname: String,
    pub driver: String,
    pub fw_version: String,
    pub pci_bdf: String,
    pub mac_addr: String,
    pub ipv4_addr: String,
    pub operstate: String,
    pub duplex: String,
    pub pcie_speed: String,
    pub pcie_max_speed: String,
    pub rss_key_prefix: String,
    pub tt_locality: String,
    pub pcie_advisory: String,
    pub mtu: u32,
    pub numa_node: i32,
    pub pcie_width: u32,
    pub pcie_max_width: u32,
    pub link_mbps: i32,
    pub rss_queues: u32,
    pub rss_queues_max: u32,
    pub rx_ring_cur: u32,
    pub rx_ring_max: u32,
    pub tx_ring_cur: u32,
    pub tx_ring_max: u32,
    pub is_x540: bool,
    pub link_up: bool,
    pub hw_timestamping: bool,
    pub rss_symmetric: bool,
    pub shares_tt1_switch: bool,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub rx_dropped: u64,
    pub rx_missed_errors: u64,
    pub rx_crc_errors: u64,
    pub fdir_match: u64,
    pub fdir_miss: u64,
    pub fdir_overflow: u64,
    pub aer_total: u64,
    pub rx_queue_pkts: [u64; 16],
}

pub struct NeuroEngine {
    ctx: *mut TtNeuroCtx,
    next_seq: u64,
}

impl NeuroEngine {
    pub fn new(model_path: &str, use_tt: bool, dev_id: i32, enable_dual: bool, kernels_dir: &str) -> Result<Self> {
        let ctx = unsafe { tt_neuro_create() };
        if ctx.is_null() {
            bail!("tt_neuro_create() returned null");
        }
        let loaded = if Path::new(model_path).exists() {
            let cm = CString::new(model_path)?;
            unsafe { tt_neuro_load_model(ctx, cm.as_ptr()) == 0 }
        } else {
            false
        };
        if !loaded {
            let rc = unsafe { tt_neuro_train_synthetic(ctx, 420, 30, 2026) };
            if rc != 0 {
                unsafe { tt_neuro_destroy(ctx) };
                bail!("Failed to train synthetic baseline model (rc={rc})");
            }
        }
        if use_tt {
            let ck = CString::new(kernels_dir)?;
            let _ = unsafe { tt_neuro_enable_grayskull(ctx, dev_id, if enable_dual { 1 } else { 0 }, ck.as_ptr()) };
        }
        Ok(Self { ctx, next_seq: 1 })
    }

    pub fn version(&self) -> String {
        c_str(unsafe { tt_neuro_version() })
    }

    pub fn backend_description(&self) -> String {
        let mut buf = [0 as c_char; 160];
        let rc = unsafe { tt_neuro_backend_describe(self.ctx, buf.as_mut_ptr(), buf.len()) };
        if rc == 0 {
            c_str(buf.as_ptr())
        } else {
            "CPU AVX2".to_string()
        }
    }

    pub fn is_grayskull_active(&self) -> bool {
        unsafe { tt_neuro_is_grayskull_active(self.ctx) != 0 }
    }

    pub fn card_mode(&self) -> CardScanMode {
        CardScanMode::from_raw(unsafe { tt_neuro_get_card_mode(self.ctx) })
    }

    pub fn available_card_mask(&self) -> i32 {
        unsafe { tt_neuro_get_available_card_mask(self.ctx) }
    }

    pub fn set_card_mode(&mut self, mode: CardScanMode) -> bool {
        unsafe { tt_neuro_set_card_mode(self.ctx, mode as c_int) == 0 }
    }

    pub fn homeostasis(&self) -> (f32, bool) {
        let mut theta = 0.52f32;
        let mut frozen: c_int = 0;
        unsafe { tt_neuro_get_homeostasis(self.ctx, &mut theta, &mut frozen) };
        (theta, frozen != 0)
    }

    pub fn sketch_stats(&self) -> SketchStats {
        let mut raw = TtNeuroSketchStatsC::default();
        if unsafe { tt_neuro_get_sketch_stats(self.ctx, &mut raw) } == 0 {
            SketchStats {
                total_pkts: raw.total_pkts,
                heavy_pkts: raw.heavy_pkts,
                light_pkts: raw.light_pkts,
                ostracisms: raw.ostracisms,
                active_elephants: raw.active_elephants,
                top_elephant_pkts: raw.top_elephant_pkts,
            }
        } else {
            SketchStats::default()
        }
    }

    pub fn set_threshold(&mut self, theta: f32) -> (f32, bool) {
        unsafe { tt_neuro_set_threshold(self.ctx, theta) };
        self.homeostasis()
    }

    pub fn calibrate_live(
        &mut self,
        iface: Option<&str>,
        duration_sec: f64,
        workers: u32,
        save_path: Option<&str>,
    ) -> Result<(u32, f32)> {
        let ci = match iface {
            Some(s) => Some(CString::new(s)?),
            None => None,
        };
        let cs = match save_path {
            Some(s) => Some(CString::new(s)?),
            None => None,
        };
        let mut flows: u32 = 0;
        let mut theta: f32 = 0.52;
        let rc = unsafe {
            tt_neuro_calibrate_live(
                self.ctx,
                ci.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
                duration_sec,
                workers,
                cs.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
                &mut flows,
                &mut theta,
            )
        };
        match rc {
            0 => Ok((flows, theta)),
            1 => bail!("Captured only {flows} LAN flows (< 8 min) — generate some traffic and press [c] again"),
            -2 => bail!("Live NIC calibration requires CAP_NET_RAW or sudo"),
            _ => bail!("Calibration failed (rc={rc})"),
        }
    }

    pub fn ingest_ethernet(&mut self, frame: &[u8], ts_sec: f64) {
        unsafe {
            tt_neuro_ingest_ethernet(self.ctx, frame.as_ptr(), frame.len(), ts_sec);
        }
    }

    pub fn ingest_demo_wave(&mut self, benign_flows: u32, attacks_per_class: u32, seed: u64) -> u64 {
        unsafe { tt_neuro_ingest_demo_wave(self.ctx, benign_flows, attacks_per_class, seed) }
    }

    pub fn ingest_benign_burst(&mut self, burst_flows: u32, seed: u64) -> u64 {
        unsafe { tt_neuro_ingest_benign_burst(self.ctx, burst_flows, seed) }
    }

    pub fn capture_tpacket_v3(&mut self, iface: &str, duration_sec: f64, workers: u32, max_pkts: u64) -> Result<(u64, u64)> {
        let ci = CString::new(iface)?;
        let mut pkts: u64 = 0;
        let mut drops: u64 = 0;
        let rc = unsafe {
            tt_neuro_capture_tpacket_v3(self.ctx, ci.as_ptr(), duration_sec, workers, max_pkts, &mut pkts, &mut drops)
        };
        if rc == -2 {
            bail!("TPACKET_V3 on '{iface}' requires CAP_NET_RAW or sudo");
        } else if rc != 0 {
            bail!("TPACKET_V3 capture failed on '{iface}' (rc={rc})");
        }
        Ok((pkts, drops))
    }

    pub fn flush_and_evaluate(&mut self, max_flows: usize) -> Vec<Verdict> {
        let mut raw = vec![TtNeuroVerdictC::default(); max_flows];
        let n = unsafe { tt_neuro_flush_and_evaluate(self.ctx, raw.as_mut_ptr(), raw.len()) };
        let now_str = chrono::Local::now().format("%H:%M:%S").to_string();
        let mut out = Vec::with_capacity(n);
        for r in &raw[..n] {
            let seq = self.next_seq;
            self.next_seq += 1;
            let cls = c_str(unsafe { tt_neuro_class_name(r.predicted_class) });
            let f0 = c_str(unsafe { tt_neuro_feature_name(r.top_feat_idx[0]) });
            let f1 = c_str(unsafe { tt_neuro_feature_name(r.top_feat_idx[1]) });
            let f2 = c_str(unsafe { tt_neuro_feature_name(r.top_feat_idx[2]) });
            let mut mask = String::with_capacity(5);
            mask.push(if r.p_snn >= 0.5 { 'S' } else { '·' });
            mask.push(if r.p_lsm >= 0.5 { 'L' } else { '·' });
            mask.push(if r.p_ae >= 0.5 { 'A' } else { '·' });
            mask.push(if r.p_hdc >= 0.5 { 'H' } else { '·' });
            mask.push(if r.p_dpi >= 0.5 { 'D' } else { '·' });
            out.push(Verdict {
                seq_id: seq,
                timestamp: now_str.clone(),
                src: format!("{}:{}", fmt_ip(&r.src_ip, r.ip_version), r.src_port),
                dst: format!("{}:{}", fmt_ip(&r.dst_ip, r.ip_version), r.dst_port),
                proto: proto_name(r.proto).to_string(),
                is_anomaly: r.is_anomaly != 0,
                class_id: r.predicted_class,
                class_name: cls,
                anomaly_prob: r.anomaly_prob,
                p_snn: r.p_snn,
                p_lsm: r.p_lsm,
                p_ae: r.p_ae,
                p_hdc: r.p_hdc,
                p_dpi: r.p_dpi,
                top_features: [f0, f1, f2],
                top_feature_deltas: r.top_feat_delta,
                conformal_p_val: r.conformal_p_val,
                conformal_conf: r.conformal_conf,
                drift_uncertain: r.drift_uncertain != 0,
                deepaid_ref_proto: r.deepaid_ref_proto,
                fast_path_screened: r.fast_path_screened != 0,
                vote_mask: mask,
            });
        }
        out
    }

    pub fn read_cards_telemetry() -> Vec<CardTelemetry> {
        let mut cards = Vec::new();
        for id in 0..4 {
            let mut raw = TtNeuroTelemetryC::default();
            if unsafe { tt_neuro_read_telemetry(id, &mut raw) } == 0 {
                cards.push(CardTelemetry {
                    dev_id: raw.dev_id,
                    board_type: c_str(raw.board_type.as_ptr()),
                    temp_c: raw.temp_c,
                    power_w: raw.power_w,
                    aiclk_mhz: raw.aiclk_mhz,
                    aer_total: raw.aer_total,
                });
            }
        }
        cards
    }

    pub fn read_all_nics_telemetry() -> Vec<NicTelemetry> {
        let mut raw = [TtNeuroNicTelemetryC::default(); 16];
        let n = unsafe { tt_neuro_read_all_nics_telemetry(raw.as_mut_ptr(), raw.len()) };
        let mut out = Vec::with_capacity(n);
        for r in &raw[..n] {
            out.push(NicTelemetry {
                ifname: c_str(r.ifname.as_ptr()),
                driver: c_str(r.driver.as_ptr()),
                fw_version: c_str(r.fw_version.as_ptr()),
                pci_bdf: c_str(r.pci_bdf.as_ptr()),
                mac_addr: c_str(r.mac_addr.as_ptr()),
                ipv4_addr: c_str(r.ipv4_addr.as_ptr()),
                operstate: c_str(r.operstate.as_ptr()),
                duplex: c_str(r.duplex.as_ptr()),
                pcie_speed: c_str(r.pcie_speed.as_ptr()),
                pcie_max_speed: c_str(r.pcie_max_speed.as_ptr()),
                rss_key_prefix: c_str(r.rss_key_prefix.as_ptr()),
                tt_locality: c_str(r.tt_locality.as_ptr()),
                pcie_advisory: c_str(r.pcie_advisory.as_ptr()),
                mtu: r.mtu,
                numa_node: r.numa_node,
                pcie_width: r.pcie_width,
                pcie_max_width: r.pcie_max_width,
                link_mbps: r.link_mbps,
                rss_queues: r.rss_queues,
                rss_queues_max: r.rss_queues_max,
                rx_ring_cur: r.rx_ring_cur,
                rx_ring_max: r.rx_ring_max,
                tx_ring_cur: r.tx_ring_cur,
                tx_ring_max: r.tx_ring_max,
                is_x540: r.is_x540 != 0,
                link_up: r.link_up != 0,
                hw_timestamping: r.hw_timestamping != 0,
                rss_symmetric: r.rss_symmetric != 0,
                shares_tt1_switch: r.shares_tt1_switch != 0,
                rx_packets: r.rx_packets,
                tx_packets: r.tx_packets,
                rx_bytes: r.rx_bytes,
                tx_bytes: r.tx_bytes,
                rx_errors: r.rx_errors,
                rx_dropped: r.rx_dropped,
                rx_missed_errors: r.rx_missed_errors,
                rx_crc_errors: r.rx_crc_errors,
                fdir_match: r.fdir_match,
                fdir_miss: r.fdir_miss,
                fdir_overflow: r.fdir_overflow,
                aer_total: r.aer_total,
                rx_queue_pkts: r.rx_queue_pkts,
            });
        }
        out
    }
}

impl Drop for NeuroEngine {
    fn drop(&mut self) {
        if !self.ctx.is_null() {
            unsafe { tt_neuro_destroy(self.ctx) };
            self.ctx = std::ptr::null_mut();
        }
    }
}

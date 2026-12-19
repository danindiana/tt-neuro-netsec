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
    fn tt_neuro_is_grayskull_active(ctx: *mut TtNeuroCtx) -> c_int;
    fn tt_neuro_backend_describe(ctx: *mut TtNeuroCtx, buf: *mut c_char, buf_len: usize) -> c_int;
    fn tt_neuro_read_telemetry(dev_id: c_int, out: *mut TtNeuroTelemetryC) -> c_int;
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
    pub vote_mask: String,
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

    pub fn homeostasis(&self) -> (f32, bool) {
        let mut theta = 0.52f32;
        let mut frozen: c_int = 0;
        unsafe { tt_neuro_get_homeostasis(self.ctx, &mut theta, &mut frozen) };
        (theta, frozen != 0)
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
}

impl Drop for NeuroEngine {
    fn drop(&mut self) {
        if !self.ctx.is_null() {
            unsafe { tt_neuro_destroy(self.ctx) };
            self.ctx = std::ptr::null_mut();
        }
    }
}

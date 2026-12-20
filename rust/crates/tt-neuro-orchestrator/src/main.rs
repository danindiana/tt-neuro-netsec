//! `tt-neuro-ctl` — Compiled Rust Hot-Path Orchestrator, Memory-Safe DPI Streamer,
//! Prometheus `/metrics` HTTP Exporter & C-ABI FFI Bridge to the C++20 Grayskull Engine.

use std::env;
use std::ffi::{CStr, CString};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::raw::{c_char, c_int};
use std::path::Path;
use std::time::Instant;

use tt_neuro_dpi::{parse_ethernet_packet, stream_pcap};

#[repr(C)]
struct TtNeuroCtx {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct TtNeuroVerdictC {
    flow_id: u64,
    ip_version: u8,
    proto: u8,
    src_port: u16,
    dst_port: u16,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    is_anomaly: u8,
    predicted_class: u8,
    anomaly_prob: f32,
    p_snn: f32,
    p_lsm: f32,
    p_ae: f32,
    p_hdc: f32,
    p_dpi: f32,
    top_feat_idx: [u32; 3],
    top_feat_delta: [f32; 3],
    conformal_p_val: f32,
    conformal_conf: f32,
    drift_uncertain: u8,
    deepaid_ref_proto: u8,
    fast_path_screened: u8,
    _pad0: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TtNeuroTelemetryC {
    dev_id: i32,
    temp_c: f64,
    power_w: f64,
    aiclk_mhz: f64,
    aer_total: u64,
    board_type: [c_char; 64],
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
struct TtNeuroNicTelemetryC {
    ifname: [c_char; 32],
    driver: [c_char; 32],
    fw_version: [c_char; 32],
    pci_bdf: [c_char; 32],
    mac_addr: [c_char; 24],
    ipv4_addr: [c_char; 24],
    operstate: [c_char; 16],
    duplex: [c_char; 16],
    pcie_speed: [c_char; 24],
    pcie_max_speed: [c_char; 24],
    rss_key_prefix: [c_char; 24],
    tt_locality: [c_char; 128],
    pcie_advisory: [c_char; 128],
    mtu: u32,
    numa_node: i32,
    pcie_width: u32,
    pcie_max_width: u32,
    link_mbps: i32,
    rss_queues: u32,
    rss_queues_max: u32,
    rx_ring_cur: u32,
    rx_ring_max: u32,
    tx_ring_cur: u32,
    tx_ring_max: u32,
    is_x540: u8,
    link_up: u8,
    hw_timestamping: u8,
    rss_symmetric: u8,
    shares_tt1_switch: u8,
    rx_packets: u64,
    tx_packets: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    rx_errors: u64,
    rx_dropped: u64,
    rx_missed_errors: u64,
    rx_crc_errors: u64,
    fdir_match: u64,
    fdir_miss: u64,
    fdir_overflow: u64,
    aer_total: u64,
    rx_queue_pkts: [u64; 16],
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
    fn tt_neuro_flush_and_evaluate(ctx: *mut TtNeuroCtx, out: *mut TtNeuroVerdictC, max_out: usize) -> usize;
    fn tt_neuro_read_telemetry(dev_id: c_int, out: *mut TtNeuroTelemetryC) -> c_int;
    fn tt_neuro_read_x540_telemetry(out_arr: *mut TtNeuroNicTelemetryC, max_out: usize) -> usize;
    fn tt_neuro_class_name(cls_id: u8) -> *const c_char;
    fn tt_neuro_feature_name(feat_idx: u32) -> *const c_char;
    fn tt_neuro_version() -> *const c_char;
}

fn c_str_to_string(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(p).to_string_lossy().into_owned() }
}

fn fmt_ip(ip: &[u8; 16], ver: u8) -> String {
    if ver == 4 {
        format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
    } else {
        format!(
            "{:02x}{:02x}:{:02x}{:02x}::{:02x}{:02x}",
            ip[0], ip[1], ip[2], ip[3], ip[14], ip[15]
        )
    }
}

fn print_help() {
    let ver = c_str_to_string(unsafe { tt_neuro_version() });
    println!(
        "tt-neuro-ctl v{ver} — Compiled Rust Orchestrator + Memory-Safe DPI + C-ABI Bridge\n\n\
         USAGE:\n  \
           tt-neuro-ctl inspect-pcap <file.pcap> [--model <path>] [--tt] [--jsonl]\n  \
           tt-neuro-ctl telemetry\n  \
           tt-neuro-ctl fuzz [--count 25000]\n  \
           tt-neuro-ctl serve-metrics [--port 9199] [--once]\n"
    );
}

fn cmd_telemetry() {
    println!("=== tt-neuro-ctl (Rust) Live Tenstorrent & Intel X540-T2 Telemetry ===");
    for dev in 0..4 {
        let mut t = TtNeuroTelemetryC::default();
        let rc = unsafe { tt_neuro_read_telemetry(dev, &mut t) };
        if rc == 0 {
            let board = c_str_to_string(t.board_type.as_ptr());
            println!(
                "  [Device {}] {:22} | Temp={:5.1} C | Power={:5.1} W | AICLK={:4.0} MHz | AER={}",
                t.dev_id, board, t.temp_c, t.power_w, t.aiclk_mhz, t.aer_total
            );
        }
    }
    let mut nics = [TtNeuroNicTelemetryC::default(); 8];
    let n_nics = unsafe { tt_neuro_read_x540_telemetry(nics.as_mut_ptr(), nics.len()) };
    for n in &nics[..n_nics] {
        let ifn = c_str_to_string(n.ifname.as_ptr());
        let bdf = c_str_to_string(n.pci_bdf.as_ptr());
        let fw = c_str_to_string(n.fw_version.as_ptr());
        let loc = c_str_to_string(n.tt_locality.as_ptr());
        let st = if n.link_up != 0 { "UP" } else { "DOWN" };
        println!(
            "  [X540 {ifn}] BDF={bdf} fw={fw} | Link={st} {}Mbps | PCIe=x{}/x{} | RSS={}q | RX={} Missed={} AER={}",
            n.link_mbps, n.pcie_width, n.pcie_max_width, n.rss_queues, n.rx_packets, n.rx_missed_errors, n.aer_total
        );
        println!("      Locality: {loc}");
    }
}

fn cmd_fuzz(count: usize) {
    let t0 = Instant::now();
    let mut state: u64 = 0x1337_CAFE_BABE_4242;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut malformed = 0usize;
    for i in 0..count {
        let len = (next_u64() % 512) as usize;
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = (next_u64() & 0xFF) as u8;
        }
        let p = parse_ethernet_packet(&buf, len as u32, i as f64 * 0.0001);
        assert!(p.payload_entropy.is_finite());
        if p.malformed {
            malformed += 1;
        }
    }
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "[rust-fuzz] Parsed {count} hostile wire frames in {ms:.2} ms ({:.1} kPkts/s) | malformed={malformed} | 0 panics, 0 unsafe",
        (count as f64 / 1000.0) / (ms / 1000.0).max(1e-6)
    );
}

fn cmd_inspect_pcap(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("Usage: tt-neuro-ctl inspect-pcap <file.pcap> [--model <path>] [--tt] [--jsonl]");
        return 1;
    }
    let pcap_path = &args[0];
    let mut model_path = "models/default.ttneuro".to_string();
    let mut use_tt = false;
    let mut jsonl = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--model" if i + 1 < args.len() => {
                model_path = args[i + 1].clone();
                i += 2;
            }
            "--tt" => {
                use_tt = true;
                i += 1;
            }
            "--jsonl" => {
                jsonl = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    let ctx = unsafe { tt_neuro_create() };
    if ctx.is_null() {
        eprintln!("[error] tt_neuro_create() failed");
        return 1;
    }

    if Path::new(&model_path).exists() {
        let c_m = CString::new(model_path.as_str()).unwrap();
        if unsafe { tt_neuro_load_model(ctx, c_m.as_ptr()) } != 0 {
            eprintln!("[warn] Failed loading {model_path}; training baseline...");
            unsafe { tt_neuro_train_synthetic(ctx, 400, 30, 2026) };
        }
    } else {
        unsafe { tt_neuro_train_synthetic(ctx, 400, 30, 2026) };
    }

    if use_tt {
        let kdir = CString::new("kernels").unwrap();
        let rc = unsafe { tt_neuro_enable_grayskull(ctx, 0, 1, kdir.as_ptr()) };
        if rc != 0 {
            eprintln!("[warn] Grayskull C-ABI backend unavailable (rc={rc}); using C++20 CPU engine");
        }
    }

    let t0 = Instant::now();
    let stats = match stream_pcap(pcap_path, |ts, raw, _parsed| {
        unsafe {
            tt_neuro_ingest_ethernet(ctx, raw.as_ptr(), raw.len(), ts);
        }
    }) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[error] stream_pcap({pcap_path}) failed: {e}");
            unsafe { tt_neuro_destroy(ctx) };
            return 1;
        }
    };
    let dpi_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    let mut verdicts = vec![TtNeuroVerdictC::default(); 65536];
    let n_flows = unsafe { tt_neuro_flush_and_evaluate(ctx, verdicts.as_mut_ptr(), verdicts.len()) };
    let eval_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let mut alerts = 0usize;
    let mut stdout = std::io::stdout().lock();
    for v in &verdicts[..n_flows] {
        if v.is_anomaly != 0 {
            alerts += 1;
            if jsonl {
                let cls = c_str_to_string(unsafe { tt_neuro_class_name(v.predicted_class) });
                let f0 = c_str_to_string(unsafe { tt_neuro_feature_name(v.top_feat_idx[0]) });
                if writeln!(
                    stdout,
                    "{{\"flow_id\":{},\"src\":\"{}:{}\",\"dst\":\"{}:{}\",\"prob\":{:.4},\"class\":\"{}\",\"top_driver\":\"{}\"}}",
                    v.flow_id, fmt_ip(&v.src_ip, v.ip_version), v.src_port,
                    fmt_ip(&v.dst_ip, v.ip_version), v.dst_port, v.anomaly_prob, cls, f0
                ).is_err() {
                    break; // Clean exit on SIGPIPE / BrokenPipe (e.g. | head)
                }
            }
        }
    }

    if !jsonl {
        let kpps = (stats.packets_read as f64 / 1000.0) / (dpi_ms / 1000.0).max(1e-6);
        println!(
            "[rust-orchestrator] PCAP={pcap_path} | Pkts={} (DNS={}, TLS={}, HTTP={}) | Rust-DPI={dpi_ms:.2}ms ({kpps:.1} kPkts/s) | Flows={n_flows} | Alerts={alerts} | Ensemble={eval_ms:.2}ms",
            stats.packets_read, stats.dns_packets, stats.tls_handshakes, stats.http_packets
        );
    }

    unsafe { tt_neuro_destroy(ctx) };
    0
}

fn build_prometheus_metrics() -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("# HELP tt_neuro_card_temp_celsius Tenstorrent card ASIC temperature\n");
    out.push_str("# TYPE tt_neuro_card_temp_celsius gauge\n");
    out.push_str("# HELP tt_neuro_card_power_watts Tenstorrent card board power\n");
    out.push_str("# TYPE tt_neuro_card_power_watts gauge\n");
    out.push_str("# HELP tt_neuro_card_aiclk_mhz Tenstorrent card AICLK frequency\n");
    out.push_str("# TYPE tt_neuro_card_aiclk_mhz gauge\n");
    out.push_str("# HELP tt_neuro_card_pcie_aer_total Tenstorrent PCIe AER error count\n");
    out.push_str("# TYPE tt_neuro_card_pcie_aer_total counter\n");
    for dev in 0..4 {
        let mut t = TtNeuroTelemetryC::default();
        if unsafe { tt_neuro_read_telemetry(dev, &mut t) } == 0 {
            let b = c_str_to_string(t.board_type.as_ptr());
            out.push_str(&format!("tt_neuro_card_temp_celsius{{device=\"{dev}\",board=\"{b}\"}} {:.2}\n", t.temp_c));
            out.push_str(&format!("tt_neuro_card_power_watts{{device=\"{dev}\",board=\"{b}\"}} {:.2}\n", t.power_w));
            out.push_str(&format!("tt_neuro_card_aiclk_mhz{{device=\"{dev}\",board=\"{b}\"}} {:.0}\n", t.aiclk_mhz));
            out.push_str(&format!("tt_neuro_card_pcie_aer_total{{device=\"{dev}\",board=\"{b}\"}} {}\n", t.aer_total));
        }
    }
    let mut nics = [TtNeuroNicTelemetryC::default(); 8];
    let n_nics = unsafe { tt_neuro_read_x540_telemetry(nics.as_mut_ptr(), nics.len()) };
    if n_nics > 0 {
        out.push_str("# HELP tt_neuro_nic_link_mbps Intel X540-T2 negotiated link speed Mbps\n");
        out.push_str("# TYPE tt_neuro_nic_link_mbps gauge\n");
        out.push_str("# HELP tt_neuro_nic_rx_packets Intel X540-T2 total RX packets\n");
        out.push_str("# TYPE tt_neuro_nic_rx_packets counter\n");
        out.push_str("# HELP tt_neuro_nic_rx_missed_errors Intel X540-T2 hardware RX missed errors\n");
        out.push_str("# TYPE tt_neuro_nic_rx_missed_errors counter\n");
        out.push_str("# HELP tt_neuro_nic_pcie_aer_total Intel X540-T2 PCIe AER error count\n");
        out.push_str("# TYPE tt_neuro_nic_pcie_aer_total counter\n");
        for n in &nics[..n_nics] {
            let ifn = c_str_to_string(n.ifname.as_ptr());
            let bdf = c_str_to_string(n.pci_bdf.as_ptr());
            out.push_str(&format!("tt_neuro_nic_link_mbps{{iface=\"{ifn}\",bdf=\"{bdf}\"}} {}\n", n.link_mbps));
            out.push_str(&format!("tt_neuro_nic_rx_packets{{iface=\"{ifn}\",bdf=\"{bdf}\"}} {}\n", n.rx_packets));
            out.push_str(&format!("tt_neuro_nic_rx_missed_errors{{iface=\"{ifn}\",bdf=\"{bdf}\"}} {}\n", n.rx_missed_errors));
            out.push_str(&format!("tt_neuro_nic_pcie_aer_total{{iface=\"{ifn}\",bdf=\"{bdf}\"}} {}\n", n.aer_total));
        }
    }
    if let Ok(load) = fs::read_to_string("/proc/loadavg") {
        if let Some(first) = load.split_whitespace().next() {
            out.push_str(&format!("tt_neuro_host_load1 {first}\n"));
        }
    }
    out
}

fn cmd_serve_metrics(args: &[String]) -> i32 {
    let mut port: u16 = 9199;
    let mut once = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" if i + 1 < args.len() => {
                port = args[i + 1].parse().unwrap_or(9199);
                i += 2;
            }
            "--once" => {
                once = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    if once {
        print!("{}", build_prometheus_metrics());
        return 0;
    }
    let addr = format!("127.0.0.1:{port}");
    let listener = match TcpListener::bind(&addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[error] bind({addr}) failed: {e}");
            return 1;
        }
    };
    println!("[tt-neuro-ctl] Prometheus metrics exporter listening on http://{addr}/metrics");
    for stream in listener.incoming().flatten() {
        let mut s = stream;
        let mut req = [0u8; 512];
        let _ = s.read(&mut req);
        let body = build_prometheus_metrics();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = s.write_all(resp.as_bytes());
    }
    0
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print_help();
        return;
    }
    let code = match args[0].as_str() {
        "telemetry" => { cmd_telemetry(); 0 }
        "fuzz" => {
            let n = args.windows(2).find(|w| w[0] == "--count").and_then(|w| w[1].parse().ok()).unwrap_or(25000);
            cmd_fuzz(n);
            0
        }
        "inspect-pcap" => cmd_inspect_pcap(&args[1..]),
        "serve-metrics" => cmd_serve_metrics(&args[1..]),
        other => {
            eprintln!("Unknown subcommand: {other}");
            print_help();
            1
        }
    };
    std::process::exit(code);
}

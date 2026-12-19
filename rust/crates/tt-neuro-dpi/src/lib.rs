//! Zero-copy, memory-safe (`#![forbid(unsafe_code)]`) L2/L3/L4/L7 Deep Packet Inspection
//! and Libpcap (.pcap) streaming engine for `tt-neuro-netsec`.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct ParsedPacket {
    pub timestamp_sec: f64,
    pub wire_len: u32,
    pub cap_len: u32,
    pub ethertype: u16,
    pub vlan_depth: u8,
    pub malformed: bool,

    pub ip_version: u8,
    pub proto: u8,
    pub ttl: u8,
    pub ip_fragmented: bool,
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],

    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
    pub tcp_window: u16,

    pub payload_offset: usize,
    pub payload_len: usize,
    pub payload_entropy: f32,
    pub payload_printable: f32,

    pub is_dns: bool,
    pub dns_is_response: bool,
    pub dns_qtype: u16,
    pub dns_label_entropy: f32,
    pub dns_max_label_len: u16,
    pub dns_qname: String,

    pub is_tls_client_hello: bool,
    pub tls_ja3_hash: u32,
    pub tls_sni: String,

    pub is_http: bool,
    pub http_partial_header: bool,
}

#[inline]
fn rd_be16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

#[inline]
fn fnv1a_32(mut h: u32, data: &[u8]) -> u32 {
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    h
}

pub fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let n = data.len().min(1500);
    let mut freq = [0u32; 256];
    for &b in &data[..n] {
        freq[b as usize] += 1;
    }
    let inv_n = 1.0f64 / (n as f64);
    let mut h = 0.0f64;
    for &c in &freq {
        if c > 0 {
            let p = (c as f64) * inv_n;
            h -= p * p.log2();
        }
    }
    h as f32
}

fn parse_dns_l7(payload: &[u8], pkt: &mut ParsedPacket) {
    if payload.len() < 12 {
        return;
    }
    let flags = match rd_be16(payload, 2) { Some(v) => v, None => return };
    let qdcount = match rd_be16(payload, 4) { Some(v) => v, None => return };
    let ancount = match rd_be16(payload, 6) { Some(v) => v, None => return };
    if qdcount == 0 || qdcount > 64 || ancount > 256 {
        return;
    }
    pkt.is_dns = true;
    pkt.dns_is_response = (flags & 0x8000) != 0;

    let mut pos = 12usize;
    let mut hops = 0usize;
    let mut visited = [false; 512];
    let mut jumped = false;
    let mut after_qname = 0usize;
    let mut qname = String::with_capacity(64);
    let mut max_lab = 0u16;

    while pos < payload.len() && hops < 64 {
        if pos < visited.len() {
            if visited[pos] {
                pkt.malformed = true;
                return; // RFC 1035 compression pointer cycle defeated!
            }
            visited[pos] = true;
        }
        let lab = payload[pos];
        if lab == 0 {
            if !jumped {
                after_qname = pos + 1;
            }
            break;
        }
        if (lab & 0xC0) == 0xC0 {
            if pos + 1 >= payload.len() {
                pkt.malformed = true;
                return;
            }
            let ptr = (((lab & 0x3F) as usize) << 8) | (payload[pos + 1] as usize);
            if ptr >= payload.len() {
                pkt.malformed = true;
                return;
            }
            if !jumped {
                after_qname = pos + 2;
                jumped = true;
            }
            pos = ptr;
            hops += 1;
            continue;
        }
        if (lab & 0xC0) != 0 {
            pkt.malformed = true;
            return;
        }
        let llen = lab as usize;
        if pos + 1 + llen > payload.len() {
            pkt.malformed = true;
            return;
        }
        if !qname.is_empty() && qname.len() < 255 {
            qname.push('.');
        }
        let slice = &payload[pos + 1..pos + 1 + llen];
        for &ch in slice.iter().take(255usize.saturating_sub(qname.len())) {
            qname.push(if ch.is_ascii_graphic() { ch as char } else { '?' });
        }
        max_lab = max_lab.max(llen as u16);
        pos += 1 + llen;
        hops += 1;
    }

    if let Some(qt) = rd_be16(payload, after_qname) {
        pkt.dns_qtype = qt;
    }
    pkt.dns_max_label_len = max_lab;
    if !qname.is_empty() {
        let prefix = qname.split('.').next().unwrap_or(&qname);
        pkt.dns_label_entropy = shannon_entropy(prefix.as_bytes());
    }
    pkt.dns_qname = qname;
}

fn parse_tls_l7(payload: &[u8], pkt: &mut ParsedPacket) {
    if payload.len() < 43 || payload[0] != 0x16 || payload[1] != 0x03 || payload[2] > 0x04 || payload[5] != 0x01 {
        return;
    }
    pkt.is_tls_client_hello = true;
    let mut ja3 = fnv1a_32(2166136261, &payload[9..11]);
    let mut pos = 43usize;
    if pos >= payload.len() { pkt.tls_ja3_hash = ja3; return; }
    let sid_len = payload[pos] as usize;
    pos += 1;
    if pos + sid_len + 2 > payload.len() { pkt.tls_ja3_hash = ja3; return; }
    pos += sid_len;

    let cs_len = match rd_be16(payload, pos) { Some(v) => v as usize, None => { pkt.tls_ja3_hash = ja3; return; } };
    pos += 2;
    if pos + cs_len > payload.len() || (cs_len & 1) != 0 { pkt.tls_ja3_hash = ja3; return; }
    ja3 = fnv1a_32(ja3, &payload[pos..pos + cs_len]);
    pos += cs_len;

    if pos >= payload.len() { pkt.tls_ja3_hash = ja3; return; }
    let comp_len = payload[pos] as usize;
    pos += 1;
    if pos + comp_len + 2 > payload.len() { pkt.tls_ja3_hash = ja3; return; }
    pos += comp_len;

    let ext_total = match rd_be16(payload, pos) { Some(v) => v as usize, None => { pkt.tls_ja3_hash = ja3; return; } };
    pos += 2;
    let ext_end = payload.len().min(pos.saturating_add(ext_total));
    let mut ext_cnt = 0u32;
    while pos + 4 <= ext_end && ext_cnt < 64 {
        let et = rd_be16(payload, pos).unwrap_or(0);
        let el = rd_be16(payload, pos + 2).unwrap_or(0) as usize;
        ja3 = fnv1a_32(ja3, &payload[pos..pos + 2]);
        pos += 4;
        if pos + el > ext_end { break; }
        if et == 0x0000 && el >= 5 {
            if let Some(nlen) = rd_be16(payload, pos + 3) {
                let nl = nlen as usize;
                if payload[pos + 2] == 0 && pos + 5 + nl <= ext_end && nl <= 255 {
                    pkt.tls_sni = String::from_utf8_lossy(&payload[pos + 5..pos + 5 + nl]).into_owned();
                }
            }
        }
        pos += el;
        ext_cnt += 1;
    }
    pkt.tls_ja3_hash = ja3;
}

fn parse_http_l7(payload: &[u8], pkt: &mut ParsedPacket) {
    if payload.len() < 12 { return; }
    let head = &payload[..payload.len().min(512)];
    let is_req = head.starts_with(b"GET ") || head.starts_with(b"POST ")
        || head.starts_with(b"HEAD ") || head.starts_with(b"PUT ")
        || head.starts_with(b"DELETE ") || head.starts_with(b"OPTIONS ");
    let is_resp = head.starts_with(b"HTTP/1.");
    if !is_req && !is_resp { return; }
    pkt.is_http = true;
    if is_req && !head.windows(4).any(|w| w == b"\r\n\r\n") {
        pkt.http_partial_header = true;
    }
}

pub fn parse_ethernet_packet(data: &[u8], wire_len: u32, ts_sec: f64) -> ParsedPacket {
    let mut pkt = ParsedPacket {
        timestamp_sec: ts_sec,
        wire_len,
        cap_len: data.len() as u32,
        ..Default::default()
    };
    if data.len() < 14 {
        pkt.malformed = true;
        return pkt;
    }
    let mut off = 12usize;
    let mut eth = rd_be16(data, off).unwrap_or(0);
    off += 2;
    while (eth == 0x8100 || eth == 0x88A8 || eth == 0x9100) && pkt.vlan_depth < 4 {
        if off + 4 > data.len() { pkt.malformed = true; return pkt; }
        eth = rd_be16(data, off + 2).unwrap_or(0);
        off += 4;
        pkt.vlan_depth += 1;
    }
    pkt.ethertype = eth;

    let mut l3_end: usize;
    if eth == 0x0800 {
        if off + 20 > data.len() { pkt.malformed = true; return pkt; }
        let ver_ihl = data[off];
        if (ver_ihl >> 4) != 4 { pkt.malformed = true; return pkt; }
        let ihl = ((ver_ihl & 0x0F) as usize) * 4;
        if ihl < 20 || off + ihl > data.len() { pkt.malformed = true; return pkt; }
        let tot = rd_be16(data, off + 2).unwrap_or(0) as usize;
        if tot < ihl { pkt.malformed = true; return pkt; }
        l3_end = data.len().min(off.saturating_add(tot));
        let frag = rd_be16(data, off + 6).unwrap_or(0);
        pkt.ip_fragmented = (frag & 0x3FFF) != 0;
        pkt.ip_version = 4;
        pkt.ttl = data[off + 8];
        pkt.proto = data[off + 9];
        pkt.src_ip[..4].copy_from_slice(&data[off + 12..off + 16]);
        pkt.dst_ip[..4].copy_from_slice(&data[off + 16..off + 20]);
        off += ihl;
    } else if eth == 0x86DD {
        if off + 40 > data.len() || (data[off] >> 4) != 6 { pkt.malformed = true; return pkt; }
        let pay_len = rd_be16(data, off + 4).unwrap_or(0) as usize;
        let mut nh = data[off + 6];
        pkt.ip_version = 6;
        pkt.ttl = data[off + 7];
        pkt.src_ip.copy_from_slice(&data[off + 8..off + 24]);
        pkt.dst_ip.copy_from_slice(&data[off + 24..off + 40]);
        off += 40;
        l3_end = data.len().min(off.saturating_add(pay_len));
        for _ in 0..8 {
            if nh == 0 || nh == 43 || nh == 60 {
                if off + 2 > l3_end { pkt.malformed = true; return pkt; }
                let next = data[off];
                let elen = ((data[off + 1] as usize) + 1) * 8;
                if off + elen > l3_end { pkt.malformed = true; return pkt; }
                off += elen;
                nh = next;
            } else if nh == 44 {
                if off + 8 > l3_end { pkt.malformed = true; return pkt; }
                pkt.ip_fragmented = true;
                nh = data[off];
                off += 8;
            } else {
                break;
            }
        }
        pkt.proto = nh;
    } else {
        return pkt;
    }

    if pkt.proto == 6 {
        if off + 20 > l3_end { pkt.malformed = true; return pkt; }
        pkt.src_port = rd_be16(data, off).unwrap_or(0);
        pkt.dst_port = rd_be16(data, off + 2).unwrap_or(0);
        let doff = ((data[off + 12] >> 4) as usize) * 4;
        if doff < 20 || off + doff > l3_end { pkt.malformed = true; return pkt; }
        pkt.tcp_flags = data[off + 13];
        pkt.tcp_window = rd_be16(data, off + 14).unwrap_or(0);
        off += doff;
    } else if pkt.proto == 17 {
        if off + 8 > l3_end { pkt.malformed = true; return pkt; }
        pkt.src_port = rd_be16(data, off).unwrap_or(0);
        pkt.dst_port = rd_be16(data, off + 2).unwrap_or(0);
        let ulen = rd_be16(data, off + 4).unwrap_or(0) as usize;
        if ulen < 8 { pkt.malformed = true; return pkt; }
        l3_end = l3_end.min(off.saturating_add(ulen));
        off += 8;
    } else if pkt.proto == 1 || pkt.proto == 58 {
        if off + 8 > l3_end { pkt.malformed = true; return pkt; }
        off += 8;
    }

    if off < l3_end {
        let pay = &data[off..l3_end];
        pkt.payload_offset = off;
        pkt.payload_len = pay.len();
        pkt.payload_entropy = shannon_entropy(pay);
        let n = pay.len().min(1500);
        let printable = pay[..n].iter().filter(|&&b| (32..=126).contains(&b) || b == b'\r' || b == b'\n' || b == b'\t').count();
        pkt.payload_printable = (printable as f32) / (n.max(1) as f32);

        if pkt.proto == 17 && (pkt.src_port == 53 || pkt.dst_port == 53) {
            parse_dns_l7(pay, &mut pkt);
        } else if pkt.proto == 6 {
            if pay.len() >= 43 && pay[0] == 0x16 && pay[1] == 0x03 {
                parse_tls_l7(pay, &mut pkt);
            } else {
                parse_http_l7(pay, &mut pkt);
            }
        }
    }
    pkt
}

#[derive(Debug, Clone, Default)]
pub struct PcapStats {
    pub packets_read: u64,
    pub bytes_read: u64,
    pub malformed: u64,
    pub dns_packets: u64,
    pub tls_handshakes: u64,
    pub http_packets: u64,
}

pub fn stream_pcap<P: AsRef<Path>, F>(path: P, mut on_pkt: F) -> io::Result<PcapStats>
where
    F: FnMut(f64, &[u8], &ParsedPacket),
{
    let file = File::open(path)?;
    let mut rdr = BufReader::with_capacity(64 * 1024, file);
    let mut gh = [0u8; 24];
    rdr.read_exact(&mut gh)?;
    let magic = u32::from_le_bytes([gh[0], gh[1], gh[2], gh[3]]);
    let (big_endian, nsec) = match magic {
        0xa1b2c3d4 => (false, false),
        0xd4c3b2a1 => (true, false),
        0xa1b23c4d => (false, true),
        0x4d3cb2a1 => (true, true),
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "Unsupported PCAP magic")),
    };

    let mut stats = PcapStats::default();
    let mut ph = [0u8; 16];
    let mut buf = Vec::with_capacity(4096);
    const MAX_SAFE_PKT: usize = 262_144;

    loop {
        match rdr.read_exact(&mut ph) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
        let u32_at = |i: usize| -> u32 {
            let b = [ph[i], ph[i + 1], ph[i + 2], ph[i + 3]];
            if big_endian { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) }
        };
        let ts_sec = u32_at(0) as f64;
        let ts_sub = u32_at(4) as f64;
        let incl_len = u32_at(8) as usize;
        let orig_len = u32_at(12);
        if incl_len > MAX_SAFE_PKT {
            stats.malformed += 1;
            break;
        }
        buf.resize(incl_len, 0);
        if rdr.read_exact(&mut buf).is_err() {
            stats.malformed += 1;
            break;
        }
        let ts = ts_sec + ts_sub * if nsec { 1e-9 } else { 1e-6 };
        let parsed = parse_ethernet_packet(&buf, orig_len.max(incl_len as u32), ts);
        stats.packets_read += 1;
        stats.bytes_read += incl_len as u64;
        if parsed.malformed { stats.malformed += 1; }
        if parsed.is_dns { stats.dns_packets += 1; }
        if parsed.is_tls_client_hello { stats.tls_handshakes += 1; }
        if parsed.is_http { stats.http_packets += 1; }
        on_pkt(ts, &buf, &parsed);
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defeats_dns_pointer_loop() {
        let mut pkt = vec![0u8; 14 + 20 + 8 + 16];
        pkt[12] = 0x08; pkt[13] = 0x00;
        pkt[14] = 0x45; pkt[17] = 44; pkt[23] = 17;
        pkt[36] = 0x00; pkt[37] = 53; pkt[39] = 24;
        pkt[46] = 0x00; pkt[47] = 1;
        pkt[54] = 0xC0; pkt[55] = 0x0C; // self-loop!
        let p = parse_ethernet_packet(&pkt, pkt.len() as u32, 1.0);
        assert!(p.malformed);
    }

    #[test]
    fn parses_vlan_ipv6_udp() {
        let mut f = vec![0u8; 14 + 4 + 40 + 8 + 16];
        f[12] = 0x81; f[13] = 0x00;
        f[16] = 0x86; f[17] = 0xDD;
        f[18] = 0x60; f[23] = 24; f[24] = 17; f[25] = 64;
        f[58] = 0x04; f[59] = 0xD2; f[60] = 0x00; f[61] = 0x35; f[63] = 24;
        let p = parse_ethernet_packet(&f, f.len() as u32, 2.0);
        assert!(!p.malformed && p.vlan_depth == 1 && p.ip_version == 6 && p.dst_port == 53);
    }

    #[test]
    fn fuzz_5000_hostile_frames_no_panic() {
        let mut state: u64 = 0xDEADBEEFCAFEBABE;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for i in 0..5000 {
            let len = (next_u64() % 256) as usize;
            let mut buf = vec![0u8; len];
            for b in &mut buf { *b = (next_u64() & 0xFF) as u8; }
            let p = parse_ethernet_packet(&buf, len as u32, i as f64 * 0.001);
            assert!(p.payload_entropy.is_finite());
        }
    }
}

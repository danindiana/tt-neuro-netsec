use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Bar, BarChart, BarGroup, Block, Borders, Cell, Paragraph, Row, Sparkline, Table, Wrap};
use ratatui::Frame;

use crate::app::{format_bytes_human, format_rate_bps, App};

pub fn draw(frame: &mut Frame, app: &App, area: Rect) {
    let th = app.theme;

    let (tot_rx_bps, tot_tx_bps, tot_rx_pps, tot_tx_pps) = app.aggregate_nic_rates();
    let up_count = app.nics.iter().filter(|n| n.link_up).count();
    let tot_missed: u64 = app.nics.iter().map(|n| n.rx_missed_errors).sum();
    let tot_crc: u64 = app.nics.iter().map(|n| n.rx_crc_errors).sum();
    let tot_aer: u64 = app.nics.iter().map(|n| n.aer_total).sum();

    let table_h = ((app.nics.len() as u16) + 3).clamp(5, 8);
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),       // Top Aggregate Fabric Summary Bar
            Constraint::Length(table_h), // Selectable Physical NIC Inventory Table
            Constraint::Min(8),          // Bottom: Selected NIC Deep Details | Live Rate Sparklines + 16q RSS
        ])
        .split(area);

    // 1. Top Aggregate Fabric Banner
    let cap_str = app
        .iface_name
        .as_deref()
        .map(|i| format!("TPACKET_V3:{i} ({}w)", app.fanout_workers))
        .unwrap_or_else(|| "Passive (--iface <nic>)".to_string());
    let err_col = if tot_missed == 0 && tot_crc == 0 && tot_aer == 0 {
        th.ok
    } else {
        th.crit
    };
    let banner = Paragraph::new(Line::from(vec![
        Span::styled(" Ports: ", Style::default().fg(th.muted)),
        Span::styled(
            format!("{up_count}/{} UP", app.nics.len()),
            Style::default()
                .fg(if up_count > 0 { th.ok } else { th.warn })
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("  │  Wire RX: ", Style::default().fg(th.muted)),
        Span::styled(
            format!("{} ({:.0} pps)", format_rate_bps(tot_rx_bps), tot_rx_pps),
            Style::default().fg(th.primary).add_modifier(Modifier::BOLD),
        ),
        Span::styled("  │  TX: ", Style::default().fg(th.muted)),
        Span::styled(
            format!("{} ({:.0} pps)", format_rate_bps(tot_tx_bps), tot_tx_pps),
            Style::default().fg(th.secondary).add_modifier(Modifier::BOLD),
        ),
        Span::styled("  │  HW Miss/CRC/AER: ", Style::default().fg(th.muted)),
        Span::styled(
            format!("{tot_missed}/{tot_crc}/{tot_aer}"),
            Style::default().fg(err_col).add_modifier(Modifier::BOLD),
        ),
        Span::styled("  │  ", Style::default().fg(th.border)),
        Span::styled(cap_str, Style::default().fg(th.accent)),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(th.primary))
            .style(Style::default().bg(th.panel_bg))
            .title(Span::styled(
                " Live NIC Hardware Telemetry & PCIe Fabric (↑/↓ or j/k to Inspect Port) ",
                Style::default().fg(th.primary).add_modifier(Modifier::BOLD),
            )),
    );
    frame.render_widget(banner, rows[0]);

    if app.nics.is_empty() {
        let empty = Paragraph::new(" No physical PCIe network interfaces discovered under /sys/class/net/*/device.")
            .style(Style::default().fg(th.muted))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(th.border))
                    .style(Style::default().bg(th.panel_bg)),
            );
        frame.render_widget(empty, rows[1]);
        return;
    }

    // 2. Selectable Physical NIC Inventory Table (responsive: 6 cols <115w, 9 cols >=115w)
    let compact_tbl = area.width < 115;
    let hdr = if compact_tbl {
        Row::new(["Interface", "Link", "IPv4 Address", "Live RX", "Live TX", "Miss/AER"])
    } else {
        Row::new([
            "Interface",
            "Driver",
            "Link",
            "IPv4 Address",
            "Live RX",
            "Live TX",
            "PCIe Bus / Width",
            "RSS / Ring",
            "Miss/AER",
        ])
    }
    .style(Style::default().fg(th.primary).add_modifier(Modifier::BOLD));

    let nic_rows: Vec<Row> = app
        .nics
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let is_sel = i == app.selected_nic;
            let is_cap = app.iface_name.as_deref() == Some(n.ifname.as_str());
            let stats = app.nic_stats.get(&n.ifname);
            let rx_r = stats.map(|s| format_rate_bps(s.rx_bps)).unwrap_or_else(|| "0 bps".into());
            let tx_r = stats.map(|s| format_rate_bps(s.tx_bps)).unwrap_or_else(|| "0 bps".into());

            let name_tag = if is_cap {
                format!("▸ {} [CAP]", n.ifname)
            } else if n.is_x540 && !compact_tbl {
                format!("{} {} [X540]", if is_sel { "▸" } else { " " }, n.ifname)
            } else {
                format!("{} {}", if is_sel { "▸" } else { " " }, n.ifname)
            };

            let link_str = if n.link_up && n.link_mbps > 0 {
                format!("UP {}M", n.link_mbps)
            } else if n.link_up {
                "UP".to_string()
            } else {
                n.operstate.to_uppercase()
            };
            let link_col = if n.link_up { th.ok } else { th.muted };
            let ip_str = if n.ipv4_addr.is_empty() { "—" } else { &n.ipv4_addr };
            let pcie_str = if n.pcie_width > 0 {
                format!("{} x{}/x{}", n.pci_bdf, n.pcie_width, n.pcie_max_width)
            } else {
                n.pci_bdf.clone()
            };
            let rss_str = if n.rss_queues > 0 {
                format!("{}q / {}", n.rss_queues, n.rx_ring_cur)
            } else if n.rx_ring_cur > 0 {
                format!("— / {}", n.rx_ring_cur)
            } else {
                "—".to_string()
            };
            let err_c = if n.rx_missed_errors == 0 && n.aer_total == 0 {
                th.ok
            } else {
                th.crit
            };

            let row_style = if is_sel {
                Style::default().bg(th.highlight_bg).fg(th.fg).add_modifier(Modifier::BOLD)
            } else {
                Style::default().bg(th.panel_bg).fg(th.fg)
            };

            let cells = if compact_tbl {
                vec![
                    Cell::from(name_tag).style(Style::default().fg(if n.is_x540 { th.primary } else { th.fg })),
                    Cell::from(link_str).style(Style::default().fg(link_col).add_modifier(Modifier::BOLD)),
                    Cell::from(ip_str).style(Style::default().fg(th.fg)),
                    Cell::from(rx_r).style(Style::default().fg(th.primary)),
                    Cell::from(tx_r).style(Style::default().fg(th.secondary)),
                    Cell::from(format!("{}/{}", n.rx_missed_errors, n.aer_total)).style(Style::default().fg(err_c)),
                ]
            } else {
                vec![
                    Cell::from(name_tag).style(Style::default().fg(if n.is_x540 { th.primary } else { th.fg })),
                    Cell::from(if n.driver.is_empty() { "—" } else { &n.driver }).style(Style::default().fg(th.muted)),
                    Cell::from(link_str).style(Style::default().fg(link_col).add_modifier(Modifier::BOLD)),
                    Cell::from(ip_str).style(Style::default().fg(th.fg)),
                    Cell::from(rx_r).style(Style::default().fg(th.primary)),
                    Cell::from(tx_r).style(Style::default().fg(th.secondary)),
                    Cell::from(pcie_str).style(Style::default().fg(th.muted)),
                    Cell::from(rss_str).style(Style::default().fg(th.accent)),
                    Cell::from(format!("{}/{}", n.rx_missed_errors, n.aer_total)).style(Style::default().fg(err_c)),
                ]
            };
            Row::new(cells).style(row_style)
        })
        .collect();

    let widths: Vec<Constraint> = if compact_tbl {
        vec![
            Constraint::Length(14),
            Constraint::Length(9),
            Constraint::Length(15),
            Constraint::Length(12),
            Constraint::Length(12),
            Constraint::Min(8),
        ]
    } else {
        vec![
            Constraint::Length(19),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(16),
            Constraint::Length(12),
            Constraint::Length(12),
            Constraint::Length(21),
            Constraint::Length(11),
            Constraint::Min(9),
        ]
    };

    let inv_table = Table::new(nic_rows, widths)
    .header(hdr)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(th.border))
            .style(Style::default().bg(th.panel_bg))
            .title(Span::styled(
                format!(" Physical PCIe Network Interfaces ({}) ", app.nics.len()),
                Style::default().fg(th.fg).add_modifier(Modifier::BOLD),
            )),
    );
    frame.render_widget(inv_table, rows[1]);

    // 3. Bottom Split: Left = Selected NIC Deep Hardware Inspector, Right = Live RX/TX Sparklines + 16q RSS
    let sel_idx = app.selected_nic.min(app.nics.len().saturating_sub(1));
    let nic = &app.nics[sel_idx];
    let st = app.nic_stats.get(&nic.ifname);

    let bottom = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(rows[2]);

    // Left: Selected NIC Deep Details
    let link_badge = if nic.link_up {
        format!(
            "UP · {} Mbps{}",
            nic.link_mbps.max(0),
            if nic.duplex.is_empty() {
                String::new()
            } else {
                format!(" ({})", nic.duplex)
            }
        )
    } else {
        format!("DOWN ({})", nic.operstate)
    };
    let rss_sym_span = if nic.rss_key_prefix.is_empty() {
        Span::styled("N/A", Style::default().fg(th.muted))
    } else if nic.rss_symmetric {
        Span::styled(
            format!("SYMMETRIC ({})", nic.rss_key_prefix),
            Style::default().fg(th.ok).add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            format!("ASYMMETRIC ({}) -> ethtool -X hkey 6d:5a:...", nic.rss_key_prefix),
            Style::default().fg(th.warn).add_modifier(Modifier::BOLD),
        )
    };

    let hw_ts_str = if nic.hw_timestamping { "YES (PTP/HW RX TS)" } else { "NO" };
    let pcie_neg = if nic.pcie_width > 0 {
        format!(
            "{} x{} (max {} x{})",
            nic.pcie_speed, nic.pcie_width, nic.pcie_max_speed, nic.pcie_max_width
        )
    } else {
        "N/A".to_string()
    };
    let pcie_col = if nic.pcie_width > 0 && nic.pcie_width < nic.pcie_max_width {
        th.warn
    } else {
        th.ok
    };
    let loc_col = if nic.shares_tt1_switch { th.warn } else { th.ok };

    let mut detail_lines = vec![
        Line::from(vec![
            Span::styled(" Interface : ", Style::default().fg(th.muted)),
            Span::styled(&nic.ifname, Style::default().fg(th.primary).add_modifier(Modifier::BOLD)),
            Span::styled(
                if nic.is_x540 { "  [Intel X540-T2 10GbE]" } else { "" },
                Style::default().fg(th.accent).add_modifier(Modifier::BOLD),
            ),
            Span::styled("   Driver: ", Style::default().fg(th.muted)),
            Span::styled(if nic.driver.is_empty() { "—" } else { &nic.driver }, Style::default().fg(th.fg)),
            Span::styled("   FW: ", Style::default().fg(th.muted)),
            Span::styled(if nic.fw_version.is_empty() { "—" } else { &nic.fw_version }, Style::default().fg(th.fg)),
        ]),
        Line::from(vec![
            Span::styled(" Link      : ", Style::default().fg(th.muted)),
            Span::styled(
                link_badge,
                Style::default()
                    .fg(if nic.link_up { th.ok } else { th.warn })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("   MTU: ", Style::default().fg(th.muted)),
            Span::styled(format!("{}", nic.mtu), Style::default().fg(th.fg)),
            Span::styled("   NUMA: ", Style::default().fg(th.muted)),
            Span::styled(
                if nic.numa_node < 0 { "0".to_string() } else { format!("{}", nic.numa_node) },
                Style::default().fg(th.fg),
            ),
        ]),
        Line::from(vec![
            Span::styled(" L2 / L3   : ", Style::default().fg(th.muted)),
            Span::styled(
                format!("MAC={}   IPv4={}", nic.mac_addr, if nic.ipv4_addr.is_empty() { "—" } else { &nic.ipv4_addr }),
                Style::default().fg(th.fg),
            ),
        ]),
        Line::from(vec![
            Span::styled(" PCIe Bus  : ", Style::default().fg(th.muted)),
            Span::styled(&nic.pci_bdf, Style::default().fg(th.secondary).add_modifier(Modifier::BOLD)),
            Span::styled("  │  ", Style::default().fg(th.border)),
            Span::styled(pcie_neg, Style::default().fg(pcie_col)),
        ]),
        Line::from(vec![
            Span::styled(" Locality  : ", Style::default().fg(th.muted)),
            Span::styled(&nic.tt_locality, Style::default().fg(loc_col)),
        ]),
        Line::from(vec![
            Span::styled(" Advisory  : ", Style::default().fg(th.muted)),
            Span::styled(&nic.pcie_advisory, Style::default().fg(th.muted)),
        ]),
        Line::from(vec![
            Span::styled(" Rings/RSS : ", Style::default().fg(th.muted)),
            Span::styled(
                format!(
                    "RX {}/{}  TX {}/{}  RSS {}/{}q  HW-TS: {}",
                    nic.rx_ring_cur, nic.rx_ring_max,
                    nic.tx_ring_cur, nic.tx_ring_max,
                    nic.rss_queues, nic.rss_queues_max,
                    hw_ts_str
                ),
                Style::default().fg(th.fg),
            ),
        ]),
        Line::from(vec![
            Span::styled(" RSS Hash  : ", Style::default().fg(th.muted)),
            rss_sym_span,
        ]),
        Line::from(vec![
            Span::styled(" RX Totals : ", Style::default().fg(th.muted)),
            Span::styled(
                format!("{} pkts  ({})", nic.rx_packets, format_bytes_human(nic.rx_bytes)),
                Style::default().fg(th.primary).add_modifier(Modifier::BOLD),
            ),
            Span::styled("   TX: ", Style::default().fg(th.muted)),
            Span::styled(
                format!("{} pkts  ({})", nic.tx_packets, format_bytes_human(nic.tx_bytes)),
                Style::default().fg(th.secondary).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled(" HW Health : ", Style::default().fg(th.muted)),
            Span::styled(
                format!(
                    "Missed={}  CRC={}  Err={}  Drop={}  AER={}",
                    nic.rx_missed_errors, nic.rx_crc_errors, nic.rx_errors, nic.rx_dropped, nic.aer_total
                ),
                Style::default()
                    .fg(if nic.rx_missed_errors == 0 && nic.rx_crc_errors == 0 && nic.aer_total == 0 {
                        th.ok
                    } else {
                        th.crit
                    })
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
    ];

    if nic.fdir_match > 0 || nic.fdir_miss > 0 || nic.is_x540 {
        detail_lines.push(Line::from(vec![
            Span::styled(" FlowDir   : ", Style::default().fg(th.muted)),
            Span::styled(
                format!("match={}  miss={}  overflow={}", nic.fdir_match, nic.fdir_miss, nic.fdir_overflow),
                Style::default().fg(th.accent),
            ),
        ]));
    }

    let detail_box = Paragraph::new(detail_lines)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(th.border_focus))
                .style(Style::default().bg(th.panel_bg))
                .title(Span::styled(
                    format!(" Port Hardware Inspector: {} ", nic.ifname),
                    Style::default().fg(th.primary).add_modifier(Modifier::BOLD),
                )),
        );
    frame.render_widget(detail_box, bottom[0]);

    // Right: Live RX/TX Wire Throughput Sparklines + 16-Queue Hardware RSS Distribution
    let has_rss_q = nic.rx_queue_pkts.iter().any(|&v| v > 0);
    let r_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(if bottom[1].height >= 14 {
            vec![
                Constraint::Length(4), // Live RX Rate Sparkline
                Constraint::Length(4), // Live TX Rate Sparkline
                Constraint::Min(6),    // 16-Queue Hardware RSS BarChart
            ]
        } else {
            vec![
                Constraint::Length(3),
                Constraint::Length(3),
                Constraint::Min(4),
            ]
        })
        .split(bottom[1]);

    let (rx_bps, tx_bps, rx_pps, tx_pps, peak_rx, peak_tx, rx_hist, tx_hist) = match st {
        Some(s) => (
            s.rx_bps,
            s.tx_bps,
            s.rx_pps,
            s.tx_pps,
            s.peak_rx_bps,
            s.peak_tx_bps,
            s.rx_kbps_hist.iter().copied().collect::<Vec<u64>>(),
            s.tx_kbps_hist.iter().copied().collect::<Vec<u64>>(),
        ),
        None => (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, Vec::new(), Vec::new()),
    };

    let rx_w = r_chunks[0].width.saturating_sub(2) as usize;
    let rx_slice = &rx_hist[rx_hist.len().saturating_sub(rx_w)..];
    let sp_rx = Sparkline::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(th.border))
                .style(Style::default().bg(th.panel_bg))
                .title(Span::styled(
                    format!(
                        " RX Wire Rate: {} ({:.0} pps | peak {}) ",
                        format_rate_bps(rx_bps),
                        rx_pps,
                        format_rate_bps(peak_rx)
                    ),
                    Style::default().fg(th.primary).add_modifier(Modifier::BOLD),
                )),
        )
        .data(rx_slice)
        .style(Style::default().fg(th.primary).bg(th.panel_bg));
    frame.render_widget(sp_rx, r_chunks[0]);

    let tx_w = r_chunks[1].width.saturating_sub(2) as usize;
    let tx_slice = &tx_hist[tx_hist.len().saturating_sub(tx_w)..];
    let sp_tx = Sparkline::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(th.border))
                .style(Style::default().bg(th.panel_bg))
                .title(Span::styled(
                    format!(
                        " TX Wire Rate: {} ({:.0} pps | peak {}) ",
                        format_rate_bps(tx_bps),
                        tx_pps,
                        format_rate_bps(peak_tx)
                    ),
                    Style::default().fg(th.secondary).add_modifier(Modifier::BOLD),
                )),
        )
        .data(tx_slice)
        .style(Style::default().fg(th.secondary).bg(th.panel_bg));
    frame.render_widget(sp_tx, r_chunks[1]);

    // 16-Queue Hardware RSS Distribution BarChart
    if has_rss_q {
        let q_count = (nic.rss_queues as usize).clamp(1, 16);
        let q_labels: Vec<String> = (0..q_count).map(|q| format!("{q:02}")).collect();
        let max_q = nic.rx_queue_pkts[..q_count].iter().copied().max().unwrap_or(1).max(1);
        let bars: Vec<Bar> = (0..q_count)
            .map(|q| {
                let raw = nic.rx_queue_pkts[q];
                // Normalize to 0..1000 so bars stay clean and value labels stay concise (k/M)
                let scaled = ((raw as f64 / max_q as f64) * 100.0).round() as u64;
                let text_val = if raw >= 1_000_000 {
                    format!("{:.1}M", raw as f64 / 1e6)
                } else if raw >= 1_000 {
                    format!("{:.0}k", raw as f64 / 1e3)
                } else {
                    format!("{raw}")
                };
                let col = if q % 2 == 0 { th.accent } else { th.primary };
                Bar::default()
                    .value(scaled)
                    .text_value(text_val)
                    .label(Line::from(q_labels[q].as_str()))
                    .style(Style::default().fg(col))
                    .value_style(Style::default().fg(th.muted))
            })
            .collect();
        let avail_w = r_chunks[2].width.saturating_sub(4) as usize;
        let bw = ((avail_w / q_count.max(1)).saturating_sub(1)).clamp(1, 4) as u16;
        let rss_chart = BarChart::default()
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(th.border))
                    .style(Style::default().bg(th.panel_bg))
                    .title(Span::styled(
                        format!(" {}-Queue Hardware RSS RX Distribution (ethtool -S) ", q_count),
                        Style::default().fg(th.accent).add_modifier(Modifier::BOLD),
                    )),
            )
            .data(BarGroup::default().bars(&bars))
            .bar_width(bw)
            .bar_gap(if bw >= 2 { 1 } else { 0 })
            .max(100)
            .style(Style::default().bg(th.panel_bg));
        frame.render_widget(rss_chart, r_chunks[2]);
    } else {
        let info = Paragraph::new(vec![
            Line::from(Span::styled(
                " Per-queue RSS hardware counters unavailable for this NIC.",
                Style::default().fg(th.muted),
            )),
            Line::from(Span::styled(
                " Select an Intel X540-T2 (ixgbe) port to view live 16-queue RSS distribution.",
                Style::default().fg(th.muted),
            )),
        ])
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(th.border))
                .style(Style::default().bg(th.panel_bg))
                .title(Span::styled(" Hardware RSS Queue Distribution ", Style::default().fg(th.muted))),
        );
        frame.render_widget(info, r_chunks[2]);
    }
}

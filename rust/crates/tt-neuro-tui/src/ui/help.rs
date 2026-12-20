use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, Wrap};
use ratatui::Frame;

use crate::app::App;

pub fn draw(frame: &mut Frame, app: &App, area: Rect) {
    let th = app.theme;
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);

    let hdr = Row::new(["Adversarial Probe", "Before", "After (v1.4)", "Status"])
        .style(Style::default().fg(th.primary).add_modifier(Modifier::BOLD));
    let rows = vec![
        Row::new(vec![
            Cell::from("P1: 10-Class Family-ID"),
            Cell::from("77.5%").style(Style::default().fg(th.warn)),
            Cell::from("100.0% (400/400)").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
            Cell::from("PASS").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
        ]),
        Row::new(vec![
            Cell::from("P2: Jittered Polymorphic C2"),
            Cell::from("100.0%"),
            Cell::from("100.0% (40/40)").style(Style::default().fg(th.ok)),
            Cell::from("PASS").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
        ]),
        Row::new(vec![
            Cell::from("P3: Stealth Type-A DNS Tunnel"),
            Cell::from("100.0%"),
            Cell::from("100.0% (40/40)").style(Style::default().fg(th.ok)),
            Cell::from("PASS").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
        ]),
        Row::new(vec![
            Cell::from("P4: 16-Bot Distributed Scan"),
            Cell::from("100.0%"),
            Cell::from("100.0% (80/80)").style(Style::default().fg(th.ok)),
            Cell::from("PASS").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
        ]),
        Row::new(vec![
            Cell::from("P5: OOD Benign 4K/CDN Burst"),
            Cell::from("100% FPR").style(Style::default().fg(th.crit)),
            Cell::from("0.0% FPR (0/100)").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
            Cell::from("PASS").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
        ]),
        Row::new(vec![
            Cell::from("P6: 13% Slow-Drift Poisoning"),
            Cell::from("+0.0400").style(Style::default().fg(th.crit)),
            Cell::from("+0.0000 FROZEN").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
            Cell::from("PASS").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
        ]),
        Row::new(vec![
            Cell::from("P7: Tiny-Pkt 443 Bypass"),
            Cell::from("Bypassed").style(Style::default().fg(th.warn)),
            Cell::from("100.0% (40/40)").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
            Cell::from("PASS").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
        ]),
        Row::new(vec![
            Cell::from("P8: Native IPv6 + 802.1Q VLAN"),
            Cell::from("Untested").style(Style::default().fg(th.muted)),
            Cell::from("100.0% (40/40)").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
            Cell::from("PASS").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
        ]),
        Row::new(vec![
            Cell::from("P9: NDSS'21 Pad+Jitter Evasion"),
            Cell::from("Untested").style(Style::default().fg(th.muted)),
            Cell::from("100.0% (40/40)").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
            Cell::from("PASS").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
        ]),
        Row::new(vec![
            Cell::from("P10: ICE Conformal+ElasticSketch"),
            Cell::from("Untested").style(Style::default().fg(th.muted)),
            Cell::from("p<0.01, 0 ovf").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
            Cell::from("PASS").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
        ]),
        Row::new(vec![
            Cell::from("Edge Batches (B=1..129 Silicon)"),
            Cell::from("Untested").style(Style::default().fg(th.muted)),
            Cell::from("10/10 PASS").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
            Cell::from("PASS").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
        ]),
        Row::new(vec![
            Cell::from("Rust DPI (#![forbid(unsafe)])"),
            Cell::from("—"),
            Cell::from("3.20M pkts/s, 0 err").style(Style::default().fg(th.primary).add_modifier(Modifier::BOLD)),
            Cell::from("PASS").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
        ]),
    ];

    let tbl = Table::new(
        rows,
        [
            Constraint::Min(26),
            Constraint::Length(10),
            Constraint::Length(19),
            Constraint::Length(6),
        ],
    )
    .header(hdr)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(th.border))
            .style(Style::default().bg(th.panel_bg))
            .title(Span::styled(" 4-Cycle Adversarial Red-Team Scorecard ", Style::default().fg(th.ok).add_modifier(Modifier::BOLD))),
    );
    frame.render_widget(tbl, cols[0]);

    let controls = vec![
        Line::from(Span::styled(" Interactive Live Stress Controls", Style::default().fg(th.primary).add_modifier(Modifier::BOLD))),
        Line::from(""),
        Line::from(vec![
            Span::styled("  [x] ", Style::default().fg(th.crit).add_modifier(Modifier::BOLD)),
            Span::raw("Inject live 10-class cyber attack wave (triggers CUSUM freeze!)"),
        ]),
        Line::from(vec![
            Span::styled("  [b] ", Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
            Span::raw("Inject 40 OOD benign 4K/CDN burst flows (verify 0% FPR live!)"),
        ]),
        Line::from(vec![
            Span::styled("  [s] ", Style::default().fg(th.warn).add_modifier(Modifier::BOLD)),
            Span::raw(format!("Cycle simulator mode (active: {})", app.sim_mode.desc())),
        ]),
        Line::from(vec![
            Span::styled("  [ / ] ", Style::default().fg(th.warn).add_modifier(Modifier::BOLD)),
            Span::raw(format!(
                "Tune anomaly threshold θ live (active: {:.2}, range 0.10..0.95)",
                app.homeostasis_theta
            )),
        ]),
        Line::from(vec![
            Span::styled("  [c] ", Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
            Span::raw("Quick live LAN / baseline calibration (4s TPACKET_V3 on --iface, saves .ttneuro)"),
        ]),
        Line::from(vec![
            Span::styled("  [d] ", Style::default().fg(th.primary).add_modifier(Modifier::BOLD)),
            Span::raw(format!("Select scanning card(s) (active: {})", app.card_mode.badge())),
        ]),
        Line::from(vec![
            Span::styled("  [5] ", Style::default().fg(th.primary).add_modifier(Modifier::BOLD)),
            Span::raw(format!(
                "NIC Telemetry & PCIe Inspector ({} physical NICs; ↑/↓ to select port)",
                app.nics.len()
            )),
        ]),
        Line::from(vec![
            Span::styled("  [e] ", Style::default().fg(th.accent).add_modifier(Modifier::BOLD)),
            Span::raw(format!("Export filtered alerts -> {}", app.export_path)),
        ]),
        Line::from(vec![
            Span::styled("  [t] ", Style::default().fg(th.secondary).add_modifier(Modifier::BOLD)),
            Span::raw(format!("Cycle color palette (active: {})", app.theme.kind.name())),
        ]),
        Line::from(vec![
            Span::styled("  [/] ", Style::default().fg(th.warn).add_modifier(Modifier::BOLD)),
            Span::raw("Filter alerts by IP, class, proto, or top feature driver"),
        ]),
        Line::from(vec![
            Span::styled("  [a] ", Style::default().fg(th.warn).add_modifier(Modifier::BOLD)),
            Span::raw("Toggle Anomalies-Only vs All Flows in Inspector"),
        ]),
        Line::from(vec![
            Span::styled("  [+/-] ", Style::default().fg(th.secondary).add_modifier(Modifier::BOLD)),
            Span::raw(format!(
                "Adjust update speed (active: {} ms / {:.1} Hz, range 50..3000 ms)",
                app.tick_interval_ms,
                app.update_hz()
            )),
        ]),
        Line::from(vec![
            Span::styled("  [Space] ", Style::default().fg(th.primary).add_modifier(Modifier::BOLD)),
            Span::raw("Pause / Resume live stream"),
        ]),
        Line::from(vec![
            Span::styled("  [r] ", Style::default().fg(th.muted).add_modifier(Modifier::BOLD)),
            Span::raw("Reset counters & alert buffer"),
        ]),
        Line::from(vec![
            Span::styled("  [q] ", Style::default().fg(th.crit).add_modifier(Modifier::BOLD)),
            Span::raw("Quit cleanly & restore terminal"),
        ]),
        Line::from(""),
        Line::from(Span::styled(" Single-Line Install:", Style::default().fg(th.primary).add_modifier(Modifier::BOLD))),
        Line::from(Span::styled(
            "  curl -fsSL https://raw.githubusercontent.com/danindiana/tt-neuro-netsec/main/install.sh | sh",
            Style::default().fg(th.secondary),
        )),
    ];
    let p = Paragraph::new(controls)
        .wrap(Wrap { trim: false })
        .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(th.border))
            .style(Style::default().bg(th.panel_bg))
            .title(Span::styled(" Live Controls & Reference ", Style::default().fg(th.accent).add_modifier(Modifier::BOLD))),
    );
    frame.render_widget(p, cols[1]);
}

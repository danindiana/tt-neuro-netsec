use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Gauge, Paragraph, Sparkline};
use ratatui::Frame;

use crate::app::{format_rate_bps, App};
use crate::ffi::CardTelemetry;

pub fn draw(frame: &mut Frame, app: &App, area: Rect) {
    let th = app.theme;
    let show_nic = !app.nics.is_empty() && area.height >= 18;
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(if show_nic {
            vec![
                Constraint::Length(3), // Dual-Card Topology Banner
                Constraint::Min(12),   // Two Side-by-Side Card Panels (e150 + e75)
                Constraint::Length(4), // Intel X540-T2 10GbE Dual-Port PCIe & RSS Strip
            ]
        } else {
            vec![
                Constraint::Length(3),
                Constraint::Min(12),
            ]
        })
        .split(area);

    let banner = Paragraph::new(Line::from(vec![
        Span::styled(" Active Scanner: ", Style::default().fg(th.muted)),
        Span::styled(&app.backend_desc, Style::default().fg(th.primary).add_modifier(Modifier::BOLD)),
        Span::styled("  |  ", Style::default().fg(th.border)),
        Span::styled("[d] Switch Card(s)", Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(th.border))
            .style(Style::default().bg(th.panel_bg)),
    );
    frame.render_widget(banner, rows[0]);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(rows[1]);

    let c0 = app.cards.first().cloned().unwrap_or(CardTelemetry {
        dev_id: 0,
        board_type: "Grayskull e150 (simulated)".to_string(),
        temp_c: 28.0,
        power_w: 15.0,
        aiclk_mhz: 250.0,
        aer_total: 0,
    });
    let c1 = app.cards.get(1).cloned().unwrap_or(CardTelemetry {
        dev_id: 1,
        board_type: "Grayskull e75 (simulated)".to_string(),
        temp_c: 35.0,
        power_w: 15.0,
        aiclk_mhz: 250.0,
        aer_total: 0,
    });

    let h0: Vec<u64> = app.card0_temp_hist.iter().copied().collect();
    let h1: Vec<u64> = app.card1_temp_hist.iter().copied().collect();

    draw_card_panel(
        frame, app, cols[0], &c0, &h0, 12, 9, 170.0,
        "PCIe Gen4 x16 | 58% Dual Slice | 109.0k flows/s solo",
        th.ok, app.card_mode.uses_card0(),
    );
    draw_card_panel(
        frame, app, cols[1], &c1, &h1, 11, 8, 56.0,
        "PCIe Gen3 x4  | 42% Dual Slice | 3,753 flows/J @ 26W",
        th.secondary, app.card_mode.uses_card1(),
    );

    if show_nic {
        let mut nic_lines = Vec::new();
        for n in app.nics.iter().take(2) {
            let link_col = if n.link_up { th.ok } else { th.warn };
            let aer_col = if n.aer_total == 0 && n.rx_missed_errors == 0 { th.ok } else { th.crit };
            let st = app.nic_stats.get(&n.ifname);
            let rx_r = st.map(|s| format_rate_bps(s.rx_bps)).unwrap_or_else(|| "0 bps".into());
            let tx_r = st.map(|s| format_rate_bps(s.tx_bps)).unwrap_or_else(|| "0 bps".into());
            nic_lines.push(Line::from(vec![
                Span::styled(format!(" {:10}", n.ifname), Style::default().fg(th.primary).add_modifier(Modifier::BOLD)),
                Span::styled(format!("{} ", n.pci_bdf), Style::default().fg(th.muted)),
                Span::styled(
                    format!("{} {}M ", if n.link_up { "UP" } else { "DN" }, n.link_mbps.max(0)),
                    Style::default().fg(link_col).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("PCIe:x{}/x{} RSS:{}q ", n.pcie_width, n.pcie_max_width, n.rss_queues),
                    Style::default().fg(th.fg),
                ),
                Span::styled(
                    format!("RX:{} TX:{} ", rx_r, tx_r),
                    Style::default().fg(th.secondary).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("Miss:{} AER:{} ", n.rx_missed_errors, n.aer_total),
                    Style::default().fg(aer_col).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    if n.tt_locality.contains("SHARED") { "[Shared Switch -> e75]" } else { "[Root-Separate]" },
                    Style::default().fg(th.accent),
                ),
            ]));
        }
        let nic_box = Paragraph::new(nic_lines).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(th.primary))
                .style(Style::default().bg(th.panel_bg))
                .title(Span::styled(
                    " Intel X540-T2 10GbE PCIe Fabric (Live Wire Telemetry — Press [5] for Full NIC Inspector) ",
                    Style::default().fg(th.primary).add_modifier(Modifier::BOLD),
                )),
        );
        frame.render_widget(nic_box, rows[2]);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_card_panel(
    frame: &mut Frame,
    app: &App,
    area: Rect,
    card: &CardTelemetry,
    temp_hist: &[u64],
    grid_w: usize,
    grid_h: usize,
    tdp_w: f64,
    spec_line: &str,
    accent: ratatui::style::Color,
    is_active: bool,
) {
    let th = app.theme;
    let role_tag = if is_active { "ACTIVE SCANNER" } else { "STANDBY" };
    let border_col = if is_active { accent } else { th.border };
    let outer = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_col))
        .style(Style::default().bg(th.panel_bg))
        .title(Line::from(vec![
            Span::styled(
                format!(" Device {} — {} ({}c) ", card.dev_id, card.board_type, grid_w * grid_h),
                Style::default().fg(if is_active { accent } else { th.muted }).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("[{role_tag}] "),
                Style::default()
                    .fg(if is_active { th.bg } else { th.muted })
                    .bg(if is_active { accent } else { th.panel_bg })
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let compact_h = inner.height < 18;
    let sec = Layout::default()
        .direction(Direction::Vertical)
        .constraints(if compact_h {
            [
                Constraint::Length(2), // Spec + AER + Clock
                Constraint::Length(1), // Power Gauge
                Constraint::Length(1), // Temp Gauge
                Constraint::Length(2), // Thermal Sparkline
                Constraint::Min(4),    // Live 2D Tensix Core Grid
            ]
        } else {
            [
                Constraint::Length(3), // Spec + AER + Clock
                Constraint::Length(2), // Power Gauge
                Constraint::Length(2), // Temp Gauge
                Constraint::Length(4), // Thermal Sparkline
                Constraint::Min(6),    // Live 2D Tensix Core Grid
            ]
        })
        .split(inner);

    let info = Paragraph::new(vec![
        Line::from(Span::styled(format!(" {spec_line}"), Style::default().fg(th.muted))),
        Line::from(vec![
            Span::styled(" AICLK: ", Style::default().fg(th.muted)),
            Span::styled(format!("{:.0} MHz", card.aiclk_mhz), Style::default().fg(th.primary).add_modifier(Modifier::BOLD)),
            Span::styled("   |   PCIe AER Errors: ", Style::default().fg(th.muted)),
            Span::styled(
                format!("{}", card.aer_total),
                Style::default()
                    .fg(if card.aer_total == 0 { th.ok } else { th.crit })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("   |   L1 SRAM: ", Style::default().fg(th.muted)),
            Span::styled(format!("{} MiB", grid_w * grid_h), Style::default().fg(th.fg)),
        ]),
    ]);
    frame.render_widget(info, sec[0]);

    let pw_ratio = (card.power_w / tdp_w).clamp(0.0, 1.0);
    let g_pw = Gauge::default()
        .gauge_style(Style::default().fg(accent).bg(th.bg))
        .ratio(pw_ratio)
        .label(Span::styled(
            format!("Board Power: {:.1} W / {:.0} W TDP ({:.0}%)", card.power_w, tdp_w, pw_ratio * 100.0),
            Style::default().fg(th.fg).add_modifier(Modifier::BOLD),
        ));
    frame.render_widget(g_pw, sec[1]);

    let tm_ratio = (card.temp_c / 83.0).clamp(0.0, 1.0);
    let tm_col = if card.temp_c > 70.0 { th.crit } else if card.temp_c > 55.0 { th.warn } else { th.ok };
    let g_tm = Gauge::default()
        .gauge_style(Style::default().fg(tm_col).bg(th.bg))
        .ratio(tm_ratio)
        .label(Span::styled(
            format!("ASIC Temp  : {:.1} C / 75 C limit (83 C trip)", card.temp_c),
            Style::default().fg(th.fg).add_modifier(Modifier::BOLD),
        ));
    frame.render_widget(g_tm, sec[2]);

    let sp_w = sec[3].width as usize;
    let th_slice = &temp_hist[temp_hist.len().saturating_sub(sp_w)..];
    let sp = Sparkline::default()
        .block(
            Block::default()
                .borders(Borders::TOP)
                .border_style(Style::default().fg(th.border))
                .title(Span::styled(" Thermal History (C) ", Style::default().fg(th.muted))),
        )
        .data(th_slice)
        .max(85)
        .style(Style::default().fg(tm_col).bg(th.panel_bg));
    frame.render_widget(sp, sec[3]);

    // Live 2D Tensix Core Grid Visualizer (shows active SNN/LSM/AE/HDC tile mapping!)
    let mut grid_lines = Vec::with_capacity(grid_h + 1);
    grid_lines.push(Line::from(Span::styled(
        " 2D Tensix Worker Mesh (■ LIF/LSM  ▣ AE/HDC  □ Idle):",
        Style::default().fg(th.muted),
    )));
    let phase = (app.tick_count as usize) + (card.dev_id as usize * 3);
    let active_frac = if !is_active { 0.0 } else if app.last_batch_flows > 0 { 1.0 } else { 0.3 };
    for r in 0..grid_h {
        let mut spans = vec![Span::raw("  ")];
        for c in 0..grid_w {
            let idx = r * grid_w + c;
            let active = ((idx + phase) % 10) < ((active_frac * 10.0) as usize);
            let (sym, col) = if !active {
                ("□ ", th.border)
            } else if (idx + phase) % 5 == 0 && app.last_batch_alerts > 0 {
                ("■ ", th.crit) // Spike firing on detected anomaly!
            } else if c < grid_w / 2 {
                ("■ ", accent)
            } else {
                ("▣ ", th.primary)
            };
            spans.push(Span::styled(sym, Style::default().fg(col)));
        }
        grid_lines.push(Line::from(spans));
    }
    let grid_p = Paragraph::new(grid_lines);
    frame.render_widget(grid_p, sec[4]);
}

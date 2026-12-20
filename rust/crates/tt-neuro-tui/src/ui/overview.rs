use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Bar, BarChart, BarGroup, Block, Borders, Cell, Gauge, Paragraph, Row, Sparkline, Table};
use ratatui::Frame;

use crate::app::{format_rate_bps, App, ATTACK_SHORT_NAMES};

pub fn draw(frame: &mut Frame, app: &App, area: Rect) {
    let th = app.theme;
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4), // Top KPI Strip
            Constraint::Min(10),   // Middle: Sparklines + Experts | 10-Class BarChart
            Constraint::Length(9), // Bottom: Recent Live Alert Feed
        ])
        .split(area);

    // 1. Top KPI Strip (6 Cards on wide terminals, 5 Cards on narrow terminals)
    let show_nic_kpi = area.width >= 116 && !app.nics.is_empty();
    let kpis = Layout::default()
        .direction(Direction::Horizontal)
        .constraints(if show_nic_kpi {
            vec![
                Constraint::Percentage(17),
                Constraint::Percentage(17),
                Constraint::Percentage(17),
                Constraint::Percentage(17),
                Constraint::Percentage(16),
                Constraint::Percentage(16),
            ]
        } else {
            vec![
                Constraint::Percentage(20),
                Constraint::Percentage(20),
                Constraint::Percentage(20),
                Constraint::Percentage(20),
                Constraint::Percentage(20),
            ]
        })
        .split(rows[0]);

    let alert_pct = if app.total_flows > 0 {
        100.0 * (app.total_alerts as f64) / (app.total_flows as f64)
    } else {
        0.0
    };
    let tot_w: f64 = app.cards.iter().map(|c| c.power_w).sum();
    let max_c: f64 = app.cards.iter().map(|c| c.temp_c).fold(0.0, f64::max);
    let tot_aer: u64 = app.cards.iter().map(|c| c.aer_total).sum();

    let render_kpi = |f: &mut Frame, r: Rect, title: &str, big: String, sub: String, col| {
        let p = Paragraph::new(vec![
            Line::from(Span::styled(big, Style::default().fg(col).add_modifier(Modifier::BOLD))),
            Line::from(Span::styled(sub, Style::default().fg(th.muted))),
        ])
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(th.border))
                .style(Style::default().bg(th.panel_bg))
                .title(Span::styled(format!(" {title} "), Style::default().fg(th.muted))),
        );
        f.render_widget(p, r);
    };

    render_kpi(
        frame, kpis[0], "Throughput",
        format!("{:.0} flows/s", app.last_flows_per_sec),
        format!("batch={} ({:.2}ms)", app.last_batch_flows, app.last_eval_ms),
        th.primary,
    );
    render_kpi(
        frame, kpis[1], "Traffic Inspected",
        format!("{} flows", app.total_flows),
        format!("{} wire pkts", app.total_packets),
        th.secondary,
    );
    render_kpi(
        frame, kpis[2], "Anomalies Caught",
        format!("{} alerts", app.total_alerts),
        format!("{:.1}% rate | last={}", alert_pct, app.last_batch_alerts),
        if app.last_batch_alerts > 0 { th.crit } else { th.ok },
    );
    render_kpi(
        frame, kpis[3], "CUSUM Homeostasis",
        if app.homeostasis_frozen { "FROZEN (GUARD)".to_string() } else { "ADAPTIVE".to_string() },
        format!("theta={:.4} | AUROC 1.0", app.homeostasis_theta),
        if app.homeostasis_frozen { th.warn } else { th.ok },
    );
    render_kpi(
        frame, kpis[4], "Tenstorrent Silicon",
        if app.cards.is_empty() { "No Card (CPU)".to_string() } else { format!("{} Cards | {:.0}W", app.cards.len(), tot_w) },
        format!("Peak {:.1}C | AER={}", max_c, tot_aer),
        if tot_aer == 0 { th.ok } else { th.crit },
    );
    if show_nic_kpi {
        let (rx_bps, tx_bps, _, _) = app.aggregate_nic_rates();
        let up_n = app.nics.iter().filter(|n| n.link_up).count();
        let nic_err: u64 = app.nics.iter().map(|n| n.rx_missed_errors + n.aer_total).sum();
        render_kpi(
            frame,
            kpis[5],
            "NIC Wire I/O [5]",
            format!("{}/{} UP | {}", up_n, app.nics.len(), format_rate_bps(rx_bps)),
            format!("TX {} | Err={}", format_rate_bps(tx_bps), nic_err),
            if nic_err == 0 && up_n > 0 { th.ok } else if nic_err > 0 { th.crit } else { th.warn },
        );
    }

    // 2. Middle Split: Left = Sparklines + 5-Expert Firing Bars, Right = 10-Class Attack BarChart
    let mid = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
        .split(rows[1]);

    let left_split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(5), Constraint::Min(7)])
        .split(mid[0]);

    let sp_w = left_split[0].width.saturating_sub(2) as usize;
    let fps_all: Vec<u64> = app.fps_hist.iter().copied().collect();
    let fps_data = &fps_all[fps_all.len().saturating_sub(sp_w)..];
    let sp_fps = Sparkline::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(th.border))
                .style(Style::default().bg(th.panel_bg))
                .title(Span::styled(" Throughput History (flows/s) ", Style::default().fg(th.primary).add_modifier(Modifier::BOLD))),
        )
        .data(fps_data)
        .style(Style::default().fg(th.primary).bg(th.panel_bg));
    frame.render_widget(sp_fps, left_split[0]);

    // 5-Expert Live Activation Gauges
    let exp_block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(th.border))
        .style(Style::default().bg(th.panel_bg))
        .title(Span::styled(" 5-Expert Neuromorphic Mean Firing ", Style::default().fg(th.accent).add_modifier(Modifier::BOLD)));
    let exp_inner = exp_block.inner(left_split[1]);
    frame.render_widget(exp_block, left_split[1]);

    let exp_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Ratio(1, 5); 5])
        .split(exp_inner);
    let exp_meta = [
        ("SNN-LIF (RISC-V)", th.ok),
        ("LSM-Res (256n)  ", th.secondary),
        ("Neuro-AE (SiLU) ", th.accent),
        ("HDC-VSA (2048D) ", th.warn),
        ("DPI-Spectral    ", th.primary),
    ];
    for (i, (label, col)) in exp_meta.iter().enumerate() {
        let p = app.expert_mean_p[i].clamp(0.0, 1.0);
        let g = Gauge::default()
            .gauge_style(Style::default().fg(*col).bg(th.bg))
            .ratio(p as f64)
            .label(Span::styled(
                format!("{label}  {:.1}%", p * 100.0),
                Style::default().fg(th.fg).add_modifier(Modifier::BOLD),
            ));
        frame.render_widget(g, exp_rows[i]);
    }

    // Right: 10-Class Cyber Attack Distribution BarChart
    let bars: Vec<Bar> = (1..=10)
        .map(|c| {
            let cnt = app.class_counts[c];
            let col = match c {
                1 | 7 => th.crit,
                2 | 9 => th.warn,
                3 | 8 => th.accent,
                4 | 10 => th.secondary,
                _ => th.primary,
            };
            Bar::default()
                .value(cnt)
                .label(Line::from(ATTACK_SHORT_NAMES[c - 1]))
                .style(Style::default().fg(col))
                .value_style(Style::default().fg(th.fg).add_modifier(Modifier::BOLD))
        })
        .collect();
    let bar_w = ((mid[1].width.saturating_sub(4)) / 10).saturating_sub(1).clamp(2, 5);
    let chart = BarChart::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(th.border))
                .style(Style::default().bg(th.panel_bg))
                .title(Span::styled(" 10-Class Cyber Attack Attribution (Live Counts) ", Style::default().fg(th.crit).add_modifier(Modifier::BOLD))),
        )
        .data(BarGroup::default().bars(&bars))
        .bar_width(bar_w)
        .bar_gap(1)
        .style(Style::default().bg(th.panel_bg));
    frame.render_widget(chart, mid[1]);

    // 3. Bottom: Recent Live Alerts Table
    let hdr = Row::new(["Time", "Flow", "Source", "Destination", "Prob", "Attack Family", "Votes", "Top Drivers"])
        .style(Style::default().fg(th.primary).add_modifier(Modifier::BOLD));

    let alert_rows: Vec<Row> = app
        .verdicts
        .iter()
        .filter(|v| v.is_anomaly)
        .take(6)
        .map(|v| {
            let prob_col = if v.anomaly_prob >= 0.85 { th.crit } else { th.warn };
            Row::new(vec![
                Cell::from(v.timestamp.clone()).style(Style::default().fg(th.muted)),
                Cell::from(format!("#{}", v.seq_id)).style(Style::default().fg(th.muted)),
                Cell::from(v.src.clone()).style(Style::default().fg(th.fg)),
                Cell::from(v.dst.clone()).style(Style::default().fg(th.fg)),
                Cell::from(format!("{:.3}", v.anomaly_prob)).style(Style::default().fg(prob_col).add_modifier(Modifier::BOLD)),
                Cell::from(v.class_name.clone()).style(Style::default().fg(th.crit).add_modifier(Modifier::BOLD)),
                Cell::from(v.vote_mask.clone()).style(Style::default().fg(th.secondary)),
                Cell::from(format!("{}, {}", v.top_features[0], v.top_features[1])).style(Style::default().fg(th.muted)),
            ])
        })
        .collect();

    let table = Table::new(
        alert_rows,
        [
            Constraint::Length(9),
            Constraint::Length(7),
            Constraint::Length(20),
            Constraint::Length(20),
            Constraint::Length(6),
            Constraint::Length(20),
            Constraint::Length(6),
            Constraint::Min(18),
        ],
    )
    .header(hdr)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(th.border))
            .style(Style::default().bg(th.panel_bg))
            .title(Span::styled(
                format!(" Live Neuromorphic Alert Stream ({}) — Press [2] for Forensics ", app.source_label),
                Style::default().fg(th.warn).add_modifier(Modifier::BOLD),
            )),
    );
    frame.render_widget(table, rows[2]);
}

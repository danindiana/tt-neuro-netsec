use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Sparkline, Table, Wrap};
use ratatui::Frame;

use crate::app::App;

pub fn draw(frame: &mut Frame, app: &App, area: Rect) {
    let th = app.theme;
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(12), // 5-Expert live sparkline grid
            Constraint::Min(9),     // Bottom: Custom RISC-V Kernel Table + Consensus Summary
        ])
        .split(area);

    // Top: 5 Expert Sparkline Cards (3 on top row, 2 on bottom row)
    let top_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[0]);
    let r1 = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Ratio(1, 3); 3])
        .split(top_rows[0]);
    let r2 = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(top_rows[1]);

    let cards = [
        (r1[0], 0, "E1: Multi-Timescale SNN-LIF", "beta={0.50,0.80,0.95} | 64->128->64", th.ok),
        (r1[1], 1, "E2: Spiking LSM Reservoir", "256n Dale's Law | rho=0.88 | Ridge", th.secondary),
        (r1[2], 2, "E3: Denoising Neuro-AE", "64->128->32->128->64 | SiLU HiFi4", th.accent),
        (r2[0], 3, "E4: 2048-D HDC / VSA", "OnlineHD Bipolar + 16 DeepAID Refs", th.warn),
        (r2[1], 4, "E5: Protocol / Spectral DPI", "Whisper DFT, Kitsune AfterImage, L7 DPI", th.primary),
    ];

    for (rect, idx, name, spec, col) in cards {
        let sp_w = rect.width.saturating_sub(2) as usize;
        let all: Vec<u64> = app.expert_hist[idx].iter().copied().collect();
        let data = &all[all.len().saturating_sub(sp_w)..];
        let sp = Sparkline::default()
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(th.border))
                    .style(Style::default().bg(th.panel_bg))
                    .title(Line::from(vec![
                        Span::styled(format!(" {name} "), Style::default().fg(col).add_modifier(Modifier::BOLD)),
                        Span::styled(format!("[{:.1}%] ", app.expert_mean_p[idx] * 100.0), Style::default().fg(th.fg)),
                    ]))
                    .title_bottom(Span::styled(format!(" {spec} "), Style::default().fg(th.muted))),
            )
            .data(data)
            .max(100)
            .style(Style::default().fg(col).bg(th.panel_bg));
        frame.render_widget(sp, rect);
    }

    // Bottom Split: Left = 4 Bare-Metal RISC-V Tensix Kernels, Right = Ensemble Consensus & CUSUM
    let bot = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(63), Constraint::Percentage(37)])
        .split(rows[1]);

    let khdr = Row::new(["RISC-V Kernel", "CBs", "e150 (108c)", "e75 (88c)", "Speedup", "PCC vs FP32"])
        .style(Style::default().fg(th.primary).add_modifier(Modifier::BOLD));
    let krows = vec![
        Row::new(vec![
            Cell::from("Fused-L1-LIF").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
            Cell::from("c_0..c_7").style(Style::default().fg(th.muted)),
            Cell::from("38.0 us").style(Style::default().fg(th.fg)),
            Cell::from("45.6 us").style(Style::default().fg(th.fg)),
            Cell::from("2.31x / 2.20x").style(Style::default().fg(th.primary).add_modifier(Modifier::BOLD)),
            Cell::from("0.9971 / 0.9980").style(Style::default().fg(th.ok)),
        ]),
        Row::new(vec![
            Cell::from("Fused-L1-LSM").style(Style::default().fg(th.secondary).add_modifier(Modifier::BOLD)),
            Cell::from("c_0..c_7").style(Style::default().fg(th.muted)),
            Cell::from("34.5 us").style(Style::default().fg(th.fg)),
            Cell::from("42.7 us").style(Style::default().fg(th.fg)),
            Cell::from("2.75x / 2.48x").style(Style::default().fg(th.primary).add_modifier(Modifier::BOLD)),
            Cell::from("0.9978 / 0.9889").style(Style::default().fg(th.ok)),
        ]),
        Row::new(vec![
            Cell::from("Fused-L1-HDC-Bipolar").style(Style::default().fg(th.warn).add_modifier(Modifier::BOLD)),
            Cell::from("c_0..c_1").style(Style::default().fg(th.muted)),
            Cell::from("140.0 us").style(Style::default().fg(th.fg)),
            Cell::from("167.9 us").style(Style::default().fg(th.fg)),
            Cell::from("2.04x / 2.08x").style(Style::default().fg(th.primary).add_modifier(Modifier::BOLD)),
            Cell::from("1.000000 EXACT").style(Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
        ]),
        Row::new(vec![
            Cell::from("Fused-L1-AE-SqErr").style(Style::default().fg(th.accent).add_modifier(Modifier::BOLD)),
            Cell::from("c_0..c_5").style(Style::default().fg(th.muted)),
            Cell::from("26.0 us").style(Style::default().fg(th.fg)),
            Cell::from("31.9 us").style(Style::default().fg(th.fg)),
            Cell::from("1.89x / 1.84x").style(Style::default().fg(th.primary).add_modifier(Modifier::BOLD)),
            Cell::from("0.999624").style(Style::default().fg(th.ok)),
        ]),
    ];

    let ktbl = Table::new(
        krows,
        [
            Constraint::Length(21),
            Constraint::Length(8),
            Constraint::Length(11),
            Constraint::Length(10),
            Constraint::Length(13),
            Constraint::Min(14),
        ],
    )
    .header(khdr)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(th.border))
            .style(Style::default().bg(th.panel_bg))
            .title(Span::styled(" 4 Bare-Metal RISC-V Tensix Fused L1 Kernels ", Style::default().fg(th.ok).add_modifier(Modifier::BOLD))),
    );
    frame.render_widget(ktbl, bot[0]);

    let tot_a = app.total_alerts.max(1) as f64;
    let sk = app.sketch_stats;
    let heavy_pct = if sk.total_pkts > 0 {
        100.0 * (sk.heavy_pkts as f64) / (sk.total_pkts as f64)
    } else {
        0.0
    };
    let cons_lines = vec![
        Line::from(vec![
            Span::styled(" 5/5 Unanimous   : ", Style::default().fg(th.muted)),
            Span::styled(
                format!("{} ({:.1}%)", app.votes_unanimous_5, 100.0 * app.votes_unanimous_5 as f64 / tot_a),
                Style::default().fg(th.crit).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled(" 3-4/5 Majority  : ", Style::default().fg(th.muted)),
            Span::styled(
                format!("{} ({:.1}%)", app.votes_majority_3_4, 100.0 * app.votes_majority_3_4 as f64 / tot_a),
                Style::default().fg(th.warn).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled(" 1-2/5 Specialist: ", Style::default().fg(th.muted)),
            Span::styled(
                format!("{} ({:.1}%)", app.votes_specialist_1_2, 100.0 * app.votes_specialist_1_2 as f64 / tot_a),
                Style::default().fg(th.secondary).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled(" Conformal Drift : ", Style::default().fg(th.muted)),
            Span::styled(
                format!("{} uncertain | {} fast-OK", app.total_drift_uncertain, app.total_fast_path_screened),
                Style::default().fg(if app.total_drift_uncertain > 0 { th.warn } else { th.ok }).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled(" Elastic Sketch  : ", Style::default().fg(th.muted)),
            Span::styled(
                format!(
                    "{} eleph ({:.0}% hvy, top {}p) | {} evict",
                    sk.active_elephants, heavy_pct, sk.top_elephant_pkts, sk.ostracisms
                ),
                Style::default().fg(th.primary).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled(" CUSUM Guard     : ", Style::default().fg(th.muted)),
            Span::styled(
                if app.homeostasis_frozen { "FROZEN (Poisoning Immune)" } else { "ADAPTIVE (+/-0.025 env)" },
                Style::default().fg(if app.homeostasis_frozen { th.warn } else { th.ok }).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled(" Active Theta    : ", Style::default().fg(th.muted)),
            Span::styled(format!("{:.4}", app.homeostasis_theta), Style::default().fg(th.primary).add_modifier(Modifier::BOLD)),
        ]),
    ];
    let cons = Paragraph::new(cons_lines)
        .wrap(Wrap { trim: false })
        .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(th.border))
            .style(Style::default().bg(th.panel_bg))
            .title(Span::styled(" Meta-Arbiter Consensus & CUSUM ", Style::default().fg(th.accent).add_modifier(Modifier::BOLD))),
    );
    frame.render_widget(cons, bot[1]);
}

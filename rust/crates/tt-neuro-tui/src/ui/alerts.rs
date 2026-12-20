use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Gauge, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

use crate::app::App;

pub fn draw(frame: &mut Frame, app: &App, area: Rect) {
    let th = app.theme;
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(68), Constraint::Percentage(32)])
        .split(area);

    let list = app.filtered_verdicts();
    let sel = if list.is_empty() { 0 } else { app.selected_row.min(list.len() - 1) };

    // Left: Scrollable, Filterable Alert Table
    let hdr = Row::new(["#", "Time", "Proto", "Source", "Destination", "Prob", "Class", "Votes"])
        .style(Style::default().fg(th.primary).add_modifier(Modifier::BOLD));

    let rows: Vec<Row> = list
        .iter()
        .map(|v| {
            let cls_col = if v.is_anomaly { th.crit } else { th.ok };
            let pr_col = if v.anomaly_prob >= 0.85 {
                th.crit
            } else if v.is_anomaly {
                th.warn
            } else {
                th.ok
            };
            Row::new(vec![
                Cell::from(format!("{}", v.seq_id)).style(Style::default().fg(th.muted)),
                Cell::from(v.timestamp.clone()).style(Style::default().fg(th.muted)),
                Cell::from(v.proto.clone()).style(Style::default().fg(th.secondary)),
                Cell::from(v.src.clone()).style(Style::default().fg(th.fg)),
                Cell::from(v.dst.clone()).style(Style::default().fg(th.fg)),
                Cell::from(format!("{:.3}", v.anomaly_prob)).style(Style::default().fg(pr_col).add_modifier(Modifier::BOLD)),
                Cell::from(v.class_name.clone()).style(Style::default().fg(cls_col).add_modifier(Modifier::BOLD)),
                Cell::from(v.vote_mask.clone()).style(Style::default().fg(th.accent)),
            ])
        })
        .collect();

    let mode_tag = if app.anomalies_only { "ANOMALIES ONLY" } else { "ALL FLOWS" };
    let filter_tag = if app.search_query.is_empty() {
        String::new()
    } else {
        format!(" | filter='{}'", app.search_query)
    };
    let table = Table::new(
        rows,
        [
            Constraint::Length(5),
            Constraint::Length(8),
            Constraint::Length(5),
            Constraint::Length(18),
            Constraint::Length(18),
            Constraint::Length(5),
            Constraint::Min(19),
            Constraint::Length(5),
        ],
    )
    .header(hdr)
    .row_highlight_style(Style::default().bg(th.highlight_bg).add_modifier(Modifier::BOLD))
    .highlight_symbol("▸ ")
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(th.border_focus))
            .style(Style::default().bg(th.panel_bg))
            .title(Span::styled(
                format!(" Flow & Alert Inspector [{mode_tag}{filter_tag}] ({}) ", list.len()),
                Style::default().fg(th.primary).add_modifier(Modifier::BOLD),
            )),
    );

    let mut state = TableState::default();
    if !list.is_empty() {
        state.select(Some(sel));
    }
    frame.render_stateful_widget(table, cols[0], &mut state);

    // Right: Deep Forensics Drill-Down Panel
    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(10), // Flow Metadata + TRANSCENDENT Conformal ICE
            Constraint::Length(11), // 5-Expert Probability Breakdown
            Constraint::Min(6),     // DeepAID Counterfactual Top-3 Feature Provenance
        ])
        .split(cols[1]);

    if let Some(v) = list.get(sel) {
        let meta = Paragraph::new(vec![
            Line::from(vec![
                Span::styled("Flow ID : ", Style::default().fg(th.muted)),
                Span::styled(format!("#{} ({})", v.seq_id, v.proto), Style::default().fg(th.fg).add_modifier(Modifier::BOLD)),
            ]),
            Line::from(vec![
                Span::styled("Source  : ", Style::default().fg(th.muted)),
                Span::styled(&v.src, Style::default().fg(th.primary)),
            ]),
            Line::from(vec![
                Span::styled("Dest    : ", Style::default().fg(th.muted)),
                Span::styled(&v.dst, Style::default().fg(th.secondary)),
            ]),
            Line::from(vec![
                Span::styled("Verdict : ", Style::default().fg(th.muted)),
                Span::styled(
                    format!("{} (p={:.4})", v.class_name, v.anomaly_prob),
                    Style::default().fg(if v.is_anomaly { th.crit } else { th.ok }).add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("Votes   : ", Style::default().fg(th.muted)),
                Span::styled(format!("[{}] (S/L/A/H/D)", v.vote_mask), Style::default().fg(th.accent)),
            ]),
            Line::from(vec![
                Span::styled("ICE p/c : ", Style::default().fg(th.muted)),
                Span::styled(
                    format!("p={:.3} c={:.2} ", v.conformal_p_val, v.conformal_conf),
                    Style::default().fg(if v.drift_uncertain { th.warn } else { th.primary }).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    if v.drift_uncertain { "[DRIFT?]" } else if v.fast_path_screened { "[FAST-OK]" } else { "[CONF]" },
                    Style::default().fg(if v.drift_uncertain { th.warn } else { th.ok }).add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("Time    : ", Style::default().fg(th.muted)),
                Span::styled(&v.timestamp, Style::default().fg(th.fg)),
            ]),
        ])
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(th.border))
                .style(Style::default().bg(th.panel_bg))
                .title(Span::styled(" Selected Flow Forensics ", Style::default().fg(th.warn).add_modifier(Modifier::BOLD))),
        );
        frame.render_widget(meta, right[0]);

        let gblock = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(th.border))
            .style(Style::default().bg(th.panel_bg))
            .title(Span::styled(" 5-Expert Calibrated Probabilities ", Style::default().fg(th.accent).add_modifier(Modifier::BOLD)));
        let ginner = gblock.inner(right[1]);
        frame.render_widget(gblock, right[1]);

        let grows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Ratio(1, 5); 5])
            .split(ginner);
        let specs = [
            ("SNN-LIF     ", v.p_snn, th.ok),
            ("LSM-Reservoir", v.p_lsm, th.secondary),
            ("Neuro-AE    ", v.p_ae, th.accent),
            ("HDC-VSA     ", v.p_hdc, th.warn),
            ("DPI-Spectral", v.p_dpi, th.crit),
        ];
        for (i, (nm, val, col)) in specs.iter().enumerate() {
            let r = val.clamp(0.0, 1.0);
            let g = Gauge::default()
                .gauge_style(Style::default().fg(*col).bg(th.bg))
                .ratio(r as f64)
                .label(Span::styled(
                    format!("{nm}  {:.3}", r),
                    Style::default().fg(th.fg).add_modifier(Modifier::BOLD),
                ));
            frame.render_widget(g, grows[i]);
        }

        let fmt_delta = |d: f32| -> String {
            if d >= 0.0 { format!("+{d:.1}σ") } else { format!("{d:.1}σ") }
        };
        let drv = Paragraph::new(vec![
            Line::from(vec![
                Span::styled(" 1. ", Style::default().fg(th.crit).add_modifier(Modifier::BOLD)),
                Span::styled(&v.top_features[0], Style::default().fg(th.fg).add_modifier(Modifier::BOLD)),
                Span::styled(format!(" ({})", fmt_delta(v.top_feature_deltas[0])), Style::default().fg(th.crit)),
            ]),
            Line::from(vec![
                Span::styled(" 2. ", Style::default().fg(th.warn).add_modifier(Modifier::BOLD)),
                Span::styled(&v.top_features[1], Style::default().fg(th.fg)),
                Span::styled(format!(" ({})", fmt_delta(v.top_feature_deltas[1])), Style::default().fg(th.warn)),
            ]),
            Line::from(vec![
                Span::styled(" 3. ", Style::default().fg(th.secondary).add_modifier(Modifier::BOLD)),
                Span::styled(&v.top_features[2], Style::default().fg(th.muted)),
                Span::styled(format!(" ({})", fmt_delta(v.top_feature_deltas[2])), Style::default().fg(th.secondary)),
            ]),
            Line::from(Span::styled(
                format!(" Counterfactual vs benign ref#{}  |  [e] JSONL", v.deepaid_ref_proto),
                Style::default().fg(th.muted),
            )),
        ])
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(th.border))
                .style(Style::default().bg(th.panel_bg))
                .title(Span::styled(" DeepAID Counterfactual Drivers ", Style::default().fg(th.secondary).add_modifier(Modifier::BOLD))),
        );
        frame.render_widget(drv, right[2]);
    } else {
        let empty = Paragraph::new(" No flows match current filter.\n Press [a] to show all flows or [Esc] to clear filter.")
            .wrap(Wrap { trim: false })
            .style(Style::default().fg(th.muted))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(th.border))
                    .style(Style::default().bg(th.panel_bg))
                    .title(" Selected Flow Forensics "),
            );
        frame.render_widget(empty, cols[1]);
    }
}

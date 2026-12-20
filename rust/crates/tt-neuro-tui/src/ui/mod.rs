pub mod alerts;
pub mod experts;
pub mod help;
pub mod nics;
pub mod overview;
pub mod silicon;
pub mod svg_export;

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Tabs};
use ratatui::Frame;

use crate::app::{ActiveTab, App};

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let th = app.theme;

    // Paint full background
    frame.render_widget(Block::default().style(Style::default().bg(th.bg)), area);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Top header + tabs
            Constraint::Min(10),   // Main content
            Constraint::Length(2), // Status + keybindings footer
        ])
        .split(area);

    draw_header(frame, app, chunks[0]);

    match app.tab {
        ActiveTab::Overview => overview::draw(frame, app, chunks[1]),
        ActiveTab::Alerts => alerts::draw(frame, app, chunks[1]),
        ActiveTab::Experts => experts::draw(frame, app, chunks[1]),
        ActiveTab::Silicon => silicon::draw(frame, app, chunks[1]),
        ActiveTab::Nics => nics::draw(frame, app, chunks[1]),
        ActiveTab::AuditHelp => help::draw(frame, app, chunks[1]),
    }

    draw_footer(frame, app, chunks[2]);

    if app.show_help_overlay {
        draw_help_modal(frame, app, area);
    }
}

fn draw_header(frame: &mut Frame, app: &App, area: Rect) {
    let th = app.theme;
    let compact = area.width < 114;
    let right_w = if compact { 26 } else { 42 };
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(36), Constraint::Length(right_w)])
        .split(area);

    let tab_labels = if compact {
        ["1:OV", "2:Alrt", "3:Exp", "4:TT", "5:NIC", "6:Aud"]
    } else {
        ["1:Overview", "2:Alerts", "3:Experts", "4:Silicon", "5:NICs", "6:Audit"]
    };
    let titles: Vec<Line> = tab_labels
        .iter()
        .map(|t| Line::from(Span::styled(*t, Style::default().fg(th.fg))))
        .collect();

    let badge = app.card_mode.badge();
    let tabs = Tabs::new(titles)
        .select(app.tab as usize)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(th.border_focus))
                .style(Style::default().bg(th.panel_bg))
                .title(Line::from(vec![
                    Span::styled(" tt-neuro-netsec ", Style::default().fg(th.primary).add_modifier(Modifier::BOLD)),
                    Span::styled(format!("v{} ", app.version), Style::default().fg(th.muted)),
                    Span::styled(
                        format!("[{badge}] "),
                        Style::default()
                            .fg(if app.grayskull_active { th.ok } else { th.warn })
                            .add_modifier(Modifier::BOLD),
                    ),
                ])),
        )
        .highlight_style(
            Style::default()
                .fg(th.bg)
                .bg(th.primary)
                .add_modifier(Modifier::BOLD),
        )
        .divider(Span::styled(" │ ", Style::default().fg(th.border)));
    frame.render_widget(tabs, cols[0]);

    let state_span = if app.paused {
        Span::styled(" PAUSED ", Style::default().fg(th.bg).bg(th.warn).add_modifier(Modifier::BOLD))
    } else {
        Span::styled(" LIVE ", Style::default().fg(th.bg).bg(th.ok).add_modifier(Modifier::BOLD))
    };
    let homeo_span = if app.homeostasis_frozen {
        Span::styled(
            if compact {
                format!(" LOCK θ={:.2} ", app.homeostasis_theta)
            } else {
                format!(" CUSUM:LOCK θ={:.2} ", app.homeostasis_theta)
            },
            Style::default().fg(th.bg).bg(th.crit).add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            if compact {
                format!(" ADPT θ={:.2} ", app.homeostasis_theta)
            } else {
                format!(" CUSUM:ADPT θ={:.2} ", app.homeostasis_theta)
            },
            Style::default().fg(th.ok).add_modifier(Modifier::BOLD),
        )
    };
    let mut right_spans = vec![state_span, Span::raw(" "), homeo_span];
    if !compact {
        right_spans.push(Span::styled(
            format!(" [{}]", app.theme.kind.name()),
            Style::default().fg(th.muted),
        ));
    }
    let right_line = Line::from(right_spans);
    let right_box = Paragraph::new(right_line).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(th.border))
            .style(Style::default().bg(th.panel_bg))
            .title(Span::styled(
                format!(" Status · {}ms ({:.1}Hz) ", app.tick_interval_ms, app.update_hz()),
                Style::default().fg(th.muted),
            )),
    );
    frame.render_widget(right_box, cols[1]);
}

fn draw_footer(frame: &mut Frame, app: &App, area: Rect) {
    let th = app.theme;
    let status = if app.search_mode {
        Line::from(vec![
            Span::styled(" FILTER / ", Style::default().fg(th.bg).bg(th.primary).add_modifier(Modifier::BOLD)),
            Span::styled(format!(" {}_", app.search_query), Style::default().fg(th.fg).add_modifier(Modifier::BOLD)),
            Span::styled("   (Enter: apply | Esc: clear)", Style::default().fg(th.muted)),
        ])
    } else {
        Line::from(vec![
            Span::styled(" ▸ ", Style::default().fg(th.primary)),
            Span::styled(&app.status_banner, Style::default().fg(th.fg)),
        ])
    };
    let keys = Line::from(vec![
        Span::styled(" [1-6/Tab]", Style::default().fg(th.primary).add_modifier(Modifier::BOLD)),
        Span::styled(" Views  ", Style::default().fg(th.muted)),
        Span::styled("[x]", Style::default().fg(th.crit).add_modifier(Modifier::BOLD)),
        Span::styled(" Wave  ", Style::default().fg(th.muted)),
        Span::styled("[b]", Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
        Span::styled(" Benign  ", Style::default().fg(th.muted)),
        Span::styled(
            "[s]",
            Style::default()
                .fg(match app.sim_mode {
                    crate::app::SimMode::All => th.warn,
                    crate::app::SimMode::BenignOnly => th.ok,
                    crate::app::SimMode::Idle => th.muted,
                })
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(app.sim_mode.footer_tag(), Style::default().fg(th.muted)),
        Span::styled("[/]", Style::default().fg(th.secondary).add_modifier(Modifier::BOLD)),
        Span::styled(" Filter  ", Style::default().fg(th.muted)),
        Span::styled("[a]", Style::default().fg(th.warn).add_modifier(Modifier::BOLD)),
        Span::styled(" All/Anom  ", Style::default().fg(th.muted)),
        Span::styled("[e]", Style::default().fg(th.accent).add_modifier(Modifier::BOLD)),
        Span::styled(" Export  ", Style::default().fg(th.muted)),
        Span::styled("[[]]", Style::default().fg(th.warn).add_modifier(Modifier::BOLD)),
        Span::styled(" θ  ", Style::default().fg(th.muted)),
        Span::styled("[c]", Style::default().fg(th.ok).add_modifier(Modifier::BOLD)),
        Span::styled(" Cal  ", Style::default().fg(th.muted)),
        Span::styled("[d]", Style::default().fg(th.primary).add_modifier(Modifier::BOLD)),
        Span::styled(" Card  ", Style::default().fg(th.muted)),
        Span::styled("[t]", Style::default().fg(th.primary).add_modifier(Modifier::BOLD)),
        Span::styled(" Theme  ", Style::default().fg(th.muted)),
        Span::styled("[+/-]", Style::default().fg(th.secondary).add_modifier(Modifier::BOLD)),
        Span::styled(" Spd  ", Style::default().fg(th.muted)),
        Span::styled("[Space]", Style::default().fg(th.warn).add_modifier(Modifier::BOLD)),
        Span::styled(" Pause  ", Style::default().fg(th.muted)),
        Span::styled("[q]", Style::default().fg(th.crit).add_modifier(Modifier::BOLD)),
        Span::styled(" Quit", Style::default().fg(th.muted)),
    ]);

    let p = Paragraph::new(vec![status, keys]).style(Style::default().bg(th.bg));
    frame.render_widget(p, area);
}

fn draw_help_modal(frame: &mut Frame, app: &App, area: Rect) {
    let th = app.theme;
    let w = area.width.min(68);
    let h = area.height.min(23);
    let popup = Rect::new(
        area.x + area.width.saturating_sub(w) / 2,
        area.y + area.height.saturating_sub(h) / 2,
        w,
        h,
    );
    frame.render_widget(Clear, popup);
    let lines = vec![
        Line::from(Span::styled("  tt-neuro-tui Keyboard Shortcuts", Style::default().fg(th.primary).add_modifier(Modifier::BOLD))),
        Line::from(""),
        Line::from("  1..6 / Tab / Shift+Tab  Switch views (Overview, Alerts, Experts, Silicon, NICs, Audit)"),
        Line::from("  j/k or Up/Down          Navigate alerts (Tab 2) or select NIC port (Tab 5)"),
        Line::from("  /                       Filter alerts by IP, class, or driver"),
        Line::from("  a                       Toggle Anomalies-Only vs All Flows"),
        Line::from("  x                       Inject live 10-class cyber attack wave"),
        Line::from("  b                       Inject OOD benign 4K/CDN burst (0% FPR test)"),
        Line::from("  s                       Cycle simulator mode: All -> BenignOnly -> Idle"),
        Line::from("  [ / ]                   Lower / raise anomaly threshold θ (0.10..0.95)"),
        Line::from("  c                       Quick live LAN / baseline recalibration (saves .ttneuro)"),
        Line::from("  d                       Select scanning card(s): Dual 196c / Card 0 e150 / Card 1 e75 / CPU"),
        Line::from("  e                       Export filtered alerts to JSONL"),
        Line::from("  t                       Cycle theme (Tenstorrent/Cyberpunk/Phosphor/Dracula/Nord)"),
        Line::from("  + / -                   Increase / decrease live update speed (50ms..3000ms)"),
        Line::from("  Space                   Pause / resume live streaming ticks"),
        Line::from("  r                       Reset cumulative telemetry counters"),
        Line::from("  ? / Esc                 Toggle or close this help overlay"),
        Line::from("  q / Ctrl+C              Clean exit & restore terminal"),
    ];
    let modal = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(th.primary))
            .style(Style::default().bg(th.panel_bg).fg(th.fg))
            .title(Span::styled(" Help Overlay ", Style::default().fg(th.accent).add_modifier(Modifier::BOLD))),
    );
    frame.render_widget(modal, popup);
}

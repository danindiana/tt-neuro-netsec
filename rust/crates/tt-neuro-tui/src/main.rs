mod app;
mod cli;
mod ffi;
mod theme;
mod ui;

use std::io;
use std::time::{Duration, Instant};

use anyhow::Result;
use clap::Parser;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen};
use ratatui::backend::{CrosstermBackend, TestBackend};
use ratatui::Terminal;

use crate::app::{ActiveTab, App};
use crate::cli::Cli;

fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), LeaveAlternateScreen);
}

struct TerminalGuard;
impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal();
    }
}

fn run_headless_render_check(app: &mut App) -> Result<()> {
    let sizes = [(80, 24), (100, 30), (120, 36), (160, 45)];
    app.step_tick(true);
    app.inject_benign_cdn_burst();
    for &(w, h) in &sizes {
        for &tab in &ActiveTab::ALL {
            app.tab = tab;
            let backend = TestBackend::new(w, h);
            let mut term = Terminal::new(backend)?;
            term.draw(|f| ui::draw(f, app))?;
        }
    }
    println!(
        "[tt-neuro-tui] Headless render check PASSED across {} sizes x {} tabs = {} layouts (0 panics) | Backend: {}",
        sizes.len(),
        ActiveTab::ALL.len(),
        sizes.len() * ActiveTab::ALL.len(),
        app.backend_desc
    );
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut app = App::new(&cli)?;

    if cli.check_render {
        return run_headless_render_check(&mut app);
    }
    if let Some(ref dir) = cli.export_svg {
        ui::svg_export::export_all_screenshots(&mut app, dir)?;
        println!("[tt-neuro-tui] Exported 6 crisp Ratatui SVG screenshots -> {dir}/");
        return Ok(());
    }

    // Install panic hook so terminal is NEVER left in raw mode on unexpected panic
    let orig_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal();
        orig_hook(info);
    }));

    if let Err(e) = enable_raw_mode() {
        anyhow::bail!(
            "Failed to enable terminal raw mode ({e}). Run tt-neuro-tui in an interactive TTY, or pass --check-render / --export-svg <dir> for headless mode."
        );
    }
    let _guard = TerminalGuard;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let mut last_tick = Instant::now();

    let run_res: Result<()> = (|| {
        loop {
            terminal.draw(|f| ui::draw(f, &app))?;

            let tick_rate = Duration::from_millis(app.tick_interval_ms.max(50));
            let timeout = tick_rate.saturating_sub(last_tick.elapsed());
            if event::poll(timeout)? {
                if let Event::Key(key) = event::read()? {
                    if key.kind != KeyEventKind::Press {
                        continue;
                    }
                    if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                        break;
                    }

                    if app.search_mode {
                        match key.code {
                            KeyCode::Enter => {
                                app.search_mode = false;
                                app.clamp_selection();
                                app.status_banner = format!("Filter applied: '{}'", app.search_query);
                            }
                            KeyCode::Esc => {
                                app.search_mode = false;
                                app.search_query.clear();
                                app.clamp_selection();
                                app.status_banner = "Filter cleared.".to_string();
                            }
                            KeyCode::Backspace => {
                                app.search_query.pop();
                                app.clamp_selection();
                            }
                            KeyCode::Char(c) => {
                                app.search_query.push(c);
                                app.clamp_selection();
                            }
                            _ => {}
                        }
                        continue;
                    }

                    if app.show_help_overlay {
                        if matches!(key.code, KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q')) {
                            app.show_help_overlay = false;
                        }
                        continue;
                    }

                    match key.code {
                        KeyCode::Char('q') => break,
                        KeyCode::Char('?') => app.show_help_overlay = !app.show_help_overlay,
                        KeyCode::Esc => {
                            if !app.search_query.is_empty() {
                                app.search_query.clear();
                                app.clamp_selection();
                                app.status_banner = "Filter cleared.".to_string();
                            }
                        }
                        KeyCode::Char('1') => app.tab = ActiveTab::Overview,
                        KeyCode::Char('2') => app.tab = ActiveTab::Alerts,
                        KeyCode::Char('3') => app.tab = ActiveTab::Experts,
                        KeyCode::Char('4') => app.tab = ActiveTab::Silicon,
                        KeyCode::Char('5') => app.tab = ActiveTab::Nics,
                        KeyCode::Char('6') => app.tab = ActiveTab::AuditHelp,
                        KeyCode::Tab | KeyCode::Right => app.tab = app.tab.next(),
                        KeyCode::BackTab | KeyCode::Left => app.tab = app.tab.prev(),
                        KeyCode::Down | KeyCode::Char('j') => {
                            if app.tab == ActiveTab::Nics {
                                app.nic_select_next();
                            } else {
                                let len = app.filtered_verdicts().len();
                                if len > 0 && app.selected_row + 1 < len {
                                    app.selected_row += 1;
                                }
                            }
                        }
                        KeyCode::Up | KeyCode::Char('k') => {
                            if app.tab == ActiveTab::Nics {
                                app.nic_select_prev();
                            } else {
                                app.selected_row = app.selected_row.saturating_sub(1);
                            }
                        }
                        KeyCode::PageDown => {
                            let len = app.filtered_verdicts().len();
                            if len > 0 {
                                app.selected_row = (app.selected_row + 10).min(len - 1);
                            }
                        }
                        KeyCode::PageUp => {
                            app.selected_row = app.selected_row.saturating_sub(10);
                        }
                        KeyCode::Char(' ') => {
                            app.paused = !app.paused;
                            app.status_banner = if app.paused {
                                "Stream PAUSED (press Space to resume).".to_string()
                            } else {
                                "Stream RESUMED.".to_string()
                            };
                        }
                        KeyCode::Char('x') => {
                            app.step_tick(true);
                            app.clamp_selection();
                        }
                        KeyCode::Char('b') => {
                            app.inject_benign_cdn_burst();
                            app.clamp_selection();
                        }
                        KeyCode::Char('a') => {
                            app.anomalies_only = !app.anomalies_only;
                            app.clamp_selection();
                            app.status_banner = if app.anomalies_only {
                                "Inspector filter: ANOMALIES ONLY".to_string()
                            } else {
                                "Inspector filter: ALL FLOWS (benign + anomalies)".to_string()
                            };
                        }
                        KeyCode::Char('/') => {
                            app.tab = ActiveTab::Alerts;
                            app.search_mode = true;
                        }
                        KeyCode::Char('e') => app.export_alerts_jsonl(),
                        KeyCode::Char('t') => app.cycle_theme(),
                        KeyCode::Char('s') => app.cycle_sim_mode(),
                        KeyCode::Char('d') => app.cycle_card_mode(),
                        KeyCode::Char('[') => app.adjust_threshold(-0.02),
                        KeyCode::Char(']') => app.adjust_threshold(0.02),
                        KeyCode::Char('c') => {
                            app.status_banner = if let Some(ref ifn) = app.iface_name {
                                format!("Calibrating 5 experts on live LAN ({ifn}, 4.0s TPACKET_V3)...")
                            } else {
                                "Recalibrating 5 experts on 600-flow benign baseline...".to_string()
                            };
                            let _ = terminal.draw(|f| ui::draw(f, &app));
                            app.quick_calibrate();
                        }
                        KeyCode::Char('+') | KeyCode::Char('=') => app.speed_up(),
                        KeyCode::Char('-') | KeyCode::Char('_') => app.speed_down(),
                        KeyCode::Char('r') => app.reset_stats(),
                        _ => {}
                    }
                }
            }

            let tick_rate = Duration::from_millis(app.tick_interval_ms.max(50));
            if last_tick.elapsed() >= tick_rate {
                if !app.paused {
                    app.step_tick(false);
                    app.clamp_selection();
                } else {
                    app.refresh_telemetry();
                }
                last_tick = Instant::now();
            }
        }
        Ok(())
    })();

    drop(_guard);
    run_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Cli;
    use crate::theme::ThemeKind;

    fn test_cli() -> Cli {
        Cli::parse_from([
            "tt-neuro-tui",
            "--export-jsonl",
            "/tmp/tt_neuro_tui_unit_test.jsonl",
        ])
    }

    #[test]
    fn adversarial_extreme_terminal_sizes_zero_panics() {
        let cli = test_cli();
        let mut app = App::new(&cli).expect("App::new failed");
        let sizes = [(24, 8), (40, 12), (60, 18), (80, 24), (100, 30), (140, 38), (220, 60)];

        // Test empty verdicts state first
        app.reset_stats();
        for &(w, h) in &sizes {
            for &tab in &ActiveTab::ALL {
                app.tab = tab;
                let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
                term.draw(|f| ui::draw(f, &app)).unwrap();
            }
        }

        // Populate with attack wave + search mode + help overlay
        app.step_tick(true);
        app.search_mode = true;
        app.search_query = "DNS_TUNNEL_üñîçødé_<>_&".to_string();
        app.show_help_overlay = true;
        for &(w, h) in &sizes {
            for &tab in &ActiveTab::ALL {
                app.tab = tab;
                let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
                term.draw(|f| ui::draw(f, &app)).unwrap();
            }
        }
    }

    #[test]
    fn attack_wave_and_benign_cdn_zero_fpr_and_jsonl_export() {
        let cli = test_cli();
        let mut app = App::new(&cli).expect("App::new failed");

        // Benign CDN burst must produce 0% false positives
        app.inject_benign_cdn_burst();
        assert_eq!(app.last_batch_alerts, 0, "OOD benign 4K/CDN burst caused false positives!");

        // Attack wave must detect anomalies & populate attribution classes
        app.step_tick(true);
        assert!(app.last_batch_alerts > 0, "Attack wave produced zero alerts!");
        assert!(app.total_alerts > 0);
        let non_zero_classes = app.class_counts[1..=10].iter().filter(|&&c| c > 0).count();
        assert!(non_zero_classes >= 5, "Expected >=5 distinct attack classes, got {non_zero_classes}");

        // Export JSONL and verify valid JSON lines
        app.export_alerts_jsonl();
        let content = std::fs::read_to_string(&cli.export_jsonl).expect("JSONL export missing");
        let lines: Vec<&str> = content.lines().collect();
        assert!(!lines.is_empty(), "Exported JSONL is empty");
        for l in &lines {
            let v: serde_json::Value = serde_json::from_str(l).expect("Invalid JSONL line");
            assert!(v.get("anomaly_prob").is_some());
        }
        let _ = std::fs::remove_file(&cli.export_jsonl);

        // Theme cycling across all 5 palettes
        let initial = app.theme.kind;
        for _ in 0..5 {
            app.cycle_theme();
        }
        assert_eq!(app.theme.kind, initial);

        // +/- update speed stepping & clamping (50 ms .. 3000 ms)
        assert_eq!(app.tick_interval_ms, 450);
        app.speed_up();
        assert_eq!(app.tick_interval_ms, 250);
        for _ in 0..10 {
            app.speed_up();
        }
        assert_eq!(app.tick_interval_ms, 50);
        app.speed_down();
        assert_eq!(app.tick_interval_ms, 100);
        for _ in 0..15 {
            app.speed_down();
        }
        assert_eq!(app.tick_interval_ms, 3000);

        // Cycle simulator modes: All -> BenignOnly (0% noise!) -> Idle (0 flows!)
        assert_eq!(app.sim_mode, crate::app::SimMode::All);
        app.cycle_sim_mode();
        assert_eq!(app.sim_mode, crate::app::SimMode::BenignOnly);
        app.reset_stats();
        for _ in 0..8 {
            app.step_tick(false);
        }
        assert!(app.total_flows >= 300);
        let fpr = (app.total_alerts as f64) / (app.total_flows as f64);
        assert!(fpr < 0.01, "Benign-only FPR too high: {:.2}% ({}/{})", fpr * 100.0, app.total_alerts, app.total_flows);

        app.cycle_sim_mode();
        assert_eq!(app.sim_mode, crate::app::SimMode::Idle);
        let before_flows = app.total_flows;
        app.step_tick(false);
        assert_eq!(app.total_flows, before_flows, "Idle mode should not generate synthetic flows!");

        // Live threshold tuning '[' / ']' & '[c]' quick baseline calibration
        let t0 = app.homeostasis_theta;
        app.adjust_threshold(0.10);
        assert!((app.homeostasis_theta - (t0 + 0.10)).abs() < 0.01);
        app.adjust_threshold(-0.10);
        assert!((app.homeostasis_theta - t0).abs() < 0.01);
        app.quick_calibrate();
        assert!(!app.homeostasis_frozen);

        // Card mode cycling (safe no-op on CPU-only build; cycles e150/e75/Both on silicon)
        app.cycle_card_mode();
        assert!(!app.status_banner.is_empty());

        // NIC telemetry discovery & port selector
        app.refresh_telemetry();
        let nic_count = app.nics.len();
        app.nic_select_next();
        if nic_count > 1 {
            assert_eq!(app.selected_nic, 1);
            app.nic_select_prev();
            assert_eq!(app.selected_nic, 0);
        }
        let (rx_bps, tx_bps, _, _) = app.aggregate_nic_rates();
        assert!(rx_bps >= 0.0 && tx_bps >= 0.0);
    }

    #[test]
    fn svg_export_xml_escaped_and_all_tabs_present() {
        let cli = test_cli();
        let mut app = App::new(&cli).expect("App::new failed");
        app.step_tick(true);
        for &tab in &ActiveTab::ALL {
            app.tab = tab;
            app.theme = crate::theme::Theme::from_kind(ThemeKind::Tenstorrent);
            let svg = ui::svg_export::render_buffer_to_svg(&app, 140, 38).unwrap();
            assert!(svg.starts_with("<svg "));
            assert!(svg.trim_end().ends_with("</svg>"));
            // Must never contain an unescaped ampersand followed by space (e.g. "Alerts & Forensics")
            assert!(
                !svg.contains(" & "),
                "Unescaped '&' detected in SVG for tab {:?}",
                tab
            );
            // Verify all 6 tab labels fit without truncation at 140 cols
            assert!(svg.contains("5:NICs"), "Tab 5 (NICs) truncated at 140 cols in {:?}", tab);
            assert!(svg.contains("6:Audit"), "Tab 6 (Audit) truncated at 140 cols in {:?}", tab);
        }
    }
}

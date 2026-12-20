//! Headless Ratatui `TestBackend` -> Crisp Vector SVG Terminal Screenshot Renderer.
//!
//! Box-drawing characters, sparkline/bar-chart blocks (`▁..█`), and Tensix core glyphs
//! (`■`, `▣`, `□`) are emitted as exact SVG vector primitives so screenshots render
//! pixel-perfect across GitHub, browsers, macOS, Windows, and Linux regardless of fonts.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::Result;
use ratatui::backend::TestBackend;
use ratatui::style::{Color, Modifier};
use ratatui::Terminal;

use crate::app::{ActiveTab, App};
use crate::theme::{Theme, ThemeKind};
use crate::ui;

fn color_hex(c: Color, fallback: &str) -> String {
    match c {
        Color::Rgb(r, g, b) => format!("#{r:02x}{g:02x}{b:02x}"),
        Color::Black => "#0d1117".to_string(),
        Color::Red => "#f85149".to_string(),
        Color::Green => "#3fb950".to_string(),
        Color::Yellow => "#d29922".to_string(),
        Color::Blue => "#58a6ff".to_string(),
        Color::Magenta => "#bc8cff".to_string(),
        Color::Cyan => "#39c5cf".to_string(),
        Color::White => "#e6edf3".to_string(),
        _ => fallback.to_string(),
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Returns true if this single-char symbol should be rendered as an exact vector SVG primitive.
fn is_vector_glyph(sym: &str) -> bool {
    matches!(
        sym,
        "─" | "│" | "┌" | "┐" | "└" | "┘" | "├" | "┤" | "┬" | "┴" | "┼"
            | "▁" | "▂" | "▃" | "▄" | "▅" | "▆" | "▇" | "█"
            | "■" | "▣" | "□"
    )
}

fn emit_vector_glyph(
    s: &mut String,
    sym: &str,
    px: f64,
    cell_top: f64,
    cw: f64,
    ch: f64,
    fg: &str,
) -> Result<()> {
    let cx = px + cw * 0.5;
    let cy = cell_top + ch * 0.5;
    match sym {
        // Box-drawing lines (exact cell-edge-to-edge alignment)
        "─" => writeln!(
            s,
            "    <line x1=\"{px:.1}\" y1=\"{cy:.1}\" x2=\"{:.1}\" y2=\"{cy:.1}\" stroke=\"{fg}\" stroke-width=\"1.2\"/>",
            px + cw
        )?,
        "│" => writeln!(
            s,
            "    <line x1=\"{cx:.1}\" y1=\"{cell_top:.1}\" x2=\"{cx:.1}\" y2=\"{:.1}\" stroke=\"{fg}\" stroke-width=\"1.2\"/>",
            cell_top + ch
        )?,
        "┌" => writeln!(
            s,
            "    <path d=\"M {:.1} {cy:.1} L {cx:.1} {cy:.1} L {cx:.1} {:.1}\" fill=\"none\" stroke=\"{fg}\" stroke-width=\"1.2\"/>",
            px + cw,
            cell_top + ch
        )?,
        "┐" => writeln!(
            s,
            "    <path d=\"M {px:.1} {cy:.1} L {cx:.1} {cy:.1} L {cx:.1} {:.1}\" fill=\"none\" stroke=\"{fg}\" stroke-width=\"1.2\"/>",
            cell_top + ch
        )?,
        "└" => writeln!(
            s,
            "    <path d=\"M {cx:.1} {cell_top:.1} L {cx:.1} {cy:.1} L {:.1} {cy:.1}\" fill=\"none\" stroke=\"{fg}\" stroke-width=\"1.2\"/>",
            px + cw
        )?,
        "┘" => writeln!(
            s,
            "    <path d=\"M {cx:.1} {cell_top:.1} L {cx:.1} {cy:.1} L {px:.1} {cy:.1}\" fill=\"none\" stroke=\"{fg}\" stroke-width=\"1.2\"/>",
            
        )?,
        "├" => {
            writeln!(s, "    <line x1=\"{cx:.1}\" y1=\"{cell_top:.1}\" x2=\"{cx:.1}\" y2=\"{:.1}\" stroke=\"{fg}\" stroke-width=\"1.2\"/>", cell_top + ch)?;
            writeln!(s, "    <line x1=\"{cx:.1}\" y1=\"{cy:.1}\" x2=\"{:.1}\" y2=\"{cy:.1}\" stroke=\"{fg}\" stroke-width=\"1.2\"/>", px + cw)?;
        }
        "┤" => {
            writeln!(s, "    <line x1=\"{cx:.1}\" y1=\"{cell_top:.1}\" x2=\"{cx:.1}\" y2=\"{:.1}\" stroke=\"{fg}\" stroke-width=\"1.2\"/>", cell_top + ch)?;
            writeln!(s, "    <line x1=\"{px:.1}\" y1=\"{cy:.1}\" x2=\"{cx:.1}\" y2=\"{cy:.1}\" stroke=\"{fg}\" stroke-width=\"1.2\"/>")?;
        }
        "┬" => {
            writeln!(s, "    <line x1=\"{px:.1}\" y1=\"{cy:.1}\" x2=\"{:.1}\" y2=\"{cy:.1}\" stroke=\"{fg}\" stroke-width=\"1.2\"/>", px + cw)?;
            writeln!(s, "    <line x1=\"{cx:.1}\" y1=\"{cy:.1}\" x2=\"{cx:.1}\" y2=\"{:.1}\" stroke=\"{fg}\" stroke-width=\"1.2\"/>", cell_top + ch)?;
        }
        "┴" => {
            writeln!(s, "    <line x1=\"{px:.1}\" y1=\"{cy:.1}\" x2=\"{:.1}\" y2=\"{cy:.1}\" stroke=\"{fg}\" stroke-width=\"1.2\"/>", px + cw)?;
            writeln!(s, "    <line x1=\"{cx:.1}\" y1=\"{cell_top:.1}\" x2=\"{cx:.1}\" y2=\"{cy:.1}\" stroke=\"{fg}\" stroke-width=\"1.2\"/>")?;
        }
        "┼" => {
            writeln!(s, "    <line x1=\"{px:.1}\" y1=\"{cy:.1}\" x2=\"{:.1}\" y2=\"{cy:.1}\" stroke=\"{fg}\" stroke-width=\"1.2\"/>", px + cw)?;
            writeln!(s, "    <line x1=\"{cx:.1}\" y1=\"{cell_top:.1}\" x2=\"{cx:.1}\" y2=\"{:.1}\" stroke=\"{fg}\" stroke-width=\"1.2\"/>", cell_top + ch)?;
        }
        // Sparkline & BarChart vertical fractional blocks (1/8 .. 8/8)
        "▁" | "▂" | "▃" | "▄" | "▅" | "▆" | "▇" | "█" => {
            let frac = match sym {
                "▁" => 0.125,
                "▂" => 0.25,
                "▃" => 0.375,
                "▄" => 0.50,
                "▅" => 0.625,
                "▆" => 0.75,
                "▇" => 0.875,
                _ => 1.0,
            };
            let bh = ch * frac;
            let by = cell_top + ch - bh;
            writeln!(
                s,
                "    <rect x=\"{:.1}\" y=\"{by:.1}\" width=\"{:.1}\" height=\"{:.1}\" fill=\"{fg}\"/>",
                px + 0.3,
                cw - 0.5,
                bh + 0.2
            )?;
        }
        // Tensix core worker mesh tiles
        "■" => {
            let sz = cw.min(ch) * 0.88;
            let bx = px + (cw - sz) * 0.5;
            let by = cell_top + (ch - sz) * 0.5;
            writeln!(
                s,
                "    <rect x=\"{bx:.1}\" y=\"{by:.1}\" width=\"{sz:.1}\" height=\"{sz:.1}\" rx=\"1.2\" fill=\"{fg}\"/>"
            )?;
        }
        "▣" => {
            let sz = cw.min(ch) * 0.88;
            let bx = px + (cw - sz) * 0.5;
            let by = cell_top + (ch - sz) * 0.5;
            let in_sz = sz * 0.46;
            let ix = bx + (sz - in_sz) * 0.5;
            let iy = by + (sz - in_sz) * 0.5;
            writeln!(
                s,
                "    <rect x=\"{bx:.1}\" y=\"{by:.1}\" width=\"{sz:.1}\" height=\"{sz:.1}\" rx=\"1.2\" fill=\"none\" stroke=\"{fg}\" stroke-width=\"1.2\"/>"
            )?;
            writeln!(
                s,
                "    <rect x=\"{ix:.1}\" y=\"{iy:.1}\" width=\"{in_sz:.1}\" height=\"{in_sz:.1}\" fill=\"{fg}\"/>"
            )?;
        }
        "□" => {
            let sz = cw.min(ch) * 0.84;
            let bx = px + (cw - sz) * 0.5;
            let by = cell_top + (ch - sz) * 0.5;
            writeln!(
                s,
                "    <rect x=\"{bx:.1}\" y=\"{by:.1}\" width=\"{sz:.1}\" height=\"{sz:.1}\" rx=\"1.2\" fill=\"none\" stroke=\"{fg}\" stroke-width=\"1.1\"/>"
            )?;
        }
        _ => {}
    }
    Ok(())
}

pub fn render_buffer_to_svg(app: &App, width: u16, height: u16) -> Result<String> {
    let backend = TestBackend::new(width, height);
    let mut term = Terminal::new(backend)?;
    term.draw(|f| ui::draw(f, app))?;
    let buf = term.backend().buffer();

    let cw: f64 = 8.4;
    let ch: f64 = 16.8;
    let pad_x: f64 = 14.0;
    let pad_y: f64 = 34.0;
    let svg_w = (width as f64) * cw + pad_x * 2.0;
    let svg_h = (height as f64) * ch + pad_y + 14.0;
    let bg_hex = color_hex(app.theme.bg, "#0d1117");
    let fg_def = color_hex(app.theme.fg, "#e6edf3");

    let mut s = String::with_capacity(98304);
    writeln!(
        s,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{svg_w:.0}\" height=\"{svg_h:.0}\" viewBox=\"0 0 {svg_w:.0} {svg_h:.0}\">"
    )?;
    writeln!(
        s,
        "  <rect width=\"100%\" height=\"100%\" rx=\"10\" fill=\"{bg_hex}\" stroke=\"#30363d\" stroke-width=\"1.5\"/>"
    )?;
    // Window chrome bar
    writeln!(s, "  <circle cx=\"20\" cy=\"17\" r=\"5.5\" fill=\"#ff5f56\"/>")?;
    writeln!(s, "  <circle cx=\"38\" cy=\"17\" r=\"5.5\" fill=\"#ffbd2e\"/>")?;
    writeln!(s, "  <circle cx=\"56\" cy=\"17\" r=\"5.5\" fill=\"#27c93f\"/>")?;
    writeln!(
        s,
        "  <text x=\"{:.1}\" y=\"21\" fill=\"#8b949e\" font-family=\"'DejaVu Sans Mono','Liberation Mono',monospace\" font-size=\"12\" text-anchor=\"middle\">tt-neuro-tui v{} — {} [{}]</text>",
        svg_w / 2.0,
        xml_escape(&app.version),
        xml_escape(app.tab.title()),
        xml_escape(app.theme.kind.name())
    )?;

    // Pass 1: Coalesced background rectangles (so text & vectors sit cleanly on top)
    writeln!(s, "  <g>")?;
    for y in 0..height {
        let cell_top = pad_y + (y as f64) * ch;
        let mut x = 0u16;
        while x < width {
            let bg = color_hex(buf[(x, y)].bg, &bg_hex);
            let start_x = x;
            while x < width && color_hex(buf[(x, y)].bg, &bg_hex) == bg {
                x += 1;
            }
            if bg != bg_hex {
                let px = pad_x + (start_x as f64) * cw;
                let rw = ((x - start_x) as f64) * cw;
                writeln!(
                    s,
                    "    <rect x=\"{px:.1}\" y=\"{cell_top:.1}\" width=\"{:.1}\" height=\"{:.1}\" fill=\"{bg}\"/>",
                    rw + 0.3,
                    ch + 0.3
                )?;
            }
        }
    }
    writeln!(s, "  </g>")?;

    // Pass 2: Crisp vector primitives + column-anchored monospace text spans
    writeln!(
        s,
        "  <g font-family=\"'DejaVu Sans Mono','Liberation Mono','Courier New',monospace\" font-size=\"13.2\" xml:space=\"preserve\">"
    )?;
    for y in 0..height {
        let cell_top = pad_y + (y as f64) * ch;
        let baseline = cell_top + 12.8;
        let mut x = 0u16;
        while x < width {
            let cell = &buf[(x, y)];
            let sym = cell.symbol();
            let fg = color_hex(cell.fg, &fg_def);

            if is_vector_glyph(sym) {
                let px = pad_x + (x as f64) * cw;
                emit_vector_glyph(&mut s, sym, px, cell_top, cw, ch, &fg)?;
                x += 1;
                continue;
            }

            if sym.is_empty() || sym == " " {
                x += 1;
                continue;
            }

            // Coalesce contiguous text tokens (split on >= 2 consecutive spaces so columns stay pixel-aligned!)
            let bold = cell.modifier.contains(Modifier::BOLD);
            let start_x = x;
            let mut text = String::new();
            let mut trailing_spaces = 0u16;
            while x < width {
                let c2 = &buf[(x, y)];
                let sym2 = c2.symbol();
                if is_vector_glyph(sym2) {
                    break;
                }
                let fg2 = color_hex(c2.fg, &fg_def);
                let bold2 = c2.modifier.contains(Modifier::BOLD);
                if sym2.is_empty() || sym2 == " " {
                    trailing_spaces += 1;
                    if trailing_spaces >= 2 {
                        break;
                    }
                    text.push(' ');
                    x += 1;
                    continue;
                }
                if fg2 != fg || bold2 != bold {
                    break;
                }
                trailing_spaces = 0;
                text.push_str(sym2);
                x += 1;
            }
            let trimmed = text.trim_end();
            if !trimmed.is_empty() {
                let px = pad_x + (start_x as f64) * cw;
                let weight = if bold { " font-weight=\"bold\"" } else { "" };
                writeln!(
                    s,
                    "    <text x=\"{px:.1}\" y=\"{baseline:.1}\" fill=\"{fg}\"{weight}>{}</text>",
                    xml_escape(trimmed)
                )?;
            }
        }
    }
    writeln!(s, "  </g>")?;
    writeln!(s, "</svg>")?;
    Ok(s)
}

pub fn export_all_screenshots(app: &mut App, out_dir: &str) -> Result<()> {
    fs::create_dir_all(out_dir)?;
    // Seed a realistic multi-wave streaming history so sparklines, bar charts, and forensics are rich
    for i in 0..26 {
        match i % 4 {
            0 | 2 => app.step_tick(true),
            1 => app.inject_benign_cdn_burst(),
            _ => app.step_tick(false),
        }
    }
    let specs = [
        ("01-overview-tenstorrent.svg", ActiveTab::Overview, ThemeKind::Tenstorrent),
        ("02-alerts-forensics-cyberpunk.svg", ActiveTab::Alerts, ThemeKind::Cyberpunk),
        ("03-experts-dracula.svg", ActiveTab::Experts, ThemeKind::Dracula),
        ("04-grayskull-silicon-phosphor.svg", ActiveTab::Silicon, ThemeKind::Phosphor),
        ("05-nic-telemetry-tenstorrent.svg", ActiveTab::Nics, ThemeKind::Tenstorrent),
        ("06-audit-controls-nord.svg", ActiveTab::AuditHelp, ThemeKind::Nord),
    ];
    for (fname, tab, tk) in specs {
        app.tab = tab;
        app.theme = Theme::from_kind(tk);
        let svg = render_buffer_to_svg(app, 140, 38)?;
        fs::write(Path::new(out_dir).join(fname), svg)?;
    }
    Ok(())
}

//! Utilitarian cyber-operations color palettes for `tt-neuro-tui`.

use ratatui::style::Color;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeKind {
    Tenstorrent,
    Cyberpunk,
    Phosphor,
    Dracula,
    Nord,
}

impl ThemeKind {
    pub fn from_name(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "cyberpunk" => Self::Cyberpunk,
            "phosphor" => Self::Phosphor,
            "dracula" => Self::Dracula,
            "nord" => Self::Nord,
            _ => Self::Tenstorrent,
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Tenstorrent => Self::Cyberpunk,
            Self::Cyberpunk => Self::Phosphor,
            Self::Phosphor => Self::Dracula,
            Self::Dracula => Self::Nord,
            Self::Nord => Self::Tenstorrent,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Tenstorrent => "Tenstorrent",
            Self::Cyberpunk => "Cyberpunk",
            Self::Phosphor => "Phosphor",
            Self::Dracula => "Dracula",
            Self::Nord => "Nord",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub kind: ThemeKind,
    pub bg: Color,
    pub panel_bg: Color,
    pub border: Color,
    pub border_focus: Color,
    pub fg: Color,
    pub muted: Color,
    pub primary: Color,
    pub secondary: Color,
    pub ok: Color,
    pub warn: Color,
    pub crit: Color,
    pub accent: Color,
    pub highlight_bg: Color,
}

impl Theme {
    pub fn from_kind(kind: ThemeKind) -> Self {
        match kind {
            ThemeKind::Tenstorrent => Self {
                kind,
                bg: Color::Rgb(13, 17, 23),
                panel_bg: Color::Rgb(20, 26, 35),
                border: Color::Rgb(48, 54, 61),
                border_focus: Color::Rgb(88, 166, 255),
                fg: Color::Rgb(230, 237, 243),
                muted: Color::Rgb(139, 148, 158),
                primary: Color::Rgb(88, 166, 255),
                secondary: Color::Rgb(57, 197, 207),
                ok: Color::Rgb(63, 185, 80),
                warn: Color::Rgb(210, 153, 34),
                crit: Color::Rgb(248, 81, 73),
                accent: Color::Rgb(188, 140, 255),
                highlight_bg: Color::Rgb(33, 45, 64),
            },
            ThemeKind::Cyberpunk => Self {
                kind,
                bg: Color::Rgb(11, 10, 22),
                panel_bg: Color::Rgb(20, 16, 38),
                border: Color::Rgb(70, 48, 110),
                border_focus: Color::Rgb(0, 240, 255),
                fg: Color::Rgb(240, 242, 255),
                muted: Color::Rgb(145, 132, 180),
                primary: Color::Rgb(0, 240, 255),
                secondary: Color::Rgb(255, 42, 133),
                ok: Color::Rgb(0, 255, 159),
                warn: Color::Rgb(255, 211, 0),
                crit: Color::Rgb(255, 56, 100),
                accent: Color::Rgb(191, 90, 242),
                highlight_bg: Color::Rgb(45, 28, 76),
            },
            ThemeKind::Phosphor => Self {
                kind,
                bg: Color::Rgb(6, 12, 8),
                panel_bg: Color::Rgb(10, 20, 13),
                border: Color::Rgb(28, 72, 42),
                border_focus: Color::Rgb(60, 255, 118),
                fg: Color::Rgb(192, 255, 208),
                muted: Color::Rgb(92, 148, 108),
                primary: Color::Rgb(60, 255, 118),
                secondary: Color::Rgb(30, 210, 165),
                ok: Color::Rgb(80, 255, 128),
                warn: Color::Rgb(235, 215, 65),
                crit: Color::Rgb(255, 92, 87),
                accent: Color::Rgb(140, 255, 190),
                highlight_bg: Color::Rgb(20, 52, 32),
            },
            ThemeKind::Dracula => Self {
                kind,
                bg: Color::Rgb(25, 26, 35),
                panel_bg: Color::Rgb(40, 42, 54),
                border: Color::Rgb(68, 71, 90),
                border_focus: Color::Rgb(189, 147, 249),
                fg: Color::Rgb(248, 248, 242),
                muted: Color::Rgb(98, 114, 164),
                primary: Color::Rgb(139, 233, 253),
                secondary: Color::Rgb(189, 147, 249),
                ok: Color::Rgb(80, 250, 123),
                warn: Color::Rgb(241, 250, 140),
                crit: Color::Rgb(255, 85, 85),
                accent: Color::Rgb(255, 121, 198),
                highlight_bg: Color::Rgb(56, 59, 80),
            },
            ThemeKind::Nord => Self {
                kind,
                bg: Color::Rgb(36, 41, 51),
                panel_bg: Color::Rgb(46, 52, 64),
                border: Color::Rgb(76, 86, 106),
                border_focus: Color::Rgb(136, 192, 208),
                fg: Color::Rgb(236, 239, 244),
                muted: Color::Rgb(140, 152, 174),
                primary: Color::Rgb(136, 192, 208),
                secondary: Color::Rgb(129, 161, 193),
                ok: Color::Rgb(163, 190, 140),
                warn: Color::Rgb(235, 203, 139),
                crit: Color::Rgb(191, 97, 106),
                accent: Color::Rgb(180, 142, 173),
                highlight_bg: Color::Rgb(59, 66, 82),
            },
        }
    }
}

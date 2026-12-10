//! カードの配色。白背景で読みやすいことを優先し、色は意味を持つ箇所 (深刻度・強調) に絞る。

use super::view::{Severity, Tone};

pub(super) const BACKGROUND: &str = "#FFFFFF";
pub(super) const TEXT: &str = "#000000";
pub(super) const TEXT_SECONDARY: &str = "#374151";
pub(super) const TEXT_MUTED: &str = "#6B7280";
pub(super) const TRACK: &str = "#E5E7EB";
pub(super) const DIVIDER: &str = "#D1D5DB";

/// チップやバッジは塗らずに枠線で示し、文字色は強調の度合いによらず固定する。
pub(super) const CHIP_FILL: &str = BACKGROUND;
pub(super) const CHIP_TEXT: &str = "#000000";
pub(super) const CHIP_BORDER_WIDTH: f32 = 1.5;

/// チップやバッジの枠線色。
pub(super) fn chip_border(tone: Tone) -> &'static str {
  match tone {
    Tone::Danger => "#DC2626",
    Tone::Warning => "#D97706",
    Tone::Neutral => "#374151",
    Tone::Muted => "#D1D5DB",
  }
}

/// タイムラインの点などの単色。
pub(super) fn accent(tone: Tone) -> &'static str {
  match tone {
    Tone::Danger => "#DC2626",
    Tone::Warning => "#D97706",
    Tone::Neutral => "#9CA3AF",
    Tone::Muted => "#D1D5DB",
  }
}

/// 深刻度の色。文字にも使うため、白背景で判読できる濃さにする。
pub(super) fn severity(severity: Severity) -> &'static str {
  match severity {
    Severity::Critical => "#DC2626",
    Severity::High => "#EA580C",
    Severity::Medium => "#CA8A04",
    Severity::Low => "#16A34A",
    Severity::None => "#6B7280",
  }
}

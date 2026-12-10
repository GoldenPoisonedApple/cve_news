//! カードの配色。白背景で読みやすいことを優先し、色は意味を持つ箇所 (深刻度・強調) に絞る。

use super::view::{Severity, Tone};

pub(super) const BACKGROUND: &str = "#FFFFFF";
pub(super) const TEXT: &str = "#000000";
pub(super) const TEXT_SECONDARY: &str = "#374151";
pub(super) const TEXT_MUTED: &str = "#6B7280";
pub(super) const TRACK: &str = "#E5E7EB";
pub(super) const DIVIDER: &str = "#D1D5DB";

/// チップやバッジは塗りも枠も持たず、文字の下線で強調の度合いを示す。文字色は強調の度合いによらず固定する。
pub(super) const CHIP_TEXT: &str = "#000000";
pub(super) const CHIP_UNDERLINE_WIDTH: f32 = 3.0;

/// チップやバッジの下線色。強調と通常の差が離れて見ても分かるよう、通常側は薄くする。
pub(super) fn chip_underline(tone: Tone) -> &'static str {
  match tone {
    Tone::Danger => "#DC2626",
    Tone::Warning => "#D97706",
    Tone::Neutral => "#9CA3AF",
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

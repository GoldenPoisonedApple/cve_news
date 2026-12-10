//! カードの配色。Discord のダークテーマ上で読みやすいことを優先する。

use super::view::{Severity, Tone};

pub(super) const BACKGROUND: &str = "#FFFFFF";
pub(super) const TEXT: &str = "#000000";
pub(super) const TEXT_SECONDARY: &str = "#000000";
pub(super) const TEXT_MUTED: &str = "#9CA3AF";
pub(super) const TRACK: &str = "#374151";
pub(super) const DIVIDER: &str = "#000000";

/// チップやバッジの背景色と文字色。
pub(super) fn chip(tone: Tone) -> (&'static str, &'static str) {
  match tone {
    Tone::Danger => ("#7F1D1D", "#FECACA"),
    Tone::Warning => ("#78350F", "#FDE68A"),
    Tone::Neutral => ("#374151", "#E5E7EB"),
    Tone::Muted => ("#1F2937", "#9CA3AF"),
  }
}

/// タイムラインの点などの単色。
pub(super) fn accent(tone: Tone) -> &'static str {
  match tone {
    Tone::Danger => "#EF4444",
    Tone::Warning => "#F59E0B",
    Tone::Neutral => "#9CA3AF",
    Tone::Muted => "#4B5563",
  }
}

pub(super) fn severity(severity: Severity) -> &'static str {
  match severity {
    Severity::Critical => "#EF4444",
    Severity::High => "#F97316",
    Severity::Medium => "#EAB308",
    Severity::Low => "#22C55E",
    Severity::None => "#6B7280",
  }
}

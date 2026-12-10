//! カードに表示する内容を、描画から独立した値として組み立てる。
//!
//! 何をどの文言・どの強調で見せるかの判断はすべてここに集め、座標や色の具体値は持たない。

use cve::{Cve, Cvss, CvssVersion, Exploitation, KevInfo, VulnStatus};
use time::{Date, UtcDateTime};

/// 影響製品のチップを表示する上限。超えた分は件数だけを示す。
pub(super) const MAX_PRODUCTS: usize = 5;

/// 強調の度合い。具体的な色は `theme` が決める。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Tone {
  Danger,
  Warning,
  Neutral,
  Muted,
}

/// CVSS の定性的な深刻度。
///
/// 帯は CVSS v3.1 / v4.0 仕様の Qualitative Severity Rating Scale に従う。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Severity {
  Critical,
  High,
  Medium,
  Low,
  None,
}

impl Severity {
  /// NVD の深刻度を優先し、無い場合は基本値の帯から決める。
  fn of(cvss: &Cvss) -> Self {
    match cvss.severity().to_ascii_uppercase().as_str() {
      "CRITICAL" => Self::Critical,
      "HIGH" => Self::High,
      "MEDIUM" => Self::Medium,
      "LOW" => Self::Low,
      "NONE" => Self::None,
      _ => Self::from_score(cvss.base_score()),
    }
  }

  fn from_score(score: f32) -> Self {
    if score >= 9.0 {
      Self::Critical
    } else if score >= 7.0 {
      Self::High
    } else if score >= 4.0 {
      Self::Medium
    } else if score > 0.0 {
      Self::Low
    } else {
      Self::None
    }
  }

  pub(super) fn label(self) -> &'static str {
    match self {
      Self::Critical => "CRITICAL",
      Self::High => "HIGH",
      Self::Medium => "MEDIUM",
      Self::Low => "LOW",
      Self::None => "NONE",
    }
  }
}

/// 文字列と強調の組。バッジとチップで共用する。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Chip {
  pub(super) text: String,
  /// 本文に続けて控えめに添える補足。
  pub(super) detail: Option<String>,
  /// `None` は強調を持たないことを表し、下線を引かない。
  pub(super) tone: Option<Tone>,
}

impl Chip {
  fn new(text: impl Into<String>, tone: Tone) -> Self {
    Self {
      text: text.into(),
      detail: None,
      tone: Some(tone),
    }
  }

  fn plain(text: impl Into<String>) -> Self {
    Self {
      text: text.into(),
      detail: None,
      tone: None,
    }
  }

  fn with_detail(mut self, detail: Option<impl Into<String>>) -> Self {
    self.detail = detail.map(Into::into);
    self
  }
}

/// CVSS 棒グラフの1行分の評価。
#[derive(Debug, Clone, PartialEq)]
pub(super) struct CvssBar {
  pub(super) score: f32,
  pub(super) severity: Severity,
  pub(super) source: String,
}

/// CVSS のバージョンごとの行。評価が無い場合も行は残す。
#[derive(Debug, Clone, PartialEq)]
pub(super) struct CvssRow {
  pub(super) label: &'static str,
  pub(super) bar: Option<CvssBar>,
  /// ベクターをメトリクスごとに分割したもの (`CVSS:x.y` の接頭辞は除く)。
  pub(super) metrics: Option<Vec<Chip>>,
}

/// KEV タイムラインの1点。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TimelinePoint {
  pub(super) label: &'static str,
  pub(super) date: String,
  pub(super) tone: Tone,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct KevSection {
  pub(super) timeline: Vec<TimelinePoint>,
  pub(super) required_action: Option<String>,
}

/// カード1枚分の表示内容。
#[derive(Debug, Clone, PartialEq)]
pub(super) struct CveCard {
  pub(super) id: String,
  pub(super) badges: Vec<Chip>,
  /// CISA が付けた脆弱性名。説明文より短く要点を示すので見出しに使う。
  pub(super) title: Option<String>,
  pub(super) description: String,
  pub(super) cvss_rows: Vec<CvssRow>,
  pub(super) kev: Option<KevSection>,
  pub(super) products: Vec<Chip>,
  pub(super) cwes: Vec<Chip>,
  pub(super) footer: Vec<String>,
}

impl CveCard {
  pub(super) fn from_cve(cve: &Cve) -> Self {
    Self {
      id: cve.id().to_string(),
      badges: badges(cve),
      title: cve
        .kev()
        .and_then(KevInfo::vulnerability_name)
        .map(str::to_string),
      description: cve.description().trim().to_string(),
      cvss_rows: [CvssVersion::V3_1, CvssVersion::V4_0]
        .into_iter()
        .map(|version| cvss_row(version, cve.cvss_of(version)))
        .collect(),
      kev: cve.kev().map(|kev| kev_section(cve, kev)),
      products: products(cve),
      cwes: cve
        .cwes()
        .iter()
        .map(|cwe| Chip::plain(cwe.as_str()).with_detail(cwe.name()))
        .collect(),
      footer: vec![
        format!("NVD Status: {}", status_label(cve.status())),
        format!("公開: {}", format_date_time(cve.published())),
      ],
    }
  }
}

fn badges(cve: &Cve) -> Vec<Chip> {
  // KEV 掲載は NVD の cisaExploitAdd 経路（KevInfo）のみで示す。悪用状況バッジと併記しない。
  if cve.kev().is_some() {
    return vec![Chip::new("KEV 掲載", Tone::Danger)];
  }
  let mut badges = Vec::new();
  // Option の None は判断材料が無いことを表すので、バッジ自体を出さない
  match cve.exploitation() {
    Some(Exploitation::Active) => badges.push(Chip::new("悪用確認済み", Tone::Danger)),
    Some(Exploitation::ProofOfConcept) => badges.push(Chip::new("PoC 公開", Tone::Warning)),
    Some(Exploitation::None) => badges.push(Chip::new("悪用未確認", Tone::Neutral)),
    None => {}
  }
  badges
}

fn cvss_row(version: CvssVersion, cvss: Option<&Cvss>) -> CvssRow {
  let label = match version {
    CvssVersion::V3_0 => "v3.0",
    CvssVersion::V3_1 => "v3.1",
    CvssVersion::V4_0 => "v4.0",
  };
  CvssRow {
    label,
    bar: cvss.map(|cvss| CvssBar {
      score: cvss.base_score(),
      severity: Severity::of(cvss),
      source: cvss.source().to_string(),
    }),
    metrics: cvss.map(|cvss| metrics(version, cvss.vector())),
  }
}

fn metrics(version: CvssVersion, vector: &str) -> Vec<Chip> {
  vector
    .split('/')
    .filter(|part| !part.starts_with("CVSS:") && !part.is_empty())
    .map(|part| {
      let tone = match part.split_once(':') {
        Some((key, value)) if is_most_severe(version, key, value) => Tone::Danger,
        _ => Tone::Neutral,
      };
      Chip::new(part, tone)
    })
    .collect()
}

/// メトリクスの値が、攻撃者にとって最も有利 (防御側にとって最も危険) な値か。
fn is_most_severe(version: CvssVersion, key: &str, value: &str) -> bool {
  let common = matches!(
    (key, value),
    ("AV", "N") | ("AC", "L") | ("PR", "N") | ("UI", "N")
  );
  let specific = match version {
    CvssVersion::V3_0 | CvssVersion::V3_1 => {
      matches!((key, value), ("S", "C") | ("C" | "I" | "A", "H"))
    }
    CvssVersion::V4_0 => matches!(
      (key, value),
      ("AT", "N") | ("VC" | "VI" | "VA" | "SC" | "SI" | "SA", "H") | ("E", "A")
    ),
  };
  common || specific
}

fn kev_section(cve: &Cve, kev: &KevInfo) -> KevSection {
  let mut timeline = vec![
    TimelinePoint {
      label: "NVD 公開",
      date: format_date(cve.published().date()),
      tone: Tone::Neutral,
    },
    TimelinePoint {
      label: "KEV 追加",
      date: format_date(kev.date_added()),
      tone: Tone::Warning,
    },
  ];
  if let Some(due) = kev.due_date() {
    timeline.push(TimelinePoint {
      label: "対応期限",
      date: format_date(due),
      tone: Tone::Danger,
    });
  }
  KevSection {
    timeline,
    required_action: kev.required_action().map(str::to_string),
  }
}

fn products(cve: &Cve) -> Vec<Chip> {
  let all = cve.products();
  let mut chips: Vec<Chip> = all
    .iter()
    .take(MAX_PRODUCTS)
    .map(|p| {
      let text = if p.vendor().is_empty() {
        p.product().to_string()
      } else {
        format!("{} {}", p.vendor(), p.product())
      };
      Chip::new(text, Tone::Neutral)
    })
    .collect();
  if all.len() > MAX_PRODUCTS {
    chips.push(Chip::new(
      format!("+{}", all.len() - MAX_PRODUCTS),
      Tone::Muted,
    ));
  }
  chips
}

/// `2026-12-09`
fn format_date(date: Date) -> String {
  format!(
    "{:04}-{:02}-{:02}",
    date.year(),
    u8::from(date.month()),
    date.day()
  )
}

/// `2026-12-09 12:34 UTC`
fn format_date_time(t: UtcDateTime) -> String {
  format!(
    "{} {:02}:{:02} UTC",
    format_date(t.date()),
    t.hour(),
    t.minute()
  )
}

fn status_label(status: &VulnStatus) -> &str {
  match status {
    VulnStatus::Received => "Received",
    VulnStatus::AwaitingAnalysis => "Awaiting Analysis",
    VulnStatus::UndergoingAnalysis => "Undergoing Analysis",
    VulnStatus::Analyzed => "Analyzed",
    VulnStatus::Modified => "Modified",
    VulnStatus::Deferred => "Deferred",
    VulnStatus::Rejected => "Rejected",
    VulnStatus::Other(s) => s,
  }
}

#[cfg(test)]
mod tests {
  use cve::{AffectedProduct, CveId, Cwe, KevInfo};
  use time::macros::{date, utc_datetime};

  use super::*;

  fn base() -> Cve {
    Cve::new(
      CveId::parse("CVE-2026-0001").unwrap(),
      utc_datetime!(2026-12-09 0:00),
      VulnStatus::AwaitingAnalysis,
      "desc",
    )
  }

  fn v31(vector: &str) -> Cvss {
    Cvss::new(CvssVersion::V3_1, 7.5, "", vector, "nvd@nist.gov").unwrap()
  }

  #[test]
  fn keeps_rows_for_missing_cvss_versions() {
    let card = CveCard::from_cve(&base());
    assert_eq!(card.cvss_rows.len(), 2);
    assert!(
      card
        .cvss_rows
        .iter()
        .all(|row| row.bar.is_none() && row.metrics.is_none())
    );
  }

  #[test]
  fn shows_only_available_version() {
    let cve = base().with_cvss_by_version([v31("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N")]);
    let card = CveCard::from_cve(&cve);
    let [v3, v4] = card.cvss_rows.as_slice() else {
      panic!("rows must be v3.1 and v4.0");
    };
    assert_eq!(v3.label, "v3.1");
    assert!(v3.bar.is_some());
    assert_eq!(v4.label, "v4.0");
    assert!(v4.bar.is_none());
  }

  #[test]
  fn derives_severity_from_score_when_missing() {
    let cve = base().with_cvss_by_version([v31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")]);
    let bar = CveCard::from_cve(&cve).cvss_rows[0].bar.clone().unwrap();
    assert_eq!(bar.severity, Severity::High);
  }

  #[test]
  fn emphasizes_most_severe_metrics() {
    let chips = metrics(
      CvssVersion::V3_1,
      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:L/A:N",
    );
    let danger: Vec<&str> = chips
      .iter()
      .filter(|c| c.tone == Some(Tone::Danger))
      .map(|c| c.text.as_str())
      .collect();
    assert_eq!(danger, ["AV:N", "PR:N", "S:C", "C:H"]);
    assert_eq!(chips.len(), 8);
  }

  #[test]
  fn emphasizes_v4_specific_metrics() {
    let chips = metrics(
      CvssVersion::V4_0,
      "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:H/E:A",
    );
    let danger: Vec<&str> = chips
      .iter()
      .filter(|c| c.tone == Some(Tone::Danger))
      .map(|c| c.text.as_str())
      .collect();
    assert_eq!(danger, ["AC:L", "AT:N", "UI:N", "VC:H", "SA:H", "E:A"]);
  }

  #[test]
  fn truncates_products_with_rest_count() {
    let cve = base().with_products((0..7).map(|i| AffectedProduct::new("v", format!("p{i}"))));
    let products = CveCard::from_cve(&cve).products;
    assert_eq!(products.len(), MAX_PRODUCTS + 1);
    assert_eq!(products.last().unwrap(), &Chip::new("+2", Tone::Muted));
  }

  #[test]
  fn omits_empty_vendor() {
    let cve = base().with_products([AffectedProduct::new("", "standalone")]);
    assert_eq!(CveCard::from_cve(&cve).products[0].text, "standalone");
  }

  #[test]
  fn kev_badge_supersedes_exploitation_badges() {
    use time::macros::date;

    let cve = base()
      .with_kev(Some(KevInfo::new(date!(2026 - 12 - 09), None, None, None)))
      .with_exploitation(Some(Exploitation::Active));
    assert_eq!(
      CveCard::from_cve(&cve).badges,
      vec![Chip::new("KEV 掲載", Tone::Danger)]
    );
  }

  #[test]
  fn distinguishes_exploitation_states() {
    let label = |e: Option<Exploitation>| {
      CveCard::from_cve(&base().with_exploitation(e))
        .badges
        .first()
        .map(|b| b.text.clone())
    };
    assert_eq!(
      label(Some(Exploitation::Active)).as_deref(),
      Some("悪用確認済み")
    );
    assert_eq!(
      label(Some(Exploitation::ProofOfConcept)).as_deref(),
      Some("PoC 公開")
    );
    assert_eq!(
      label(Some(Exploitation::None)).as_deref(),
      Some("悪用未確認")
    );
    assert_eq!(label(None), None);
  }

  #[test]
  fn formats_dates_with_zero_padding() {
    assert_eq!(format_date(date!(2026 - 01 - 02)), "2026-01-02");
    assert_eq!(
      format_date_time(utc_datetime!(2026-12-09 3:04:59)),
      "2026-12-09 03:04 UTC"
    );
  }

  #[test]
  fn shows_cwe_name_without_emphasis() {
    let cve = base().with_cwes([
      Cwe::parse("CWE-502").unwrap(),
      Cwe::parse("CWE-999999").unwrap(),
    ]);
    let cwes = CveCard::from_cve(&cve).cwes;
    assert_eq!(
      cwes[0],
      Chip::plain("CWE-502").with_detail(Some("Deserialization of Untrusted Data"))
    );
    assert_eq!(cwes[1], Chip::plain("CWE-999999"));
  }
}

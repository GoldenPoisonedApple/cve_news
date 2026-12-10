use cve::{Cve, CvssVersion};

/// CVSS v3.1 の基本値による深刻度の帯。
///
/// 帯の境界は CVSS v3.1 仕様の Qualitative Severity Rating Scale に従う。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
  Critical,
  High,
  Medium,
  Low,
  /// 基本値が 0.0、または v3.1 の評価が無い。
  Unknown,
}

impl Severity {
  /// 代表 CVSS ではなく、v3.1 の評価だけを見て判定する。
  pub fn of(cve: &Cve) -> Self {
    Self::from_base_score(cve.cvss_of(CvssVersion::V3_1).map(|c| c.base_score()))
  }

  pub fn from_base_score(score: Option<f32>) -> Self {
    match score {
      Some(s) if s >= 9.0 => Self::Critical,
      Some(s) if s >= 7.0 => Self::High,
      Some(s) if s >= 4.0 => Self::Medium,
      Some(s) if s >= 0.1 => Self::Low,
      _ => Self::Unknown,
    }
  }
}

#[cfg(test)]
mod tests {
  use cve::{CveId, Cvss, VulnStatus};
  use time::macros::utc_datetime;

  use super::*;

  #[test]
  fn boundaries() {
    let cases = [
      (Some(10.0), Severity::Critical),
      (Some(9.0), Severity::Critical),
      (Some(8.9), Severity::High),
      (Some(7.0), Severity::High),
      (Some(6.9), Severity::Medium),
      (Some(4.0), Severity::Medium),
      (Some(3.9), Severity::Low),
      (Some(0.1), Severity::Low),
      (Some(0.0), Severity::Unknown),
      (None, Severity::Unknown),
    ];
    for (score, expected) in cases {
      assert_eq!(Severity::from_base_score(score), expected, "{score:?}");
    }
  }

  #[test]
  fn ignores_other_versions() {
    let v40 = Cvss::new(
      CvssVersion::V4_0,
      9.3,
      "CRITICAL",
      "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
      "nvd@nist.gov",
    )
    .unwrap();
    let cve = Cve::new(
      CveId::parse("CVE-2026-0001").unwrap(),
      utc_datetime!(2026-12-09 12:00),
      VulnStatus::Received,
      "",
    )
    .with_cvss(Some(v40.clone()))
    .with_cvss_by_version([v40]);
    assert_eq!(Severity::of(&cve), Severity::Unknown);
  }
}

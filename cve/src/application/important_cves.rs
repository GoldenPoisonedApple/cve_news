use std::cmp::Ordering;
use std::collections::HashMap;

use chrono::{DateTime, Utc};

use crate::domain::{CveId, CveSource, ScoredCve, ScoringPolicy, TimeWindow};
use crate::error::CveError;

/// 直近24時間の CVE から重要なものを選ぶユースケース。
pub struct ImportantCveService<S> {
  source: S,
  policy: ScoringPolicy,
}

impl<S: CveSource> ImportantCveService<S> {
  pub fn new(source: S) -> Self {
    Self {
      source,
      policy: ScoringPolicy,
    }
  }

  /// `now` から24時間以内に公開、または KEV に追加された CVE のうち、重要度の高い順に最大 `n` 件を返します。
  pub fn top(&self, now: DateTime<Utc>, n: usize) -> Result<Vec<ScoredCve>, CveError> {
    if n == 0 {
      return Err(CveError::InvalidArgument("n must be greater than 0".into()));
    }
    let window = TimeWindow::last_24_hours(now);

    // KEV 側を後から入れ、同じ CVE は KEV 情報を持つ方で上書きします。
    let mut candidates = HashMap::new();
    let published = self.source.published_between(&window)?;
    let kev_added = self.source.kev_added_between(&window)?;
    for cve in published.into_iter().chain(kev_added) {
      candidates.insert(cve.id.clone(), cve);
    }

    let mut scored: Vec<ScoredCve> = candidates
      .into_values()
      .filter(|cve| !cve.is_rejected())
      .map(|cve| self.policy.score(cve))
      .collect();
    scored.sort_by(compare_importance);
    scored.truncate(n);
    Ok(scored)
  }
}

/// 合計スコア降順、CVSS 降順（無しは最後）、直近の出来事の日時降順、CVE ID 昇順。
fn compare_importance(a: &ScoredCve, b: &ScoredCve) -> Ordering {
  let cvss = |s: &ScoredCve| s.cve().cvss.as_ref().map(|c| c.base_score());
  let id = |s: &ScoredCve| -> CveId { s.cve().id.clone() };
  b.score()
    .cmp(&a.score())
    .then_with(|| match (cvss(a), cvss(b)) {
      (Some(x), Some(y)) => y.total_cmp(&x),
      (Some(_), None) => Ordering::Less,
      (None, Some(_)) => Ordering::Greater,
      (None, None) => Ordering::Equal,
    })
    .then_with(|| b.cve().latest_event_at().cmp(&a.cve().latest_event_at()))
    .then_with(|| id(a).cmp(&id(b)))
}

#[cfg(test)]
mod tests {
  use chrono::{NaiveDate, TimeZone};

  use super::*;
  use crate::domain::{Cve, Cvss, CvssVersion, KevInfo, VulnStatus};

  struct FakeSource {
    published: Vec<Cve>,
    kev_added: Vec<Cve>,
  }

  impl CveSource for FakeSource {
    fn published_between(&self, _: &TimeWindow) -> Result<Vec<Cve>, CveError> {
      Ok(self.published.clone())
    }

    fn kev_added_between(&self, _: &TimeWindow) -> Result<Vec<Cve>, CveError> {
      Ok(self.kev_added.clone())
    }
  }

  fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 9, 10, 0, 0).unwrap()
  }

  fn cve(id: &str, score: Option<f32>) -> Cve {
    Cve {
      id: CveId::new(id),
      published: Utc.with_ymd_and_hms(2026, 12, 9, 1, 0, 0).unwrap(),
      status: VulnStatus::AwaitingAnalysis,
      description: "A vulnerability.".into(),
      cvss: score.map(|s| {
        Cvss::new(
          CvssVersion::V3_1,
          s,
          "",
          "CVSS:3.1/AV:L/AC:L/PR:H/UI:R/S:U/C:H/I:H/A:H",
          "nvd@nist.gov",
        )
      }),
      kev: None,
      exploitation: None,
      products: vec![],
      cwes: vec![],
    }
  }

  fn with_kev(mut c: Cve) -> Cve {
    c.kev = Some(KevInfo {
      date_added: NaiveDate::from_ymd_opt(2026, 12, 9).unwrap(),
      due_date: None,
      required_action: None,
      vulnerability_name: None,
    });
    c
  }

  fn ids(result: &[ScoredCve]) -> Vec<&str> {
    result.iter().map(|s| s.cve().id.as_str()).collect()
  }

  #[test]
  fn merges_sources_and_prefers_kev_record() {
    let service = ImportantCveService::new(FakeSource {
      published: vec![
        cve("CVE-2026-0001", Some(5.0)),
        cve("CVE-2026-0002", Some(9.8)),
      ],
      kev_added: vec![
        with_kev(cve("CVE-2026-0001", Some(5.0))),
        with_kev(cve("CVE-2020-0001", None)),
      ],
    });
    let result = service.top(now(), 10).unwrap();
    assert_eq!(
      ids(&result),
      vec!["CVE-2026-0001", "CVE-2020-0001", "CVE-2026-0002"]
    );
    assert!(result[0].cve().is_in_kev());
  }

  #[test]
  fn excludes_rejected() {
    let mut rejected = cve("CVE-2026-0003", Some(10.0));
    rejected.status = VulnStatus::Rejected;
    let service = ImportantCveService::new(FakeSource {
      published: vec![rejected, cve("CVE-2026-0004", None)],
      kev_added: vec![],
    });
    assert_eq!(ids(&service.top(now(), 10).unwrap()), vec!["CVE-2026-0004"]);
  }

  #[test]
  fn sorts_ties_by_cvss_then_date_then_id_and_truncates() {
    let mut older = cve("CVE-2026-0010", Some(6.5));
    older.published = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
    let service = ImportantCveService::new(FakeSource {
      published: vec![
        cve("CVE-2026-0012", None),
        older,
        cve("CVE-2026-0011", Some(6.5)),
        cve("CVE-2026-0013", Some(6.9)),
        cve("CVE-2026-0009", None),
      ],
      kev_added: vec![],
    });
    let result = service.top(now(), 4).unwrap();
    assert_eq!(
      ids(&result),
      vec![
        "CVE-2026-0013",
        "CVE-2026-0011",
        "CVE-2026-0010",
        "CVE-2026-0009"
      ]
    );
  }

  #[test]
  fn rejects_zero() {
    let service = ImportantCveService::new(FakeSource {
      published: vec![],
      kev_added: vec![],
    });
    assert!(matches!(
      service.top(now(), 0),
      Err(CveError::InvalidArgument(_))
    ));
  }
}

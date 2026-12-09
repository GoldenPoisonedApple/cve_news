use std::cmp::Ordering;
use std::collections::HashMap;

use chrono::{DateTime, Utc};

use crate::domain::{CveId, CveSource, ScoredCve, ScoringPolicy, SkippedRecord, TimeWindow};
use crate::error::CveError;

/// ユースケースの結果。重要度順の CVE と、変換できず除外したレコードを保持します。
#[derive(Debug, Clone, PartialEq)]
pub struct ImportantCves {
  items: Vec<ScoredCve>,
  skipped: Vec<SkippedRecord>,
}

impl ImportantCves {
  /// 重要度の高い順。
  pub fn items(&self) -> &[ScoredCve] {
    &self.items
  }

  /// 取得できたがドメインモデルへ変換できず、評価対象から外したレコード。
  pub fn skipped(&self) -> &[SkippedRecord] {
    &self.skipped
  }

  pub fn into_items(self) -> Vec<ScoredCve> {
    self.items
  }
}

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
  pub fn top(&self, now: DateTime<Utc>, n: usize) -> Result<ImportantCves, CveError> {
    if n == 0 {
      return Err(CveError::InvalidArgument("n must be greater than 0".into()));
    }
    let window = TimeWindow::last_24_hours(now);
    let published = self.source.published_between(&window)?;
    let kev_added = self.source.kev_added_between(&window)?;

    let mut candidates: HashMap<CveId, _> = HashMap::new();
    for cve in published.cves.into_iter().chain(kev_added.cves) {
      let merged = match candidates.remove(cve.id()) {
        Some(existing) => cve.merge(existing),
        None => cve,
      };
      candidates.insert(merged.id().clone(), merged);
    }

    let mut items: Vec<ScoredCve> = candidates
      .into_values()
      .filter(|cve| !cve.is_rejected())
      .map(|cve| self.policy.score(cve))
      .collect();
    items.sort_by(compare_importance);
    items.truncate(n);

    let mut skipped = published.skipped;
    skipped.extend(kev_added.skipped);
    Ok(ImportantCves { items, skipped })
  }
}

/// 合計スコア降順、CVSS 降順（無しは最後）、直近の出来事の日時降順、CVE ID 昇順。
fn compare_importance(a: &ScoredCve, b: &ScoredCve) -> Ordering {
  let cvss = |s: &ScoredCve| s.cve().cvss().map(|c| c.base_score());
  b.score()
    .cmp(&a.score())
    .then_with(|| match (cvss(a), cvss(b)) {
      (Some(x), Some(y)) => y.total_cmp(&x),
      (Some(_), None) => Ordering::Less,
      (None, Some(_)) => Ordering::Greater,
      (None, None) => Ordering::Equal,
    })
    .then_with(|| b.cve().latest_event_at().cmp(&a.cve().latest_event_at()))
    .then_with(|| a.cve().id().cmp(b.cve().id()))
}

#[cfg(test)]
mod tests {
  use chrono::{NaiveDate, TimeZone};

  use super::*;
  use crate::domain::{Cve, Cvss, CvssVersion, FetchedCves, KevInfo, VulnStatus};

  #[derive(Default)]
  struct FakeSource {
    published: FetchedCves,
    kev_added: FetchedCves,
  }

  impl CveSource for FakeSource {
    fn published_between(&self, _: &TimeWindow) -> Result<FetchedCves, CveError> {
      Ok(self.published.clone())
    }

    fn kev_added_between(&self, _: &TimeWindow) -> Result<FetchedCves, CveError> {
      Ok(self.kev_added.clone())
    }
  }

  fn fetched(cves: Vec<Cve>) -> FetchedCves {
    FetchedCves {
      cves,
      skipped: vec![],
    }
  }

  fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 9, 10, 0, 0).unwrap()
  }

  fn cve(id: &str, score: Option<f32>) -> Cve {
    cve_published(
      id,
      score,
      Utc.with_ymd_and_hms(2026, 12, 9, 1, 0, 0).unwrap(),
    )
  }

  fn cve_published(id: &str, score: Option<f32>, published: DateTime<Utc>) -> Cve {
    let cvss = score.map(|s| {
      Cvss::new(
        CvssVersion::V3_1,
        s,
        "",
        "CVSS:3.1/AV:L/AC:L/PR:H/UI:R/S:U/C:H/I:H/A:H",
        "nvd@nist.gov",
      )
      .unwrap()
    });
    Cve::new(
      CveId::parse(id).unwrap(),
      published,
      VulnStatus::AwaitingAnalysis,
      "A vulnerability.",
    )
    .with_cvss(cvss)
  }

  fn with_kev(c: Cve) -> Cve {
    let kev = KevInfo::new(
      NaiveDate::from_ymd_opt(2026, 12, 9).unwrap(),
      None,
      None,
      None,
    );
    c.with_kev(Some(kev))
  }

  fn ids(result: &ImportantCves) -> Vec<&str> {
    result
      .items()
      .iter()
      .map(|s| s.cve().id().as_str())
      .collect()
  }

  #[test]
  fn merges_sources_and_keeps_kev() {
    let service = ImportantCveService::new(FakeSource {
      published: fetched(vec![
        cve("CVE-2026-0001", Some(5.0)),
        cve("CVE-2026-0002", Some(9.8)),
      ]),
      kev_added: fetched(vec![
        with_kev(cve("CVE-2026-0001", Some(5.0))),
        with_kev(cve("CVE-2020-0001", None)),
      ]),
    });
    let result = service.top(now(), 10).unwrap();
    assert_eq!(
      ids(&result),
      vec!["CVE-2026-0001", "CVE-2020-0001", "CVE-2026-0002"]
    );
    assert!(result.items()[0].cve().is_in_kev());
  }

  #[test]
  fn excludes_rejected() {
    let rejected = Cve::new(
      CveId::parse("CVE-2026-0003").unwrap(),
      now(),
      VulnStatus::Rejected,
      "",
    );
    let service = ImportantCveService::new(FakeSource {
      published: fetched(vec![rejected, cve("CVE-2026-0004", None)]),
      ..Default::default()
    });
    assert_eq!(ids(&service.top(now(), 10).unwrap()), vec!["CVE-2026-0004"]);
  }

  #[test]
  fn sorts_ties_by_cvss_then_date_then_id_and_truncates() {
    let older = cve_published(
      "CVE-2026-0010",
      Some(6.5),
      Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap(),
    );
    let service = ImportantCveService::new(FakeSource {
      published: fetched(vec![
        cve("CVE-2026-0012", None),
        older,
        cve("CVE-2026-0011", Some(6.5)),
        cve("CVE-2026-0013", Some(6.9)),
        cve("CVE-2026-0009", None),
      ]),
      ..Default::default()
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
  fn reports_skipped_records_from_both_sources() {
    let service = ImportantCveService::new(FakeSource {
      published: FetchedCves {
        cves: vec![cve("CVE-2026-0020", None)],
        skipped: vec![SkippedRecord::new(Some("CVE-2026-0021".into()), "bad date")],
      },
      kev_added: FetchedCves {
        cves: vec![],
        skipped: vec![SkippedRecord::new(None, "bad structure")],
      },
    });
    let result = service.top(now(), 10).unwrap();
    assert_eq!(ids(&result), vec!["CVE-2026-0020"]);
    assert_eq!(result.skipped().len(), 2);
  }

  #[test]
  fn rejects_zero() {
    let service = ImportantCveService::new(FakeSource::default());
    assert!(matches!(
      service.top(now(), 0),
      Err(CveError::InvalidArgument(_))
    ));
  }
}

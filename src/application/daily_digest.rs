use cve::{CveError, CveSource, ImportantCveService, ScoredCve};
use time::UtcDateTime;

use super::ports::{CveExplainer, Notifier, PortError};
use crate::card::{self, CardError};
use crate::domain::{Digest, DigestItem, Explanation};

/// 配信の失敗。LLM の失敗は代替して続行するため含まない。
#[derive(Debug, thiserror::Error)]
pub enum DigestError {
  #[error("failed to fetch CVEs: {0}")]
  Fetch(#[from] CveError),
  #[error("failed to render card for {id}: {source}")]
  Card { id: String, source: CardError },
  #[error("failed to notify: {0}")]
  Notify(PortError),
}

/// 直近24時間の重要な CVE を取得し、解説とカードを添えて配信するユースケース。
pub struct DailyDigestService<S, E, N> {
  cves: ImportantCveService<S>,
  explainer: E,
  notifier: N,
  count: usize,
}

impl<S: CveSource, E: CveExplainer, N: Notifier> DailyDigestService<S, E, N> {
  /// `count` は配信する最大件数。
  pub fn new(source: S, explainer: E, notifier: N, count: usize) -> Self {
    Self {
      cves: ImportantCveService::new(source),
      explainer,
      notifier,
      count,
    }
  }

  /// 外部 API のレート制限を避けるため、解説とカード生成はいずれも直列に行う。
  pub fn run(&self, now: UtcDateTime) -> Result<Digest, DigestError> {
    let important = self.cves.top(now, self.count)?;
    let skipped = important.skipped().to_vec();
    let scored = important.into_items();

    let explanations: Vec<Explanation> = scored.iter().map(|s| self.explain(s)).collect();
    let items = scored
      .into_iter()
      .zip(explanations)
      .map(|(scored, explanation)| {
        let png = card::render_png(scored.cve()).map_err(|source| DigestError::Card {
          id: scored.cve().id().to_string(),
          source,
        })?;
        Ok(DigestItem::new(scored, explanation, png))
      })
      .collect::<Result<Vec<_>, DigestError>>()?;

    let digest = Digest::new(items, skipped);
    self.notifier.notify(&digest).map_err(DigestError::Notify)?;
    Ok(digest)
  }

  /// LLM が失敗、または空の回答を返した場合は NVD の説明文で代替する。
  fn explain(&self, scored: &ScoredCve) -> Explanation {
    let cve = scored.cve();
    match self.explainer.explain(cve.id()) {
      Ok(text) => Explanation::from_llm(&text).unwrap_or_else(|| {
        eprintln!(
          "warn: {}: LLM returned empty text, using NVD description",
          cve.id()
        );
        Explanation::nvd_fallback(cve)
      }),
      Err(e) => {
        eprintln!("warn: {}: LLM failed, using NVD description: {e}", cve.id());
        Explanation::nvd_fallback(cve)
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use std::cell::RefCell;
  use std::rc::Rc;

  use cve::{Cve, CveId, Cvss, CvssVersion, FetchedCves, SkippedRecord, TimeWindow, VulnStatus};
  use time::macros::utc_datetime;

  use super::*;
  use crate::domain::ExplanationSource;

  #[derive(Default)]
  struct FakeSource(FetchedCves);

  impl CveSource for FakeSource {
    fn published_between(&self, _: &TimeWindow) -> Result<FetchedCves, CveError> {
      Ok(self.0.clone())
    }

    fn kev_added_between(&self, _: &TimeWindow) -> Result<FetchedCves, CveError> {
      Ok(FetchedCves::default())
    }
  }

  /// 呼び出された CVE ID を記録し、`failing` に含まれる ID では失敗する。
  #[derive(Default, Clone)]
  struct FakeExplainer {
    calls: Rc<RefCell<Vec<String>>>,
    failing: Vec<&'static str>,
    blank: Vec<&'static str>,
  }

  impl CveExplainer for FakeExplainer {
    fn explain(&self, id: &CveId) -> Result<String, PortError> {
      self.calls.borrow_mut().push(id.to_string());
      if self.failing.contains(&id.as_str()) {
        return Err("boom".into());
      }
      if self.blank.contains(&id.as_str()) {
        return Ok("  ".into());
      }
      Ok(format!("{id} の解説"))
    }
  }

  #[derive(Default, Clone)]
  struct FakeNotifier(Rc<RefCell<Vec<Digest>>>);

  impl Notifier for FakeNotifier {
    fn notify(&self, digest: &Digest) -> Result<(), PortError> {
      self.0.borrow_mut().push(digest.clone());
      Ok(())
    }
  }

  fn now() -> UtcDateTime {
    utc_datetime!(2026-12-09 10:00)
  }

  fn cve(id: &str, score: f32) -> Cve {
    let cvss = Cvss::new(
      CvssVersion::V3_1,
      score,
      "",
      "CVSS:3.1/AV:L/AC:L/PR:H/UI:R/S:U/C:H/I:H/A:H",
      "nvd@nist.gov",
    )
    .unwrap();
    Cve::new(
      CveId::parse(id).unwrap(),
      utc_datetime!(2026-12-09 1:00),
      VulnStatus::AwaitingAnalysis,
      "NVD description.",
    )
    .with_cvss(Some(cvss))
  }

  fn source(cves: Vec<Cve>, skipped: Vec<SkippedRecord>) -> FakeSource {
    FakeSource(FetchedCves { cves, skipped })
  }

  fn ids(digest: &Digest) -> Vec<&str> {
    digest
      .items()
      .iter()
      .map(|i| i.scored().cve().id().as_str())
      .collect()
  }

  #[test]
  fn explains_in_importance_order_and_notifies_once() {
    let explainer = FakeExplainer::default();
    let notifier = FakeNotifier::default();
    let service = DailyDigestService::new(
      source(
        vec![
          cve("CVE-2026-0001", 5.0),
          cve("CVE-2026-0002", 9.8),
          cve("CVE-2026-0003", 7.5),
          cve("CVE-2026-0004", 4.0),
        ],
        vec![SkippedRecord::new(None, "bad")],
      ),
      explainer.clone(),
      notifier.clone(),
      3,
    );

    let digest = service.run(now()).unwrap();

    let expected = vec!["CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0001"];
    assert_eq!(ids(&digest), expected);
    assert_eq!(*explainer.calls.borrow(), expected);
    assert_eq!(digest.skipped().len(), 1);
    assert!(digest.items().iter().all(|i| !i.card_png().is_empty()));
    assert_eq!(*notifier.0.borrow(), vec![digest]);
  }

  #[test]
  fn falls_back_to_nvd_description_when_llm_fails_or_is_blank() {
    let explainer = FakeExplainer {
      failing: vec!["CVE-2026-0001"],
      blank: vec!["CVE-2026-0002"],
      ..Default::default()
    };
    let service = DailyDigestService::new(
      source(
        vec![
          cve("CVE-2026-0001", 9.8),
          cve("CVE-2026-0002", 8.0),
          cve("CVE-2026-0003", 7.0),
        ],
        vec![],
      ),
      explainer,
      FakeNotifier::default(),
      3,
    );

    let digest = service.run(now()).unwrap();

    let explanations: Vec<_> = digest
      .items()
      .iter()
      .map(|i| (i.explanation().source(), i.explanation().text()))
      .collect();
    assert_eq!(
      explanations,
      vec![
        (ExplanationSource::NvdFallback, "NVD description."),
        (ExplanationSource::NvdFallback, "NVD description."),
        (ExplanationSource::Llm, "CVE-2026-0003 の解説"),
      ]
    );
  }

  #[test]
  fn notifies_even_when_no_cves() {
    let notifier = FakeNotifier::default();
    let service = DailyDigestService::new(
      FakeSource::default(),
      FakeExplainer::default(),
      notifier.clone(),
      3,
    );

    let digest = service.run(now()).unwrap();

    assert!(digest.has_no_cves());
    assert_eq!(notifier.0.borrow().len(), 1);
  }
}

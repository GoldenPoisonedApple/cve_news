use std::fmt;

use super::{AttackVector, Cve, Exploitation, PrivilegesRequired, UserInteraction, WatchedProduct};

/// 加点理由。点数は理由ごとに固定です。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ScoreReason {
  Kev,
  CriticalCvss(f32),
  HighCvss(f32),
  ElevatedCvss(f32),
  RemoteCodeExecution,
  NoAuthentication,
  NetworkAttack,
  NoUserInteraction,
  ActivelyExploited,
  PublicProofOfConcept,
  WatchedProduct(WatchedProduct),
}

impl ScoreReason {
  pub fn points(&self) -> u32 {
    match self {
      Self::Kev => 100,
      Self::CriticalCvss(_) => 40,
      Self::HighCvss(_) => 20,
      Self::ElevatedCvss(_) => 10,
      Self::RemoteCodeExecution => 30,
      Self::NoAuthentication => 20,
      Self::NetworkAttack => 20,
      Self::NoUserInteraction => 10,
      Self::ActivelyExploited => 20,
      // VulDB 系の CVE で定型的に付与されており判別力が低いため、低めの配点にします。
      Self::PublicProofOfConcept => 5,
      Self::WatchedProduct(_) => 10,
    }
  }
}

impl fmt::Display for ScoreReason {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Kev => write!(f, "KEV掲載"),
      Self::CriticalCvss(s) => write!(f, "CVSS {s:.1} (>= 9.0)"),
      Self::HighCvss(s) => write!(f, "CVSS {s:.1} (>= 8.0)"),
      Self::ElevatedCvss(s) => write!(f, "CVSS {s:.1} (>= 7.0)"),
      Self::RemoteCodeExecution => write!(f, "リモートコード実行"),
      Self::NoAuthentication => write!(f, "認証不要"),
      Self::NetworkAttack => write!(f, "ネットワーク経由で攻撃可能"),
      Self::NoUserInteraction => write!(f, "ユーザー操作不要"),
      Self::ActivelyExploited => write!(f, "悪用確認済み"),
      Self::PublicProofOfConcept => write!(f, "PoC公開"),
      Self::WatchedProduct(p) => write!(f, "注目製品: {p}"),
    }?;
    write!(f, " +{}", self.points())
  }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ImportanceScore(u32);

impl ImportanceScore {
  pub fn value(&self) -> u32 {
    self.0
  }
}

impl fmt::Display for ImportanceScore {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}", self.0)
  }
}

/// 重要度を評価済みの CVE。`ScoringPolicy` からのみ生成されます。
#[derive(Debug, Clone, PartialEq)]
pub struct ScoredCve {
  cve: Cve,
  score: ImportanceScore,
  reasons: Vec<ScoreReason>,
}

impl ScoredCve {
  pub fn cve(&self) -> &Cve {
    &self.cve
  }

  pub fn score(&self) -> ImportanceScore {
    self.score
  }

  pub fn reasons(&self) -> &[ScoreReason] {
    &self.reasons
  }

  pub fn nvd_url(&self) -> String {
    self.cve.nvd_url()
  }

  pub fn into_cve(self) -> Cve {
    self.cve
  }
}

/// 固定規則による重要度評価。
#[derive(Debug, Clone, Copy, Default)]
pub struct ScoringPolicy;

impl ScoringPolicy {
  const RCE_PHRASES: [&'static str; 3] = [
    "remote code execution",
    "arbitrary code",
    "arbitrary command",
  ];

  pub fn score(&self, cve: Cve) -> ScoredCve {
    let reasons = self.reasons(&cve);
    let score = ImportanceScore(reasons.iter().map(ScoreReason::points).sum());
    ScoredCve {
      cve,
      score,
      reasons,
    }
  }

  fn reasons(&self, cve: &Cve) -> Vec<ScoreReason> {
    let mut reasons = Vec::new();

    if cve.is_in_kev() {
      reasons.push(ScoreReason::Kev);
    }

    if let Some(cvss) = &cve.cvss {
      let score = cvss.base_score();
      if score >= 9.0 {
        reasons.push(ScoreReason::CriticalCvss(score));
      } else if score >= 8.0 {
        reasons.push(ScoreReason::HighCvss(score));
      } else if score >= 7.0 {
        reasons.push(ScoreReason::ElevatedCvss(score));
      }
    }

    if self.is_remote_code_execution(cve) {
      reasons.push(ScoreReason::RemoteCodeExecution);
    }

    if let Some(cvss) = &cve.cvss {
      if cvss.privileges_required() == Some(PrivilegesRequired::None) {
        reasons.push(ScoreReason::NoAuthentication);
      }
      if cvss.attack_vector() == Some(AttackVector::Network) {
        reasons.push(ScoreReason::NetworkAttack);
      }
      if cvss.user_interaction() == Some(UserInteraction::None) {
        reasons.push(ScoreReason::NoUserInteraction);
      }
    }

    match cve.exploitation {
      Some(Exploitation::Active) => reasons.push(ScoreReason::ActivelyExploited),
      Some(Exploitation::ProofOfConcept) => reasons.push(ScoreReason::PublicProofOfConcept),
      Some(Exploitation::None) | None => {}
    }

    if let Some(product) = self.watched_product(cve) {
      reasons.push(ScoreReason::WatchedProduct(product));
    }

    reasons
  }

  fn is_remote_code_execution(&self, cve: &Cve) -> bool {
    if cve.cwes.iter().any(|cwe| cwe.is_code_execution()) {
      return true;
    }
    let description = cve.description.to_lowercase();
    Self::RCE_PHRASES.iter().any(|p| description.contains(p))
  }

  // 複数一致しても加点は1回のみのため、最初に一致した製品を返します。
  fn watched_product(&self, cve: &Cve) -> Option<WatchedProduct> {
    if cve.products.is_empty() {
      return WatchedProduct::ALL
        .into_iter()
        .find(|w| w.mentioned_in(&cve.description));
    }
    WatchedProduct::ALL
      .into_iter()
      .find(|w| cve.products.iter().any(|p| w.matches(p)))
  }
}

#[cfg(test)]
mod tests {
  use chrono::{NaiveDate, TimeZone, Utc};

  use super::*;
  use crate::domain::{AffectedProduct, CveId, Cvss, CvssVersion, Cwe, KevInfo, VulnStatus};

  fn cve() -> Cve {
    Cve {
      id: CveId::new("CVE-2026-0001"),
      published: Utc.with_ymd_and_hms(2026, 12, 8, 0, 0, 0).unwrap(),
      status: VulnStatus::Received,
      description: "A vulnerability.".into(),
      cvss: None,
      kev: None,
      exploitation: None,
      products: vec![],
      cwes: vec![],
    }
  }

  fn cvss(score: f32, vector: &str) -> Cvss {
    Cvss::new(CvssVersion::V3_1, score, "", vector, "nvd@nist.gov")
  }

  #[test]
  fn plain_cve_scores_zero() {
    let scored = ScoringPolicy.score(cve());
    assert_eq!(scored.score().value(), 0);
    assert!(scored.reasons().is_empty());
  }

  #[test]
  fn kev_adds_100() {
    let mut c = cve();
    c.kev = Some(KevInfo {
      date_added: NaiveDate::from_ymd_opt(2026, 12, 8).unwrap(),
      due_date: None,
      required_action: None,
      vulnerability_name: None,
    });
    assert_eq!(ScoringPolicy.score(c).score().value(), 100);
  }

  #[test]
  fn cvss_bands_are_exclusive_and_inclusive_at_boundaries() {
    let local = "CVSS:3.1/AV:L/AC:L/PR:H/UI:R/S:U/C:H/I:H/A:H";
    let cases = [
      (9.0, 40),
      (8.9, 20),
      (8.0, 20),
      (7.9, 10),
      (7.0, 10),
      (6.9, 0),
    ];
    for (score, expected) in cases {
      let mut c = cve();
      c.cvss = Some(cvss(score, local));
      assert_eq!(ScoringPolicy.score(c).score().value(), expected, "{score}");
    }
  }

  #[test]
  fn worst_case_vector_adds_all_vector_points() {
    let mut c = cve();
    c.cvss = Some(cvss(9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"));
    c.cwes = vec![Cwe::parse("CWE-78").unwrap()];
    // CVSS 40 + RCE 30 + 認証不要 20 + ネットワーク 20 + 操作不要 10
    assert_eq!(ScoringPolicy.score(c).score().value(), 120);
  }

  #[test]
  fn rce_detected_from_description() {
    let mut c = cve();
    c.description = "Allows Remote Code Execution via crafted request.".into();
    assert_eq!(
      ScoringPolicy.score(c).reasons(),
      &[ScoreReason::RemoteCodeExecution]
    );
  }

  #[test]
  fn exploitation_points() {
    let mut active = cve();
    active.exploitation = Some(Exploitation::Active);
    assert_eq!(ScoringPolicy.score(active).score().value(), 20);

    let mut poc = cve();
    poc.exploitation = Some(Exploitation::ProofOfConcept);
    assert_eq!(ScoringPolicy.score(poc).score().value(), 5);
  }

  #[test]
  fn watched_product_counted_once() {
    let mut c = cve();
    c.products = vec![
      AffectedProduct::new("Microsoft", "Windows 11 Version 24H2"),
      AffectedProduct::new("Microsoft", "Microsoft Exchange Server 2019"),
    ];
    assert_eq!(ScoringPolicy.score(c).score().value(), 10);
  }

  #[test]
  fn description_fallback_only_without_structured_products() {
    let mut with_products = cve();
    with_products.description = "A flaw in OpenSSL allows ...".into();
    with_products.products = vec![AffectedProduct::new("Acme", "Widget")];
    assert_eq!(ScoringPolicy.score(with_products).score().value(), 0);

    let mut without_products = cve();
    without_products.description = "A flaw in OpenSSL allows ...".into();
    assert_eq!(ScoringPolicy.score(without_products).score().value(), 10);
  }
}

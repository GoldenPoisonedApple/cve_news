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
      // AV / PR / UI は CVSS 基本値の算出にすでに含まれるため、二重計上を避けて小さく配点します。
      // 同点時の差を付ける補助的な役割に留めます。
      Self::NoAuthentication => 5,
      Self::NetworkAttack => 5,
      Self::NoUserInteraction => 5,
      // KEV 掲載前の段階で CISA や CNA が悪用を確認したもの。KEV に次ぐ強い兆候として扱います。
      Self::ActivelyExploited => 50,
      // VulDB 系の CVE で定型的に付与されており判別力が低いため、低めの配点にします。
      Self::PublicProofOfConcept => 5,
      // CVSS に表れない「影響範囲の広さ」を表します。Patch Tuesday には Windows だけで
      // 全体の3割超が一致するため、CVSS の帯1段（Critical と High の差 20点）を覆さない配点に留めます。
      Self::WatchedProduct(_) => 15,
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

    if let Some(cvss) = cve.cvss() {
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

    if let Some(cvss) = cve.cvss() {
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

    match cve.exploitation() {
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
    if cve.cwes().iter().any(|cwe| cwe.is_code_execution()) {
      return true;
    }
    let description = cve.description().to_lowercase();
    Self::RCE_PHRASES.iter().any(|p| description.contains(p))
  }

  // 複数一致しても加点は1回のみのため、最初に一致した製品を返します。
  fn watched_product(&self, cve: &Cve) -> Option<WatchedProduct> {
    if cve.products().is_empty() {
      return WatchedProduct::ALL
        .into_iter()
        .find(|w| w.mentioned_in(cve.description()));
    }
    WatchedProduct::ALL
      .into_iter()
      .find(|w| cve.products().iter().any(|p| w.matches(p)))
  }
}

#[cfg(test)]
mod tests {
  use chrono::{NaiveDate, TimeZone, Utc};

  use super::*;
  use crate::domain::{AffectedProduct, CveId, Cvss, CvssVersion, Cwe, KevInfo, VulnStatus};

  fn cve() -> Cve {
    cve_with_description("A vulnerability.")
  }

  fn cve_with_description(description: &str) -> Cve {
    Cve::new(
      CveId::parse("CVE-2026-0001").unwrap(),
      Utc.with_ymd_and_hms(2026, 12, 8, 0, 0, 0).unwrap(),
      VulnStatus::Received,
      description,
    )
  }

  fn cvss(score: f32, vector: &str) -> Option<Cvss> {
    Some(Cvss::new(CvssVersion::V3_1, score, "", vector, "nvd@nist.gov").unwrap())
  }

  const WORST_VECTOR: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";

  #[test]
  fn plain_cve_scores_zero() {
    let scored = ScoringPolicy.score(cve());
    assert_eq!(scored.score().value(), 0);
    assert!(scored.reasons().is_empty());
  }

  #[test]
  fn kev_adds_100() {
    let kev = KevInfo::new(
      NaiveDate::from_ymd_opt(2026, 12, 8).unwrap(),
      None,
      None,
      None,
    );
    let c = cve().with_kev(Some(kev));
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
      let c = cve().with_cvss(cvss(score, local));
      assert_eq!(ScoringPolicy.score(c).score().value(), expected, "{score}");
    }
  }

  #[test]
  fn worst_case_vector_adds_all_vector_points() {
    let c = cve()
      .with_cvss(cvss(9.8, WORST_VECTOR))
      .with_cwes([Cwe::parse("CWE-78").unwrap()]);
    // CVSS 40 + RCE 30 + 認証不要 5 + ネットワーク 5 + 操作不要 5
    assert_eq!(ScoringPolicy.score(c).score().value(), 85);
  }

  #[test]
  fn watched_product_outranks_unknown_product_with_same_profile() {
    // 実データで上位が同点に張り付いた問題の回帰テスト。
    let unknown = cve()
      .with_cvss(cvss(9.8, WORST_VECTOR))
      .with_cwes([Cwe::parse("CWE-78").unwrap()])
      .with_products([AffectedProduct::new("Acme", "Widget")]);
    let watched = cve()
      .with_cvss(cvss(9.8, WORST_VECTOR))
      .with_cwes([Cwe::parse("CWE-78").unwrap()])
      .with_products([AffectedProduct::new("OpenSSL", "OpenSSL")]);
    assert!(ScoringPolicy.score(watched).score() > ScoringPolicy.score(unknown).score());
  }

  #[test]
  fn cvss_band_outweighs_watched_product() {
    // 注目製品の加点だけでは、CVSS の帯1段の差（Critical と High）を覆さないことを確認します。
    let unknown_critical = cve()
      .with_cvss(cvss(9.8, WORST_VECTOR))
      .with_cwes([Cwe::parse("CWE-78").unwrap()])
      .with_products([AffectedProduct::new("Acme", "Widget")]);
    let watched_high = cve()
      .with_cvss(cvss(8.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"))
      .with_cwes([Cwe::parse("CWE-94").unwrap()])
      .with_products([AffectedProduct::new("Microsoft", "Windows Server 2025")]);
    assert!(
      ScoringPolicy.score(unknown_critical).score() > ScoringPolicy.score(watched_high).score()
    );
  }

  #[test]
  fn rce_detected_from_description() {
    let c = cve_with_description("Allows Remote Code Execution via crafted request.");
    assert_eq!(
      ScoringPolicy.score(c).reasons(),
      &[ScoreReason::RemoteCodeExecution]
    );
  }

  #[test]
  fn exploitation_points() {
    let active = cve().with_exploitation(Some(Exploitation::Active));
    assert_eq!(ScoringPolicy.score(active).score().value(), 50);

    let poc = cve().with_exploitation(Some(Exploitation::ProofOfConcept));
    assert_eq!(ScoringPolicy.score(poc).score().value(), 5);
  }

  #[test]
  fn watched_product_counted_once() {
    let c = cve().with_products([
      AffectedProduct::new("Microsoft", "Windows 11 Version 24H2"),
      AffectedProduct::new("Linux", "Linux"),
    ]);
    assert_eq!(ScoringPolicy.score(c).score().value(), 15);
  }

  #[test]
  fn description_fallback_only_without_structured_products() {
    let with_products = cve_with_description("A flaw in OpenSSL allows ...")
      .with_products([AffectedProduct::new("Acme", "Widget")]);
    assert_eq!(ScoringPolicy.score(with_products).score().value(), 0);

    let without_products = cve_with_description("A flaw in OpenSSL allows ...");
    assert_eq!(ScoringPolicy.score(without_products).score().value(), 15);
  }
}

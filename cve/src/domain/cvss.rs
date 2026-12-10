use super::{DomainError, Exploitation};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CvssVersion {
  V3_0,
  V3_1,
  V4_0,
}

impl CvssVersion {
  pub fn as_str(&self) -> &'static str {
    match self {
      Self::V3_0 => "3.0",
      Self::V3_1 => "3.1",
      Self::V4_0 => "4.0",
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttackVector {
  Network,
  Adjacent,
  Local,
  Physical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegesRequired {
  None,
  Low,
  High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserInteraction {
  None,
  // v3 の R、v4 の P / A をまとめて「操作が必要」とみなします。
  Required,
}

/// CVSS 評価の値オブジェクト。各メトリクスはベクター文字列から導出します。
#[derive(Debug, Clone, PartialEq)]
pub struct Cvss {
  version: CvssVersion,
  base_score: f32,
  severity: String,
  vector: String,
  source: String,
}

impl Cvss {
  /// 基本値が 0.0〜10.0 の範囲外、またはベクター文字列が `CVSS:<version>/` で始まらない場合はエラーです。
  pub fn new(
    version: CvssVersion,
    base_score: f32,
    severity: impl Into<String>,
    vector: impl Into<String>,
    source: impl Into<String>,
  ) -> Result<Self, DomainError> {
    if !(0.0..=10.0).contains(&base_score) {
      return Err(DomainError::InvalidCvssScore(base_score));
    }
    let vector = vector.into();
    if !vector.starts_with(&format!("CVSS:{}/", version.as_str())) {
      return Err(DomainError::InvalidCvssVector(vector));
    }
    Ok(Self {
      version,
      base_score,
      severity: severity.into(),
      vector,
      source: source.into(),
    })
  }

  pub fn version(&self) -> CvssVersion {
    self.version
  }

  pub fn base_score(&self) -> f32 {
    self.base_score
  }

  pub fn severity(&self) -> &str {
    &self.severity
  }

  pub fn vector(&self) -> &str {
    &self.vector
  }

  /// 評価を付与した組織（`nvd@nist.gov` または CNA）。
  pub fn source(&self) -> &str {
    &self.source
  }

  pub fn attack_vector(&self) -> Option<AttackVector> {
    match self.metric("AV")? {
      "N" => Some(AttackVector::Network),
      "A" => Some(AttackVector::Adjacent),
      "L" => Some(AttackVector::Local),
      "P" => Some(AttackVector::Physical),
      _ => None,
    }
  }

  pub fn privileges_required(&self) -> Option<PrivilegesRequired> {
    match self.metric("PR")? {
      "N" => Some(PrivilegesRequired::None),
      "L" => Some(PrivilegesRequired::Low),
      "H" => Some(PrivilegesRequired::High),
      _ => None,
    }
  }

  pub fn user_interaction(&self) -> Option<UserInteraction> {
    match self.metric("UI")? {
      "N" => Some(UserInteraction::None),
      "R" | "P" | "A" => Some(UserInteraction::Required),
      _ => None,
    }
  }

  /// v4 の Exploit Maturity (E)。v3 には存在せず、未定義 (X) の場合も None になります。
  pub fn exploitation(&self) -> Option<Exploitation> {
    if self.version != CvssVersion::V4_0 {
      return None;
    }
    match self.metric("E")? {
      "A" => Some(Exploitation::Active),
      "P" => Some(Exploitation::ProofOfConcept),
      "U" => Some(Exploitation::None),
      _ => None,
    }
  }

  fn metric(&self, key: &str) -> Option<&str> {
    self
      .vector
      .split('/')
      .filter_map(|part| part.split_once(':'))
      .find(|(k, _)| *k == key)
      .map(|(_, v)| v)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parses_v31_vector() {
    let cvss = Cvss::new(
      CvssVersion::V3_1,
      9.8,
      "CRITICAL",
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "nvd@nist.gov",
    )
    .unwrap();
    assert_eq!(cvss.attack_vector(), Some(AttackVector::Network));
    assert_eq!(cvss.privileges_required(), Some(PrivilegesRequired::None));
    assert_eq!(cvss.user_interaction(), Some(UserInteraction::None));
    assert_eq!(cvss.exploitation(), None);
  }

  #[test]
  fn parses_v40_vector_without_confusing_similar_keys() {
    // MAV や MPR など接頭辞が同じキーに誤って一致しないことを確認します。
    let cvss = Cvss::new(
      CvssVersion::V4_0,
      5.5,
      "MEDIUM",
      "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:A/MAV:N/MPR:N",
      "cna@example.com",
    )
    .unwrap();
    assert_eq!(cvss.attack_vector(), Some(AttackVector::Local));
    assert_eq!(cvss.privileges_required(), Some(PrivilegesRequired::High));
    assert_eq!(cvss.user_interaction(), Some(UserInteraction::Required));
    assert_eq!(cvss.exploitation(), Some(Exploitation::Active));
  }

  #[test]
  fn rejects_out_of_range_score_and_mismatched_vector() {
    let vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
    assert!(Cvss::new(CvssVersion::V3_1, 10.1, "", vector, "x").is_err());
    assert!(Cvss::new(CvssVersion::V3_1, f32::NAN, "", vector, "x").is_err());
    assert!(Cvss::new(CvssVersion::V4_0, 9.8, "", vector, "x").is_err());
  }
}

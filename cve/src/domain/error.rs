use thiserror::Error;

/// ドメインの不変条件違反。
#[derive(Debug, Clone, PartialEq, Error)]
pub enum DomainError {
  #[error("invalid CVE ID: {0:?}")]
  InvalidCveId(String),

  #[error("CVSS base score out of range: {0}")]
  InvalidCvssScore(f32),

  #[error("CVSS vector does not match its version: {0:?}")]
  InvalidCvssVector(String),
}

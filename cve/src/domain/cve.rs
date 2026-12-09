use std::fmt;

use chrono::{DateTime, NaiveDate, Utc};

use super::Cvss;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CveId(String);

impl CveId {
  pub fn new(id: impl Into<String>) -> Self {
    Self(id.into())
  }

  pub fn as_str(&self) -> &str {
    &self.0
  }

  pub fn nvd_url(&self) -> String {
    format!("https://nvd.nist.gov/vuln/detail/{}", self.0)
  }
}

impl fmt::Display for CveId {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

/// NVD 上の分析状況。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VulnStatus {
  Received,
  AwaitingAnalysis,
  UndergoingAnalysis,
  Analyzed,
  Modified,
  Deferred,
  Rejected,
  Other(String),
}

impl VulnStatus {
  pub fn parse(s: &str) -> Self {
    match s {
      "Received" => Self::Received,
      "Awaiting Analysis" => Self::AwaitingAnalysis,
      "Undergoing Analysis" => Self::UndergoingAnalysis,
      "Analyzed" => Self::Analyzed,
      "Modified" => Self::Modified,
      "Deferred" => Self::Deferred,
      "Rejected" => Self::Rejected,
      other => Self::Other(other.to_string()),
    }
  }
}

/// CISA KEV (Known Exploited Vulnerabilities) カタログへの掲載情報。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KevInfo {
  pub date_added: NaiveDate,
  pub due_date: Option<NaiveDate>,
  pub required_action: Option<String>,
  pub vulnerability_name: Option<String>,
}

/// 影響を受ける製品。CNA の affected データと CPE の双方から生成します。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AffectedProduct {
  vendor: String,
  product: String,
}

impl AffectedProduct {
  pub fn new(vendor: impl Into<String>, product: impl Into<String>) -> Self {
    Self {
      vendor: vendor.into(),
      product: product.into(),
    }
  }

  /// `cpe:2.3:part:vendor:product:...` から生成します。CPE の `_` は空白として扱います。
  pub fn from_cpe(cpe: &str) -> Option<Self> {
    let mut parts = cpe.split(':');
    if parts.next()? != "cpe" || parts.next()? != "2.3" {
      return None;
    }
    let _part = parts.next()?;
    let vendor = parts.next()?.replace('_', " ");
    let product = parts.next()?.replace('_', " ");
    Some(Self { vendor, product })
  }

  pub fn vendor(&self) -> &str {
    &self.vendor
  }

  pub fn product(&self) -> &str {
    &self.product
  }
}

/// CWE 識別子 (例: `CWE-78`)。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Cwe(String);

impl Cwe {
  // NVD-CWE-Other / NVD-CWE-noinfo は実在の CWE ではないため受け付けません。
  pub fn parse(s: &str) -> Option<Self> {
    let number = s.strip_prefix("CWE-")?;
    number.parse::<u32>().ok()?;
    Some(Self(s.to_string()))
  }

  pub fn as_str(&self) -> &str {
    &self.0
  }

  /// コード実行に直結する弱点か。
  pub fn is_code_execution(&self) -> bool {
    const CODE_EXECUTION: [&str; 8] = [
      "CWE-94", "CWE-95", "CWE-77", "CWE-78", "CWE-502", "CWE-434", "CWE-917", "CWE-1336",
    ];
    CODE_EXECUTION.contains(&self.0.as_str())
  }
}

/// 悪用状況。CVSS v4 の Exploit Maturity と CISA SSVC の exploitation から導出します。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Exploitation {
  None,
  ProofOfConcept,
  Active,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Cve {
  pub id: CveId,
  pub published: DateTime<Utc>,
  pub status: VulnStatus,
  /// 英語の説明文。
  pub description: String,
  /// スコアリングに用いる代表 CVSS。
  pub cvss: Option<Cvss>,
  pub kev: Option<KevInfo>,
  pub exploitation: Option<Exploitation>,
  pub products: Vec<AffectedProduct>,
  pub cwes: Vec<Cwe>,
}

impl Cve {
  pub fn is_rejected(&self) -> bool {
    self.status == VulnStatus::Rejected
  }

  pub fn is_in_kev(&self) -> bool {
    self.kev.is_some()
  }

  pub fn nvd_url(&self) -> String {
    self.id.nvd_url()
  }

  /// 直近の出来事（KEV への追加または公開）の日時。並び替えに用います。
  pub fn latest_event_at(&self) -> DateTime<Utc> {
    let kev_added = self
      .kev
      .as_ref()
      .and_then(|kev| kev.date_added.and_hms_opt(0, 0, 0))
      .map(|dt| dt.and_utc());
    kev_added.map_or(self.published, |kev| kev.max(self.published))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parses_cpe() {
    let p = AffectedProduct::from_cpe("cpe:2.3:a:linux:linux_kernel:*:*:*:*:*:*:*:*").unwrap();
    assert_eq!(p.vendor(), "linux");
    assert_eq!(p.product(), "linux kernel");
    assert!(AffectedProduct::from_cpe("cpe:/a:linux:linux_kernel").is_none());
  }

  #[test]
  fn rejects_pseudo_cwe() {
    assert!(Cwe::parse("NVD-CWE-noinfo").is_none());
    assert!(Cwe::parse("CWE-78").unwrap().is_code_execution());
    assert!(!Cwe::parse("CWE-79").unwrap().is_code_execution());
  }
}

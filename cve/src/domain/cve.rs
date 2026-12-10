use std::fmt;

use time::{Date, Time, UtcDateTime};

use super::{Cvss, CvssVersion, DomainError};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CveId(String);

impl CveId {
  /// `CVE-<4桁の年>-<4桁以上の連番>` 形式のみ受け付けます。
  pub fn parse(id: &str) -> Result<Self, DomainError> {
    let valid = id
      .strip_prefix("CVE-")
      .and_then(|rest| rest.split_once('-'))
      .is_some_and(|(year, seq)| {
        year.len() == 4
          && seq.len() >= 4
          && year.bytes().all(|b| b.is_ascii_digit())
          && seq.bytes().all(|b| b.is_ascii_digit())
      });
    if !valid {
      return Err(DomainError::InvalidCveId(id.to_string()));
    }
    Ok(Self(id.to_string()))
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
  date_added: Date,
  due_date: Option<Date>,
  required_action: Option<String>,
  vulnerability_name: Option<String>,
}

impl KevInfo {
  pub fn new(
    date_added: Date,
    due_date: Option<Date>,
    required_action: Option<String>,
    vulnerability_name: Option<String>,
  ) -> Self {
    Self {
      date_added,
      due_date,
      required_action,
      vulnerability_name,
    }
  }

  pub fn date_added(&self) -> Date {
    self.date_added
  }

  /// 米国連邦機関に課される対応期限。
  pub fn due_date(&self) -> Option<Date> {
    self.due_date
  }

  pub fn required_action(&self) -> Option<&str> {
    self.required_action.as_deref()
  }

  pub fn vulnerability_name(&self) -> Option<&str> {
    self.vulnerability_name.as_deref()
  }

  /// KEV への追加日の 00:00 (UTC)。KEV の追加日は時刻を持たないためです。
  fn added_at(&self) -> UtcDateTime {
    UtcDateTime::new(self.date_added, Time::MIDNIGHT)
  }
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

  /// MITRE CWE の名称。`cwenum` に収録されていない CWE の場合は `None` です。
  pub fn name(&self) -> Option<&'static str> {
    cwenum::Cwe::try_from(self.0.as_str())
      .ok()
      .map(|cwe| cwe.name())
  }
}

/// 悪用状況。CVSS v4 の Exploit Maturity と CISA SSVC の exploitation から導出します。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Exploitation {
  None,
  ProofOfConcept,
  Active,
}

/// CVE エンティティ。同一性は `CveId` で判定します。
///
/// 必須項目は `new` で受け取り、任意項目は `with_*` で設定します。
/// 生成後は不変であり、製品と CWE は重複が除かれた状態を保ちます。
#[derive(Debug, Clone, PartialEq)]
pub struct Cve {
  id: CveId,
  published: UtcDateTime,
  status: VulnStatus,
  /// 英語の説明文。
  description: String,
  /// スコアリングに用いる代表 CVSS。
  cvss: Option<Cvss>,
  /// バージョンごとの CVSS 評価。各バージョン高々1件です。
  cvss_by_version: Vec<Cvss>,
  kev: Option<KevInfo>,
  exploitation: Option<Exploitation>,
  products: Vec<AffectedProduct>,
  cwes: Vec<Cwe>,
}

impl Cve {
  pub fn new(
    id: CveId,
    published: UtcDateTime,
    status: VulnStatus,
    description: impl Into<String>,
  ) -> Self {
    Self {
      id,
      published,
      status,
      description: description.into(),
      cvss: None,
      cvss_by_version: Vec::new(),
      kev: None,
      exploitation: None,
      products: Vec::new(),
      cwes: Vec::new(),
    }
  }

  pub fn with_cvss(mut self, cvss: Option<Cvss>) -> Self {
    self.cvss = cvss;
    self
  }

  /// 同じバージョンの評価が複数ある場合は、先に現れたものを採用します。
  pub fn with_cvss_by_version(mut self, assessments: impl IntoIterator<Item = Cvss>) -> Self {
    let mut by_version: Vec<Cvss> = Vec::new();
    for cvss in assessments {
      if !by_version.iter().any(|c| c.version() == cvss.version()) {
        by_version.push(cvss);
      }
    }
    self.cvss_by_version = by_version;
    self
  }

  pub fn with_kev(mut self, kev: Option<KevInfo>) -> Self {
    self.kev = kev;
    self
  }

  pub fn with_exploitation(mut self, exploitation: Option<Exploitation>) -> Self {
    self.exploitation = exploitation;
    self
  }

  pub fn with_products(mut self, products: impl IntoIterator<Item = AffectedProduct>) -> Self {
    self.products = dedup(products);
    self
  }

  pub fn with_cwes(mut self, cwes: impl IntoIterator<Item = Cwe>) -> Self {
    self.cwes = dedup(cwes);
    self
  }

  pub fn id(&self) -> &CveId {
    &self.id
  }

  pub fn published(&self) -> UtcDateTime {
    self.published
  }

  pub fn status(&self) -> &VulnStatus {
    &self.status
  }

  pub fn description(&self) -> &str {
    &self.description
  }

  pub fn cvss(&self) -> Option<&Cvss> {
    self.cvss.as_ref()
  }

  /// 指定バージョンの CVSS 評価。代表 CVSS とは独立に保持します。
  pub fn cvss_of(&self, version: CvssVersion) -> Option<&Cvss> {
    self.cvss_by_version.iter().find(|c| c.version() == version)
  }

  pub fn kev(&self) -> Option<&KevInfo> {
    self.kev.as_ref()
  }

  pub fn exploitation(&self) -> Option<Exploitation> {
    self.exploitation
  }

  pub fn products(&self) -> &[AffectedProduct] {
    &self.products
  }

  pub fn cwes(&self) -> &[Cwe] {
    &self.cwes
  }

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
  pub fn latest_event_at(&self) -> UtcDateTime {
    self
      .kev
      .as_ref()
      .map_or(self.published, |kev| kev.added_at().max(self.published))
  }

  /// 同一 CVE の別レコードと統合します。KEV 情報は、どちらか一方が持っていれば保持します。
  pub fn merge(self, other: Cve) -> Cve {
    debug_assert_eq!(self.id, other.id);
    let kev = other.kev.clone().or(self.kev);
    other.with_kev(kev)
  }
}

// 出現順を保ったまま重複を除きます。件数が小さいため線形探索で十分です。
fn dedup<T: PartialEq>(items: impl IntoIterator<Item = T>) -> Vec<T> {
  let mut unique = Vec::new();
  for item in items {
    if !unique.contains(&item) {
      unique.push(item);
    }
  }
  unique
}

#[cfg(test)]
mod tests {
  use time::macros::date;

  use super::*;

  #[test]
  fn parses_cpe() {
    let p = AffectedProduct::from_cpe("cpe:2.3:a:linux:linux_kernel:*:*:*:*:*:*:*:*").unwrap();
    assert_eq!(p.vendor(), "linux");
    assert_eq!(p.product(), "linux kernel");
    assert!(AffectedProduct::from_cpe("cpe:/a:linux:linux_kernel").is_none());
  }

  #[test]
  fn resolves_cwe_name() {
    assert_eq!(
      Cwe::parse("CWE-78").unwrap().name(),
      Some("Improper Neutralization of Special Elements used in an OS Command")
    );
    assert_eq!(Cwe::parse("CWE-999999").unwrap().name(), None);
  }

  #[test]
  fn rejects_pseudo_cwe() {
    assert!(Cwe::parse("NVD-CWE-noinfo").is_none());
    assert!(Cwe::parse("CWE-78").is_some());
  }

  #[test]
  fn validates_cve_id() {
    assert!(CveId::parse("CVE-2026-0001").is_ok());
    assert!(CveId::parse("CVE-2026-146691").is_ok());
    assert!(CveId::parse("CVE-26-0001").is_err());
    assert!(CveId::parse("CVE-2026-001").is_err());
    assert!(CveId::parse("GHSA-xxxx-yyyy").is_err());
  }

  #[test]
  fn deduplicates_products_and_cwes() {
    let id = CveId::parse("CVE-2026-0001").unwrap();
    let cve = Cve::new(id, UtcDateTime::now(), VulnStatus::Received, "")
      .with_products([
        AffectedProduct::new("a", "b"),
        AffectedProduct::new("a", "b"),
      ])
      .with_cwes([Cwe::parse("CWE-78").unwrap(), Cwe::parse("CWE-78").unwrap()]);
    assert_eq!(cve.products().len(), 1);
    assert_eq!(cve.cwes().len(), 1);
  }

  #[test]
  fn keeps_first_cvss_per_version() {
    let cvss = |version: CvssVersion, prefix: &str, source: &str| {
      Cvss::new(version, 5.0, "MEDIUM", format!("{prefix}/AV:N"), source).unwrap()
    };
    let id = CveId::parse("CVE-2026-0001").unwrap();
    let cve = Cve::new(id, UtcDateTime::now(), VulnStatus::Received, "").with_cvss_by_version([
      cvss(CvssVersion::V3_1, "CVSS:3.1", "nvd@nist.gov"),
      cvss(CvssVersion::V3_1, "CVSS:3.1", "cna@example.com"),
      cvss(CvssVersion::V4_0, "CVSS:4.0", "cna@example.com"),
    ]);
    assert_eq!(
      cve.cvss_of(CvssVersion::V3_1).unwrap().source(),
      "nvd@nist.gov"
    );
    assert!(cve.cvss_of(CvssVersion::V4_0).is_some());
    assert!(cve.cvss_of(CvssVersion::V3_0).is_none());
  }

  #[test]
  fn merge_keeps_kev_from_either_record() {
    let id = CveId::parse("CVE-2026-0001").unwrap();
    let kev = KevInfo::new(date!(2026 - 12 - 09), None, None, None);
    let plain = Cve::new(id.clone(), UtcDateTime::now(), VulnStatus::Received, "");
    let with_kev = plain.clone().with_kev(Some(kev));
    assert!(with_kev.clone().merge(plain.clone()).is_in_kev());
    assert!(plain.merge(with_kev).is_in_kev());
  }
}

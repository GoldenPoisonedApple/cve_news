use super::{Cve, TimeWindow};
use crate::error::CveError;

/// 取得はできたが、ドメインモデルに変換できず除外したレコード。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedRecord {
  /// 判明している場合の CVE ID（ID 自体が不正な場合もあるため文字列のまま保持します）。
  id: Option<String>,
  reason: String,
}

impl SkippedRecord {
  pub fn new(id: Option<String>, reason: impl Into<String>) -> Self {
    Self {
      id,
      reason: reason.into(),
    }
  }

  pub fn id(&self) -> Option<&str> {
    self.id.as_deref()
  }

  pub fn reason(&self) -> &str {
    &self.reason
  }
}

/// 取得結果。変換に成功した CVE と、除外したレコードの双方を保持します。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FetchedCves {
  pub cves: Vec<Cve>,
  pub skipped: Vec<SkippedRecord>,
}

/// CVE の取得元（ポート）。
pub trait CveSource {
  /// 期間内に公開された CVE。
  fn published_between(&self, window: &TimeWindow) -> Result<FetchedCves, CveError>;

  /// 期間内に KEV へ追加された CVE（公開日は問わない）。
  fn kev_added_between(&self, window: &TimeWindow) -> Result<FetchedCves, CveError>;
}

use super::{Cve, TimeWindow};
use crate::error::CveError;

/// CVE の取得元（ポート）。
pub trait CveSource {
  /// 期間内に公開された CVE。
  fn published_between(&self, window: &TimeWindow) -> Result<Vec<Cve>, CveError>;

  /// 期間内に KEV へ追加された CVE（公開日は問わない）。
  fn kev_added_between(&self, window: &TimeWindow) -> Result<Vec<Cve>, CveError>;
}

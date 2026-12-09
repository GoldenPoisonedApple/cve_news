//! NVD API 2.0 から直近24時間の CVE を取得し、重要度の高いものを選ぶライブラリ。
//! 利用方法は `src/API.md`、設計の詳細は `src/DESIGN.md` を参照してください。

mod application;
mod domain;
mod error;
mod infra;

use chrono::{DateTime, Utc};

pub use application::{ImportantCveService, ImportantCves};
pub use domain::{
  AffectedProduct, AttackVector, Cve, CveId, CveSource, Cvss, CvssVersion, Cwe, DomainError,
  Exploitation, FetchedCves, ImportanceScore, KevInfo, PrivilegesRequired, ScoreReason, ScoredCve,
  ScoringPolicy, SkippedRecord, TimeWindow, UserInteraction, VulnStatus, WatchedProduct,
};
pub use error::CveError;
pub use infra::nvd::NvdClient;

/// `now` から24時間以内に公開、または CISA KEV に追加された CVE のうち、重要度の高い順に最大 `n` 件を返します。
///
/// 変換できなかったレコードは除外され、`ImportantCves::skipped` で確認できます。
/// NVD API をキーなしで呼び出すため、レート制限に従って数十秒かかります。
pub fn fetch_important_cves(now: DateTime<Utc>, n: usize) -> Result<ImportantCves, CveError> {
  ImportantCveService::new(NvdClient::new()?).top(now, n)
}

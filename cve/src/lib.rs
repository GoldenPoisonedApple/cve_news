//! NVD API 2.0 から直近24時間の CVE を取得し、重要度の高いものを選ぶライブラリ。

mod application;
mod domain;
mod error;
mod infra;

use chrono::{DateTime, Utc};

pub use application::ImportantCveService;
pub use domain::{
  AffectedProduct, AttackVector, Cve, CveId, CveSource, Cvss, CvssVersion, Cwe, Exploitation,
  ImportanceScore, KevInfo, PrivilegesRequired, ScoreReason, ScoredCve, ScoringPolicy, TimeWindow,
  UserInteraction, VulnStatus, WatchedProduct,
};
pub use error::CveError;
pub use infra::nvd::NvdClient;

/// `now` から24時間以内に公開、または CISA KEV に追加された CVE のうち、重要度の高い順に最大 `n` 件を返します。
///
/// NVD API をキーなしで呼び出すため、レート制限に従って数十秒かかります。
pub fn fetch_important_cves(now: DateTime<Utc>, n: usize) -> Result<Vec<ScoredCve>, CveError> {
  ImportantCveService::new(NvdClient::new()?).top(now, n)
}

//! 配信のユースケースと、外部サービスへのポート。

mod daily_digest;
mod ports;

pub use daily_digest::{DailyDigestService, DigestError};
pub use ports::{CveExplainer, Notifier, PortError};

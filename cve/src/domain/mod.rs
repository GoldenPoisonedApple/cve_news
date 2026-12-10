mod cve;
mod cvss;
mod error;
mod product;
mod score;
mod source;
mod time_window;

pub use cve::{AffectedProduct, Cve, CveId, Cwe, Exploitation, KevInfo, VulnStatus};
pub use cvss::{AttackVector, Cvss, CvssVersion, PrivilegesRequired, UserInteraction};
pub use error::DomainError;
pub use product::WatchedProduct;
pub use score::{ImportanceScore, ScoreReason, ScoredCve, ScoringPolicy};
pub use source::{CveSource, FetchedCves, SkippedRecord};
pub use time_window::TimeWindow;

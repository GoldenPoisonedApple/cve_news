//! 配信内容を表すドメインモデル。

mod digest;
mod explanation;
mod severity;

pub use digest::{Digest, DigestItem};
pub use explanation::{Explanation, ExplanationSource};
pub use severity::Severity;

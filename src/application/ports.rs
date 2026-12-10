use cve::CveId;

use crate::domain::Digest;

/// ポートの実装が返すエラー。実装ごとのエラー型をユースケースに持ち込まないために型を消す。
pub type PortError = Box<dyn std::error::Error + Send + Sync>;

/// CVE ID から解説文を生成する。
pub trait CveExplainer {
  /// 生成した本文をそのまま返す。空かどうかの判断はユースケース側で行う。
  fn explain(&self, id: &CveId) -> Result<String, PortError>;
}

/// 配信内容を送信する。
pub trait Notifier {
  fn notify(&self, digest: &Digest) -> Result<(), PortError>;
}

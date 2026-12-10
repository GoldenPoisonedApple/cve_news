use cve::{ScoredCve, SkippedRecord};

use super::Explanation;

/// 配信する CVE 1件分の内容。
#[derive(Debug, Clone, PartialEq)]
pub struct DigestItem {
  scored: ScoredCve,
  explanation: Explanation,
  card_png: Vec<u8>,
}

impl DigestItem {
  pub fn new(scored: ScoredCve, explanation: Explanation, card_png: Vec<u8>) -> Self {
    Self {
      scored,
      explanation,
      card_png,
    }
  }

  pub fn scored(&self) -> &ScoredCve {
    &self.scored
  }

  pub fn explanation(&self) -> &Explanation {
    &self.explanation
  }

  pub fn card_png(&self) -> &[u8] {
    &self.card_png
  }
}

/// 1回の配信内容。`items` は重要度の高い順。
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Digest {
  items: Vec<DigestItem>,
  skipped: Vec<SkippedRecord>,
}

impl Digest {
  pub fn new(items: Vec<DigestItem>, skipped: Vec<SkippedRecord>) -> Self {
    Self { items, skipped }
  }

  pub fn items(&self) -> &[DigestItem] {
    &self.items
  }

  /// 取得できたが変換に失敗し、評価対象から外したレコード。配信全体で共通。
  pub fn skipped(&self) -> &[SkippedRecord] {
    &self.skipped
  }

  /// 配信すべき CVE が1件も無いか。
  pub fn has_no_cves(&self) -> bool {
    self.items.is_empty()
  }
}

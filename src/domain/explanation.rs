use cve::Cve;

/// 解説文の出どころ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExplanationSource {
  /// LLM が生成した日本語の解説。
  Llm,
  /// LLM が使えなかったため、NVD の英語の説明文で代替したもの。
  NvdFallback,
}

/// CVE 1件の解説文。本文は空にならない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Explanation {
  text: String,
  source: ExplanationSource,
}

impl Explanation {
  const NO_DESCRIPTION: &str = "説明はありません。";

  /// LLM の回答から生成する。空白のみの回答は解説として扱わず `None` を返す。
  pub fn from_llm(text: &str) -> Option<Self> {
    let text = text.trim();
    (!text.is_empty()).then(|| Self {
      text: text.to_string(),
      source: ExplanationSource::Llm,
    })
  }

  /// NVD の説明文で代替する。説明文も空の場合は定型文にする。
  pub fn nvd_fallback(cve: &Cve) -> Self {
    let description = cve.description().trim();
    let text = if description.is_empty() {
      Self::NO_DESCRIPTION
    } else {
      description
    };
    Self {
      text: text.to_string(),
      source: ExplanationSource::NvdFallback,
    }
  }

  pub fn text(&self) -> &str {
    &self.text
  }

  pub fn source(&self) -> ExplanationSource {
    self.source
  }
}

#[cfg(test)]
mod tests {
  use cve::{CveId, VulnStatus};
  use time::macros::utc_datetime;

  use super::*;

  fn cve(description: &str) -> Cve {
    Cve::new(
      CveId::parse("CVE-2026-0001").unwrap(),
      utc_datetime!(2026-12-09 12:00),
      VulnStatus::Received,
      description,
    )
  }

  #[test]
  fn llm_text_is_trimmed() {
    let e = Explanation::from_llm("  解説\n").unwrap();
    assert_eq!(e.text(), "解説");
    assert_eq!(e.source(), ExplanationSource::Llm);
  }

  #[test]
  fn blank_llm_text_is_rejected() {
    assert_eq!(Explanation::from_llm(" \n "), None);
  }

  #[test]
  fn fallback_uses_nvd_description() {
    let e = Explanation::nvd_fallback(&cve("A vulnerability."));
    assert_eq!(e.text(), "A vulnerability.");
    assert_eq!(e.source(), ExplanationSource::NvdFallback);
  }

  #[test]
  fn fallback_without_description_is_not_empty() {
    assert_eq!(
      Explanation::nvd_fallback(&cve("")).text(),
      Explanation::NO_DESCRIPTION
    );
  }
}

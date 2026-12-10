//! Gemini による CVE の解説。

use cve::CveId;
use llm::{Content, Gemini, GenerateRequest};
use serde_json::json;

use crate::application::{CveExplainer, PortError};

const SYSTEM_PROMPT: &str = "\
簡潔に、日本語で回答する。
必ず検索して信頼できるソースの情報を用いる。
文字数が限られているので長文は控える(全体で600文字以内)。短いほど読みやすい。";

const TEMPERATURE: f64 = 0.2;

fn user_prompt(id: &CveId) -> String {
  format!(
    "{id}について調べて技術的に解説せよ
1. どのような脆弱性かを短文でまとめる。(1文。多くても2文以内)
2. 何のどんな処理のどのような不備によるものか: 技術的に詳しく具体的に提示
3. どのような手法でどのように攻撃されるか: 技術的に提示"
  )
}

/// Google 検索によるグラウンディングを有効にして解説を生成する。
// API キーを含む Gemini を保持するため、Debug は意図的に実装しない
pub struct GeminiExplainer {
  client: Gemini,
  model: String,
}

impl GeminiExplainer {
  pub fn new(client: Gemini, model: impl Into<String>) -> Self {
    Self {
      client,
      model: model.into(),
    }
  }

  fn request(id: &CveId) -> GenerateRequest {
    GenerateRequest {
      contents: vec![Content::user(user_prompt(id))],
      system_instruction: Some(Content::system(SYSTEM_PROMPT)),
      generation_config: Some(json!({ "temperature": TEMPERATURE })),
      // https://ai.google.dev/gemini-api/docs/google-search
      tools: Some(json!([{ "google_search": {} }])),
    }
  }
}

impl CveExplainer for GeminiExplainer {
  fn explain(&self, id: &CveId) -> Result<String, PortError> {
    let resp = self.client.generate(&self.model, &Self::request(id))?;
    Ok(resp.text())
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn request_enables_search_and_contains_cve_id() {
    let id = CveId::parse("CVE-2026-12345").unwrap();
    let body = serde_json::to_value(GeminiExplainer::request(&id)).unwrap();
    assert_eq!(body["tools"], json!([{ "google_search": {} }]));
    assert_eq!(body["generationConfig"]["temperature"], json!(0.2));
    assert!(
      body["contents"][0]["parts"][0]["text"]
        .as_str()
        .unwrap()
        .starts_with("CVE-2026-12345について調べて技術的に解説せよ")
    );
    assert!(body["systemInstruction"]["parts"][0]["text"].is_string());
  }
}

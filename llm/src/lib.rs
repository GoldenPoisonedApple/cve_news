use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

const BASE_URL: &str = "https://generativelanguage.googleapis.com/v1beta";
const MAX_RETRIES: u32 = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Part {
  #[serde(skip_serializing_if = "Option::is_none")]
  pub text: Option<String>,
  // functionCall、thoughtSignature、thought などの未知のフィールドを失わずに保持します。
  // 会話履歴をそのまま次のリクエストへ戻す際に、情報が欠落しないようにするためです。
  #[serde(flatten)]
  pub extra: Map<String, Value>,
}

impl Part {
  pub fn text(s: impl Into<String>) -> Self {
    Self {
      text: Some(s.into()),
      extra: Map::new(),
    }
  }

  // 思考の要約(thought: true)かどうかを判定します。
  fn is_thought(&self) -> bool {
    self
      .extra
      .get("thought")
      .and_then(Value::as_bool)
      .unwrap_or(false)
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Content {
  #[serde(skip_serializing_if = "Option::is_none")]
  pub role: Option<String>,
  // 安全フィルタなどで parts が欠落する応答があるため、既定値を空にします。
  #[serde(default)]
  pub parts: Vec<Part>,
}

impl Content {
  pub fn user(text: impl Into<String>) -> Self {
    Self {
      role: Some("user".into()),
      parts: vec![Part::text(text)],
    }
  }

  // systemInstruction は role を持たないため、別のコンストラクタを用意します。
  pub fn system(text: impl Into<String>) -> Self {
    Self {
      role: None,
      parts: vec![Part::text(text)],
    }
  }
}

#[derive(Debug, Default, Serialize)]
pub struct GenerateRequest {
  pub contents: Vec<Content>,
  #[serde(rename = "systemInstruction", skip_serializing_if = "Option::is_none")]
  pub system_instruction: Option<Content>,
  // generationConfig や tools は型定義せず、JSON をそのまま渡します。
  #[serde(rename = "generationConfig", skip_serializing_if = "Option::is_none")]
  pub generation_config: Option<Value>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub tools: Option<Value>,
}

#[derive(Debug, Deserialize)]
pub struct GenerateResponse {
  #[serde(default)]
  pub candidates: Vec<Candidate>,
  #[serde(rename = "usageMetadata")]
  pub usage_metadata: Option<Value>,
  #[serde(rename = "promptFeedback")]
  pub prompt_feedback: Option<Value>,
}

#[derive(Debug, Deserialize)]
pub struct Candidate {
  pub content: Option<Content>,
  #[serde(rename = "finishReason")]
  pub finish_reason: Option<String>,
}

impl GenerateResponse {
  // 先頭候補の本文(思考の要約を除く)を連結して返します。
  pub fn text(&self) -> String {
    self
      .candidates
      .first()
      .and_then(|c| c.content.as_ref())
      .map(|c| {
        c.parts
          .iter()
          .filter(|p| !p.is_thought())
          .filter_map(|p| p.text.as_deref())
          .collect::<String>()
      })
      .unwrap_or_default()
  }
}

// ---------------------------------------------------------------------------
// クライアント
// ---------------------------------------------------------------------------

// APIキーを含むため、Debug は意図的に実装しない
pub struct Gemini {
  http: reqwest::blocking::Client,
  api_key: String,
  base_url: String,
}

impl Gemini {
  pub fn new(api_key: impl Into<String>) -> Result<Self, BoxError> {
    let http = reqwest::blocking::Client::builder()
      .connect_timeout(Duration::from_secs(10))
      .timeout(Duration::from_secs(120))
      .build()?;
    Ok(Self {
      http,
      api_key: api_key.into(),
      base_url: BASE_URL.to_string(),
    })
  }

  // プロキシやゲートウェイ経由、あるいはテスト用のモックサーバに接続先を差し替えます。
  #[must_use]
  pub fn with_base_url(mut self, url: impl Into<String>) -> Self {
    self.base_url = url.into();
    self
  }

  pub fn generate(&self, model: &str, req: &GenerateRequest) -> Result<GenerateResponse, BoxError> {
    let url = format!("{}/models/{model}:generateContent", self.base_url);
    let resp = self.post(&url, req)?;
    Ok(resp.json()?)
  }

  // 429、5xx、接続エラー、タイムアウトに限り、指数バックオフで再試行します。
  fn post(
    &self,
    url: &str,
    body: &impl Serialize,
  ) -> Result<reqwest::blocking::Response, BoxError> {
    let mut delay = Duration::from_millis(500);
    // 再試行を使い切った際に原因を示せるよう、直近の失敗内容を保持します。
    let mut last_error = String::new();
    for attempt in 0..=MAX_RETRIES {
      let result = self
        .http
        .post(url)
        .header("x-goog-api-key", &self.api_key)
        .json(body)
        .send();
      match result {
        Ok(resp) if resp.status().is_success() => return Ok(resp),
        Ok(resp) => {
          let status = resp.status();
          // 原因の特定に本文が必要なため、本文ごとエラーにします。
          let text = resp.text().unwrap_or_default();
          last_error = format!("HTTP {status}: {text}");
          if !(status.as_u16() == 429 || status.is_server_error()) {
            return Err(format!("API エラーです({last_error})").into());
          }
        }
        Err(e) if e.is_timeout() || e.is_connect() => last_error = e.to_string(),
        Err(e) => return Err(e.into()),
      }
      if attempt < MAX_RETRIES {
        std::thread::sleep(delay + jitter());
        delay *= 2;
      }
    }
    Err(format!("リトライ上限に達しました(URL: {url}, 直近のエラー: {last_error})").into())
  }
}

// 外部クレートを避けるため、現在時刻のナノ秒から 0〜249ms の揺らぎを得ます。
fn jitter() -> Duration {
  let n = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map_or(0, |d| d.subsec_nanos());
  Duration::from_millis(u64::from(n % 250))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn part_keeps_unknown_fields() {
    let src = r#"{"text":"a","thoughtSignature":"sig","functionCall":{"name":"f"}}"#;
    let part: Part = serde_json::from_str(src).unwrap();
    let out = serde_json::to_value(&part).unwrap();
    assert_eq!(out["thoughtSignature"], "sig");
    assert_eq!(out["functionCall"]["name"], "f");
  }

  #[test]
  fn response_tolerates_missing_parts_and_unknown_fields() {
    let src = r#"{"candidates":[{"content":{"role":"model"},"finishReason":"SAFETY","x":1}],"newField":true}"#;
    let r: GenerateResponse = serde_json::from_str(src).unwrap();
    assert_eq!(r.text(), "");
  }

  #[test]
  fn thought_parts_are_excluded_from_text() {
    let src = r#"{"candidates":[{"content":{"parts":[{"text":"考え中","thought":true},{"text":"答え"}]}}]}"#;
    let r: GenerateResponse = serde_json::from_str(src).unwrap();
    assert_eq!(r.text(), "答え");
  }
}

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

const BASE_URL: &str = "https://generativelanguage.googleapis.com/v1beta";
const MAX_RETRIES: u32 = 3;

// ---------------------------------------------------------------------------
// 型定義: 使うフィールドだけを型にし、それ以外は素通しにします。
// ---------------------------------------------------------------------------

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

// API キーを含むため、Debug は意図的に実装しません(ログへの漏洩を防ぎます)。
pub struct Gemini {
  http: reqwest::Client,
  api_key: String,
  base_url: String,
}

impl Gemini {
  pub fn new(api_key: impl Into<String>) -> Result<Self, BoxError> {
    let http = reqwest::Client::builder()
      .connect_timeout(Duration::from_secs(10))
      // 全体のタイムアウトではなく、受信間隔の上限を設定します。
      // ストリーミングで長い生成が途中で打ち切られるのを防ぐためです。
      .read_timeout(Duration::from_secs(120))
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

  pub async fn generate(
    &self,
    model: &str,
    req: &GenerateRequest,
  ) -> Result<GenerateResponse, BoxError> {
    let url = format!("{}/models/{model}:generateContent", self.base_url);
    let resp = self.post(&url, req).await?;
    Ok(resp.json().await?)
  }

  // チャンクを受信するたびに on_chunk を呼び出します。
  pub async fn generate_stream(
    &self,
    model: &str,
    req: &GenerateRequest,
    mut on_chunk: impl FnMut(GenerateResponse),
  ) -> Result<(), BoxError> {
    let url = format!(
      "{}/models/{model}:streamGenerateContent?alt=sse",
      self.base_url
    );
    let resp = self.post(&url, req).await?;
    let mut stream = resp.bytes_stream();
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.next().await {
      buf.extend_from_slice(&chunk?);
      for data in drain_sse_data(&mut buf) {
        on_chunk(serde_json::from_str(&data)?);
      }
    }
    Ok(())
  }

  // 429、5xx、接続エラー、タイムアウトに限り、指数バックオフで再試行します。
  async fn post(&self, url: &str, body: &impl Serialize) -> Result<reqwest::Response, BoxError> {
    let mut delay = Duration::from_millis(500);
    for attempt in 0..=MAX_RETRIES {
      let result = self
        .http
        .post(url)
        .header("x-goog-api-key", &self.api_key)
        .json(body)
        .send()
        .await;
      let retryable = match result {
        Ok(resp) if resp.status().is_success() => return Ok(resp),
        Ok(resp) => {
          let status = resp.status();
          if status.as_u16() == 429 || status.is_server_error() {
            true
          } else {
            // 原因の特定に本文が必要なため、本文ごとエラーにします。
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("API エラーです(HTTP {status}): {text}").into());
          }
        }
        Err(e) if e.is_timeout() || e.is_connect() => true,
        Err(e) => return Err(e.into()),
      };
      if retryable && attempt < MAX_RETRIES {
        tokio::time::sleep(delay + jitter()).await;
        delay *= 2;
      } else {
        return Err(format!("リトライ上限に達しました(URL: {url})").into());
      }
    }
    unreachable!()
  }
}

// 外部クレートを避けるため、現在時刻のナノ秒から 0〜249ms の揺らぎを得ます。
fn jitter() -> Duration {
  let n = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map_or(0, |d| d.subsec_nanos());
  Duration::from_millis(u64::from(n % 250))
}

// SSE のバッファから、完結した行の `data:` ペイロードを取り出します。
// バイト列のまま改行(0x0A)で分割するため、マルチバイト文字の途中で
// チャンクが切れても文字化けしません。
fn drain_sse_data(buf: &mut Vec<u8>) -> Vec<String> {
  let mut out = Vec::new();
  while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
    let line: Vec<u8> = buf.drain(..=pos).collect();
    let line = String::from_utf8_lossy(&line);
    let line = line.trim_end_matches(['\r', '\n']);
    if let Some(data) = line.strip_prefix("data:") {
      let data = data.trim_start();
      if !data.is_empty() {
        out.push(data.to_string());
      }
    }
  }
  out
}

// ---------------------------------------------------------------------------
// 使用例
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> Result<(), BoxError> {
  let api_key = std::env::var("GEMINI_API_KEY")?;
  // モデル名は陳腐化しやすいため、コードに埋め込まず環境変数で指定します。
  let model = std::env::var("GEMINI_MODEL")?;
  let mut client = Gemini::new(api_key)?;
  if let Ok(url) = std::env::var("GEMINI_BASE_URL") {
    client = client.with_base_url(url);
  }

  let req = GenerateRequest {
    contents: vec![Content::user("Rust の所有権を 2 文で説明してください。")],
    system_instruction: Some(Content::system("簡潔に、日本語で回答してください。")),
    generation_config: Some(serde_json::json!({ "temperature": 0.2 })),
    ..Default::default()
  };

  // 非ストリーミング
  let resp = client.generate(&model, &req).await?;
  println!("{}", resp.text());

  // ストリーミング
  client
    .generate_stream(&model, &req, |chunk| {
      print!("{}", chunk.text());
      let _ = std::io::Write::flush(&mut std::io::stdout());
    })
    .await?;
  println!();
  Ok(())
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

  #[test]
  fn sse_handles_split_multibyte_and_crlf() {
    let full = "data: {\"a\":\"日本\"}\r\n\r\ndata: {\"b\":1}\n\n"
      .as_bytes()
      .to_vec();
    // マルチバイト文字の途中(「日」の 2 バイト目)で分割して投入します。
    let split = full.iter().position(|&b| b == 0xE6).unwrap() + 1;
    let mut buf = full[..split].to_vec();
    assert!(drain_sse_data(&mut buf).is_empty());
    buf.extend_from_slice(&full[split..]);
    assert_eq!(
      drain_sse_data(&mut buf),
      vec![r#"{"a":"日本"}"#, r#"{"b":1}"#]
    );
  }
}

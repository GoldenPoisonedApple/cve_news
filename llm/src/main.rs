use llm::{BoxError, Content, Gemini, GenerateRequest};

fn main() -> Result<(), BoxError> {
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

  // 問い合わせ
  let resp = client.generate(&model, &req)?;
  println!("{}", resp.text());

  Ok(())
}

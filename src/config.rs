//! 実行に必要な設定を環境変数から読み込む。

use url::Url;

const GEMINI_API_KEY: &str = "GEMINI_API_KEY";
const GEMINI_MODEL: &str = "GEMINI_MODEL";
const DISCORD_WEBHOOK: &str = "DISCORD_WEBHOOK";

/// 設定の読み込みに失敗したときのエラー。
///
/// webhook の URL は秘密情報のため、エラーには含めず位置だけを示す。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
  #[error("environment variable {0} is not set")]
  Missing(&'static str),
  #[error("{DISCORD_WEBHOOK} has no destination")]
  NoWebhook,
  #[error("{DISCORD_WEBHOOK} #{position} is not a valid http(s) URL")]
  InvalidWebhook { position: usize },
}

/// Discord の送信先。1件以上あることを保証する。
// URL 自体が秘密情報のため、Debug は意図的に実装しない
#[derive(Clone)]
pub struct WebhookUrls(Vec<Url>);

impl WebhookUrls {
  /// カンマ区切りの文字列から生成する。前後の空白は除き、空の要素は無視する。
  pub fn parse(raw: &str) -> Result<Self, ConfigError> {
    let urls = raw
      .split(',')
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .enumerate()
      .map(|(i, s)| {
        Url::parse(s)
          .ok()
          .filter(|url| matches!(url.scheme(), "http" | "https"))
          .ok_or(ConfigError::InvalidWebhook { position: i + 1 })
      })
      .collect::<Result<Vec<_>, _>>()?;
    if urls.is_empty() {
      return Err(ConfigError::NoWebhook);
    }
    Ok(Self(urls))
  }

  pub fn as_slice(&self) -> &[Url] {
    &self.0
  }
}

/// アプリケーション全体の設定。
// API キーを含むため、Debug は意図的に実装しない
pub struct Config {
  gemini_api_key: String,
  gemini_model: String,
  webhooks: WebhookUrls,
}

impl Config {
  pub fn from_env() -> Result<Self, ConfigError> {
    Self::from_lookup(|key| std::env::var(key).ok())
  }

  fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
    let get = |key: &'static str| {
      lookup(key)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or(ConfigError::Missing(key))
    };
    Ok(Self {
      gemini_api_key: get(GEMINI_API_KEY)?,
      gemini_model: get(GEMINI_MODEL)?,
      webhooks: WebhookUrls::parse(&get(DISCORD_WEBHOOK)?)?,
    })
  }

  pub fn gemini_api_key(&self) -> &str {
    &self.gemini_api_key
  }

  /// モデル名は陳腐化しやすいため、コードに埋め込まず環境変数で指定する。
  pub fn gemini_model(&self) -> &str {
    &self.gemini_model
  }

  pub fn webhooks(&self) -> &WebhookUrls {
    &self.webhooks
  }
}

#[cfg(test)]
mod tests {
  use std::collections::HashMap;

  use super::*;

  fn hosts(urls: &WebhookUrls) -> Vec<&str> {
    urls
      .as_slice()
      .iter()
      .map(|u| u.host_str().unwrap())
      .collect()
  }

  #[test]
  fn splits_by_comma_and_trims() {
    let urls = WebhookUrls::parse(" https://a.example/1 ,https://b.example/2").unwrap();
    assert_eq!(hosts(&urls), vec!["a.example", "b.example"]);
  }

  #[test]
  fn ignores_empty_elements() {
    let urls = WebhookUrls::parse(",https://a.example/1,, ,").unwrap();
    assert_eq!(hosts(&urls), vec!["a.example"]);
  }

  #[test]
  fn rejects_no_destination() {
    assert_eq!(
      WebhookUrls::parse(" , ").err(),
      Some(ConfigError::NoWebhook)
    );
  }

  #[test]
  fn rejects_invalid_url_with_position() {
    assert_eq!(
      WebhookUrls::parse("https://a.example/1,not a url").err(),
      Some(ConfigError::InvalidWebhook { position: 2 })
    );
    assert_eq!(
      WebhookUrls::parse("ftp://a.example/1").err(),
      Some(ConfigError::InvalidWebhook { position: 1 })
    );
  }

  #[test]
  fn reads_all_keys() {
    let env = HashMap::from([
      (GEMINI_API_KEY, "key"),
      (GEMINI_MODEL, "model"),
      (DISCORD_WEBHOOK, "https://a.example/1"),
    ]);
    let config = Config::from_lookup(|k| env.get(k).map(ToString::to_string))
      .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(config.gemini_api_key(), "key");
    assert_eq!(config.gemini_model(), "model");
    assert_eq!(hosts(config.webhooks()), vec!["a.example"]);
  }

  #[test]
  fn treats_blank_value_as_missing() {
    let env = HashMap::from([(GEMINI_API_KEY, "key"), (GEMINI_MODEL, "  ")]);
    let result = Config::from_lookup(|k| env.get(k).map(ToString::to_string));
    assert_eq!(result.err(), Some(ConfigError::Missing(GEMINI_MODEL)));
  }
}

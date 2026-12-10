//! 複数の webhook への送信。

use std::fmt;

use shirase_discord::{DiscordError, Webhook};

use super::message::build_message;
use crate::application::{Notifier, PortError};
use crate::config::WebhookUrls;
use crate::domain::Digest;

const CONNECT_TIMEOUT_SECS: u64 = 10;
const TIMEOUT_SECS: u64 = 30;

/// 一部の送信先への送信に失敗したときのエラー。
///
/// webhook の URL は秘密情報のため、送信先は `DISCORD_WEBHOOK` 内の位置 (1始まり) で示す。
#[derive(Debug)]
pub struct SendError {
  total: usize,
  /// 送信先の位置と、URL を伏せたエラー文言。
  failures: Vec<(usize, String)>,
}

impl fmt::Display for SendError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "failed to send to {} of {} webhooks",
      self.failures.len(),
      self.total
    )?;
    for (position, error) in &self.failures {
      write!(f, "; #{position}: {error}")?;
    }
    Ok(())
  }
}

impl std::error::Error for SendError {}

/// 通信エラーの文言には webhook の URL (トークンを含む) が入るため伏せる。
fn redact(error: &DiscordError, url: &str) -> String {
  error.to_string().replace(url, "<webhook>")
}

/// 同じメッセージを全送信先に送る。一部が失敗しても残りへの送信は続ける。
pub struct DiscordNotifier {
  webhook: Webhook,
  urls: WebhookUrls,
}

impl DiscordNotifier {
  pub fn new(urls: WebhookUrls) -> Result<Self, DiscordError> {
    Ok(Self {
      webhook: Webhook::new(CONNECT_TIMEOUT_SECS, TIMEOUT_SECS)?,
      urls,
    })
  }
}

impl Notifier for DiscordNotifier {
  fn notify(&self, digest: &Digest) -> Result<(), PortError> {
    let message = build_message(digest)?;
    let failures: Vec<(usize, String)> = self
      .urls
      .as_slice()
      .iter()
      .enumerate()
      .filter_map(|(i, url)| {
        self
          .webhook
          .send(url.as_str(), &message)
          .err()
          .map(|e| (i + 1, redact(&e, url.as_str())))
      })
      .collect();
    if failures.is_empty() {
      Ok(())
    } else {
      Err(Box::new(SendError {
        total: self.urls.as_slice().len(),
        failures,
      }))
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn redacts_webhook_url() {
    let url = "https://discord.com/api/webhooks/1/secret";
    let error = DiscordError::Request(format!("error sending request for url ({url})"));
    let message = redact(&error, url);
    assert!(!message.contains("secret"));
    assert!(message.contains("<webhook>"));
  }

  #[test]
  fn displays_failed_positions() {
    let error = SendError {
      total: 3,
      failures: vec![(2, "boom".into())],
    };
    assert_eq!(
      error.to_string(),
      "failed to send to 1 of 3 webhooks; #2: boom"
    );
  }
}

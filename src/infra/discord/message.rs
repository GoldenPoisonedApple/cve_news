//! 配信内容を Discord のメッセージに変換する。

use bytes::Bytes;
use cve::{ScoredCve, SkippedRecord};
use shirase_discord::{Attachment, Author, Color, DiscordError, Embed, Field, ImageUrl, Message};
use time::UtcOffset;
use url::Url;

use super::truncate::{shrink_from_tail, truncate_bytes};
use crate::domain::{Digest, DigestItem, Severity};

const NO_CVES: &str = "直近24時間で該当する CVE はありません";
const NO_REASONS: &str = "-";
const SKIPPED_FIELD: &str = "skipped";

/// 送信可能な (build 済みの) メッセージを組み立てる。
///
/// 上限超過はまずそのまま組み立てて検出し、超過した場合にだけ切り詰める。
/// 埋め込み全体の合計が上限を超えた場合は、重要度の低い (後ろの) CVE の解説から削る。
pub fn build_message(digest: &Digest) -> Result<Message, DiscordError> {
  if digest.has_no_cves() {
    return Message::new().content(NO_CVES)?.build();
  }
  let mut descriptions: Vec<String> = digest
    .items()
    .iter()
    .map(|item| item.explanation().text().to_string())
    .collect();
  loop {
    match assemble(digest, &mut descriptions)?.build() {
      Err(DiscordError::TooLongContent { actual, max }) => {
        if !shrink_from_tail(&mut descriptions, actual.saturating_sub(max)) {
          return Err(DiscordError::TooLongContent { actual, max });
        }
      }
      result => return result,
    }
  }
}

/// `descriptions` は埋め込みに実際に入れた (切り詰め後の) 文字列に更新する。
fn assemble(digest: &Digest, descriptions: &mut [String]) -> Result<Message, DiscordError> {
  let skipped = skipped_text(digest.skipped());
  let mut message = Message::new();
  for (item, description) in digest.items().iter().zip(descriptions.iter_mut()) {
    let filename = format!("{}.png", item.scored().cve().id());
    message = message
      .add_embed(embed(item, description, skipped.as_deref(), &filename)?)?
      .add_attachment(Attachment::new(
        &filename,
        Bytes::copy_from_slice(item.card_png()),
      )?);
  }
  Ok(message)
}

fn embed(
  item: &DigestItem,
  description: &mut String,
  skipped: Option<&str>,
  filename: &str,
) -> Result<Embed, DiscordError> {
  let scored = item.scored();
  let cve = scored.cve();
  let mut embed = described_embed(description)?
    .author(Author::new(cve.id().as_str())?.url(nvd_url(scored)?)?)
    .color(color(Severity::of(cve))?)
    .add_field(field(
      &format!("重要度 {}", scored.score()),
      &reasons_text(scored),
    )?)?;
  if let Some(skipped) = skipped {
    embed = embed.add_field(field(SKIPPED_FIELD, skipped)?)?;
  }
  Ok(
    embed
      .timestamp(cve.latest_event_at().to_offset(UtcOffset::UTC))
      .image(ImageUrl::attachment(filename)),
  )
}

/// 説明文が上限を超えた場合は切り詰め、`description` を実際に入れた文字列に更新する。
fn described_embed(description: &mut String) -> Result<Embed, DiscordError> {
  if description.is_empty() {
    return Ok(Embed::new());
  }
  match Embed::new().description(description) {
    Err(DiscordError::TooLongContent { max, .. }) => {
      *description = truncate_bytes(description, max);
      Embed::new().description(description)
    }
    result => result,
  }
}

/// 値が上限を超えた場合は切り詰める。
fn field(name: &str, value: &str) -> Result<Field, DiscordError> {
  match Field::new(name, value) {
    Err(DiscordError::TooLongContent { max, .. }) => Field::new(name, &truncate_bytes(value, max)),
    result => result,
  }
}

fn nvd_url(scored: &ScoredCve) -> Result<Url, DiscordError> {
  Url::parse(&scored.nvd_url()).map_err(|e| DiscordError::InvalidUrl(e.to_string()))
}

fn color(severity: Severity) -> Result<Color, DiscordError> {
  Color::new(match severity {
    Severity::Critical => 0xC0392B,
    Severity::High => 0xE67E22,
    Severity::Medium => 0xF1C40F,
    Severity::Low => 0x27AE60,
    Severity::Unknown => 0x95A5A6,
  })
}

fn reasons_text(scored: &ScoredCve) -> String {
  if scored.reasons().is_empty() {
    return NO_REASONS.to_string();
  }
  scored
    .reasons()
    .iter()
    .map(ToString::to_string)
    .collect::<Vec<_>>()
    .join("\n")
}

/// 除外レコードが無い場合はフィールド自体を省略するため `None` を返す。
fn skipped_text(skipped: &[SkippedRecord]) -> Option<String> {
  if skipped.is_empty() {
    return None;
  }
  Some(
    skipped
      .iter()
      .map(|s| format!("{}: {}", s.id().unwrap_or("(unknown)"), s.reason()))
      .collect::<Vec<_>>()
      .join("\n"),
  )
}

#[cfg(test)]
mod tests {
  use cve::{Cve, CveId, Cvss, CvssVersion, ScoringPolicy, VulnStatus};
  use serde_json::Value;
  use time::macros::utc_datetime;

  use super::*;
  use crate::domain::Explanation;

  fn item(id: &str, score: f32, explanation: &str) -> DigestItem {
    let cvss = Cvss::new(
      CvssVersion::V3_1,
      score,
      "CRITICAL",
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "nvd@nist.gov",
    )
    .unwrap();
    let cve = Cve::new(
      CveId::parse(id).unwrap(),
      utc_datetime!(2026-12-09 12:00),
      VulnStatus::Analyzed,
      "desc",
    )
    .with_cvss(Some(cvss.clone()))
    .with_cvss_by_version([cvss]);
    DigestItem::new(
      ScoringPolicy.score(cve),
      Explanation::from_llm(explanation).unwrap(),
      vec![0x89, b'P', b'N', b'G'],
    )
  }

  fn to_json(digest: &Digest) -> Value {
    serde_json::to_value(build_message(digest).unwrap()).unwrap()
  }

  fn descriptions(json: &Value) -> Vec<&str> {
    json["embeds"]
      .as_array()
      .unwrap()
      .iter()
      .map(|e| e["description"].as_str().unwrap_or(""))
      .collect()
  }

  #[test]
  fn maps_item_to_embed_and_attachment() {
    let digest = Digest::new(
      vec![item("CVE-2026-0001", 9.8, "解説")],
      vec![SkippedRecord::new(Some("CVE-2026-0002".into()), "bad date")],
    );
    let json = to_json(&digest);
    let embed = &json["embeds"][0];

    assert_eq!(embed["author"]["name"], "CVE-2026-0001");
    assert_eq!(
      embed["author"]["url"],
      "https://nvd.nist.gov/vuln/detail/CVE-2026-0001"
    );
    assert_eq!(embed["description"], "解説");
    assert_eq!(embed["color"], 0xC0392B);
    assert!(
      embed["fields"][0]["name"]
        .as_str()
        .unwrap()
        .starts_with("重要度 ")
    );
    assert_eq!(embed["fields"][1]["name"], "skipped");
    assert_eq!(embed["fields"][1]["value"], "CVE-2026-0002: bad date");
    assert_eq!(embed["image"]["url"], "attachment://CVE-2026-0001.png");
    assert!(embed["timestamp"].is_string());
    assert_eq!(json["attachments"][0]["filename"], "CVE-2026-0001.png");
  }

  #[test]
  fn omits_skipped_field_when_empty() {
    let json = to_json(&Digest::new(
      vec![item("CVE-2026-0001", 9.8, "解説")],
      vec![],
    ));
    assert_eq!(json["embeds"][0]["fields"].as_array().unwrap().len(), 1);
  }

  #[test]
  fn sends_notice_when_no_cves() {
    let json = to_json(&Digest::default());
    assert_eq!(json["content"], NO_CVES);
    assert!(json.get("embeds").is_none());
  }

  #[test]
  fn shrinks_descriptions_from_tail_when_total_exceeds_limit() {
    // 日本語800文字は2400バイト。3件で合計6000バイトの上限を超えるが、超過分は末尾の1件で吸収できる
    let long = "あ".repeat(800);
    let digest = Digest::new(
      vec![
        item("CVE-2026-0001", 9.8, &long),
        item("CVE-2026-0002", 8.0, &long),
        item("CVE-2026-0003", 7.0, &long),
      ],
      vec![],
    );
    let json = to_json(&digest);
    let d = descriptions(&json);

    assert_eq!(d[0], long);
    assert_eq!(d[1], long);
    assert!(d[2].len() < long.len());
    assert!(d[2].ends_with(super::super::truncate::ELLIPSIS));
  }

  #[test]
  fn truncates_single_description_over_limit() {
    let digest = Digest::new(vec![item("CVE-2026-0001", 9.8, &"あ".repeat(1500))], vec![]);
    let json = to_json(&digest);
    assert!(descriptions(&json)[0].len() <= 4096);
  }
}

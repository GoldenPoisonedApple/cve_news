//! `shirase-discord` はバイト数で上限を判定するため、切り詰めもバイト数で行う。

pub(super) const ELLIPSIS: &str = "…";

/// `max_bytes` 以内に収まるよう文字の境界で切り詰め、末尾に省略記号を付ける。
///
/// 収まる場合はそのまま返す。省略記号すら入らない場合は空文字列を返す。
pub(super) fn truncate_bytes(s: &str, max_bytes: usize) -> String {
  if s.len() <= max_bytes {
    return s.to_string();
  }
  let Some(budget) = max_bytes.checked_sub(ELLIPSIS.len()) else {
    return String::new();
  };
  let end = s.floor_char_boundary(budget);
  format!("{}{ELLIPSIS}", &s[..end])
}

/// 合計で `excess` バイト以上減るまで、末尾の要素から順に切り詰める。
///
/// 1バイトでも減らせた場合は `true` を返す。
pub(super) fn shrink_from_tail(texts: &mut [String], excess: usize) -> bool {
  let mut remaining = excess;
  let mut shrunk = false;
  for text in texts.iter_mut().rev() {
    if remaining == 0 {
      break;
    }
    let before = text.len();
    *text = truncate_bytes(text, before.saturating_sub(remaining));
    let reduced = before - text.len();
    remaining = remaining.saturating_sub(reduced);
    shrunk |= reduced > 0;
  }
  shrunk
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn keeps_text_within_limit() {
    assert_eq!(truncate_bytes("あいう", 9), "あいう");
  }

  #[test]
  fn cuts_at_char_boundary_with_ellipsis() {
    // "あいう" は9バイト。省略記号の3バイトを引いた5バイトに収まるのは "あ" まで
    let s = truncate_bytes("あいう", 8);
    assert_eq!(s, "あ…");
    assert!(s.len() <= 8);
  }

  #[test]
  fn returns_empty_when_ellipsis_does_not_fit() {
    assert_eq!(truncate_bytes("あいう", 2), "");
  }

  #[test]
  fn shrinks_last_text_first() {
    let mut texts = vec!["a".repeat(10), "b".repeat(10), "c".repeat(10)];
    assert!(shrink_from_tail(&mut texts, 4));
    assert_eq!(texts[0], "a".repeat(10));
    assert_eq!(texts[1], "b".repeat(10));
    assert!(texts[2].len() <= 6);
    assert!(texts[2].ends_with(ELLIPSIS));
  }

  #[test]
  fn moves_to_previous_text_when_last_is_exhausted() {
    let mut texts = vec!["a".repeat(10), "b".repeat(10), "c".repeat(10)];
    assert!(shrink_from_tail(&mut texts, 15));
    assert_eq!(texts[0], "a".repeat(10));
    assert_eq!(texts[2], "");
    let total: usize = texts.iter().map(String::len).sum();
    assert!(total <= 30 - 15);
  }

  #[test]
  fn reports_no_progress_when_everything_is_empty() {
    let mut texts = vec![String::new(), String::new()];
    assert!(!shrink_from_tail(&mut texts, 1));
  }
}

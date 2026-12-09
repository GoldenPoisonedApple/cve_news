use chrono::{DateTime, Duration, Utc};

/// 取得対象とする期間 [start, end]。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeWindow {
  start: DateTime<Utc>,
  end: DateTime<Utc>,
}

impl TimeWindow {
  /// `now` から遡って24時間の期間。
  pub fn last_24_hours(now: DateTime<Utc>) -> Self {
    Self {
      start: now - Duration::hours(24),
      end: now,
    }
  }

  pub fn start(&self) -> DateTime<Utc> {
    self.start
  }

  pub fn end(&self) -> DateTime<Utc> {
    self.end
  }
}

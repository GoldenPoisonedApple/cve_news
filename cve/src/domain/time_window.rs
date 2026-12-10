use time::{Duration, UtcDateTime};

/// 取得対象とする期間 [start, end]。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeWindow {
  start: UtcDateTime,
  end: UtcDateTime,
}

impl TimeWindow {
  /// `now` から遡って24時間の期間。
  pub fn last_24_hours(now: UtcDateTime) -> Self {
    Self {
      start: now - Duration::hours(24),
      end: now,
    }
  }

  pub fn start(&self) -> UtcDateTime {
    self.start
  }

  pub fn end(&self) -> UtcDateTime {
    self.end
  }
}

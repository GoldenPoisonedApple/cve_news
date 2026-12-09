use std::sync::Mutex;
use std::thread::sleep;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use reqwest::StatusCode;
use reqwest::blocking::Client;

use super::dto::CveResponse;
use super::mapper;
use crate::domain::{Cve, CveSource, TimeWindow};
use crate::error::CveError;

const BASE_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const RESULTS_PER_PAGE: usize = 2000;
// API キーなしの制限は「30秒あたり5リクエスト」のため、NVD の推奨どおり6秒間隔を空けます。
const REQUEST_INTERVAL: Duration = Duration::from_secs(6);
const MAX_RETRIES: u32 = 3;
const TIMEOUT: Duration = Duration::from_secs(60);

/// NVD CVE API 2.0 の同期クライアント。
pub struct NvdClient {
  http: Client,
  base_url: String,
  last_request: Mutex<Option<Instant>>,
}

impl NvdClient {
  pub fn new() -> Result<Self, CveError> {
    let http = Client::builder()
      .timeout(TIMEOUT)
      .user_agent(concat!("cve_news/", env!("CARGO_PKG_VERSION")))
      .build()?;
    Ok(Self {
      http,
      base_url: BASE_URL.to_string(),
      last_request: Mutex::new(None),
    })
  }

  pub fn with_base_url(mut self, url: impl Into<String>) -> Self {
    self.base_url = url.into();
    self
  }

  /// `filter` に一致する CVE を、ページングしながらすべて取得します。
  fn fetch_all(&self, filter: &str) -> Result<Vec<Cve>, CveError> {
    let mut cves = Vec::new();
    let mut start_index = 0;
    loop {
      let url = format!(
        "{}?{filter}&resultsPerPage={RESULTS_PER_PAGE}&startIndex={start_index}",
        self.base_url
      );
      let page = self.get(&url)?;
      let fetched = page.vulnerabilities.len();
      for item in page.vulnerabilities {
        cves.push(mapper::to_domain(item.cve)?);
      }
      start_index += fetched;
      if fetched == 0 || start_index >= page.total_results {
        return Ok(cves);
      }
    }
  }

  fn get(&self, url: &str) -> Result<CveResponse, CveError> {
    let mut attempt = 0;
    loop {
      self.wait_for_rate_limit();
      match self.http.get(url).send() {
        Ok(resp) if resp.status().is_success() => {
          let body = resp.text()?;
          return Ok(serde_json::from_str(&body)?);
        }
        Ok(resp) => {
          let status = resp.status();
          // NVD はレート制限超過時に 403 を返すことがあります。
          let rate_limited = matches!(
            status,
            StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS
          );
          if !(rate_limited || status.is_server_error()) || attempt >= MAX_RETRIES {
            return Err(if rate_limited {
              CveError::RateLimited { url: url.into() }
            } else {
              CveError::Status {
                status: status.as_u16(),
                url: url.into(),
              }
            });
          }
        }
        Err(e) => {
          if !(e.is_timeout() || e.is_connect()) || attempt >= MAX_RETRIES {
            return Err(e.into());
          }
        }
      }
      sleep(REQUEST_INTERVAL * 2u32.pow(attempt));
      attempt += 1;
    }
  }

  fn wait_for_rate_limit(&self) {
    let mut last = self
      .last_request
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(elapsed) = last.map(|t| t.elapsed())
      && elapsed < REQUEST_INTERVAL
    {
      sleep(REQUEST_INTERVAL - elapsed);
    }
    *last = Some(Instant::now());
  }
}

impl CveSource for NvdClient {
  fn published_between(&self, window: &TimeWindow) -> Result<Vec<Cve>, CveError> {
    self.fetch_all(&format!(
      "pubStartDate={}&pubEndDate={}",
      format_time(window.start()),
      format_time(window.end())
    ))
  }

  fn kev_added_between(&self, window: &TimeWindow) -> Result<Vec<Cve>, CveError> {
    self.fetch_all(&format!(
      "hasKev&kevStartDate={}&kevEndDate={}",
      format_time(window.start()),
      format_time(window.end())
    ))
  }
}

// `+` を含むオフセット表記は URL エンコードが必要になるため、UTC の `Z` 表記に揃えます。
fn format_time(t: DateTime<Utc>) -> String {
  t.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

#[cfg(test)]
mod tests {
  use chrono::TimeZone;

  use super::*;

  #[test]
  fn formats_time_for_nvd() {
    let t = Utc.with_ymd_and_hms(2026, 12, 8, 1, 2, 3).unwrap();
    assert_eq!(format_time(t), "2026-12-08T01:02:03.000Z");
  }
}

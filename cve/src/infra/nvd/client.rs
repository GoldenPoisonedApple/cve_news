use std::sync::Mutex;
use std::thread::sleep;
use std::time::{Duration, Instant};

use reqwest::StatusCode;
use reqwest::blocking::Client;
use time::UtcDateTime;
use time::format_description::BorrowedFormatItem;
use time::macros::format_description;

use super::dto::CveResponse;
use super::mapper;
use crate::domain::{CveSource, FetchedCves, TimeWindow};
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
  /// 変換できないレコードは除外して `skipped` に記録し、全件が変換できない場合のみエラーにします。
  fn fetch_all(&self, filter: &str) -> Result<FetchedCves, CveError> {
    let mut fetched = FetchedCves::default();
    let mut start_index = 0;
    loop {
      let url = format!(
        "{}?{filter}&resultsPerPage={RESULTS_PER_PAGE}&startIndex={start_index}",
        self.base_url
      );
      let page = self.get(&url)?;
      let count = page.vulnerabilities.len();
      for record in page.vulnerabilities {
        match mapper::parse_record(record) {
          Ok(cve) => fetched.cves.push(cve),
          Err(skipped) => fetched.skipped.push(skipped),
        }
      }
      start_index += count;
      if count == 0 || start_index >= page.total_results {
        break;
      }
    }
    // 全件が変換できない場合は個別の不備ではなく、レスポンス形式の変更とみなします。
    if fetched.cves.is_empty()
      && let Some(first) = fetched.skipped.first()
    {
      return Err(CveError::SchemaMismatch {
        skipped: fetched.skipped.len(),
        first_reason: first.reason().to_string(),
      });
    }
    Ok(fetched)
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
  fn published_between(&self, window: &TimeWindow) -> Result<FetchedCves, CveError> {
    self.fetch_all(&format!(
      "pubStartDate={}&pubEndDate={}",
      format_time(window.start()),
      format_time(window.end())
    ))
  }

  fn kev_added_between(&self, window: &TimeWindow) -> Result<FetchedCves, CveError> {
    self.fetch_all(&format!(
      "hasKev&kevStartDate={}&kevEndDate={}",
      format_time(window.start()),
      format_time(window.end())
    ))
  }
}

// `+` を含むオフセット表記は URL エンコードが必要になるため、UTC の `Z` 表記に揃えます。
const NVD_TIME: &[BorrowedFormatItem<'_>] =
  format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z");

fn format_time(t: UtcDateTime) -> String {
  t.format(NVD_TIME)
    .expect("UtcDateTime has every component of NVD_TIME")
}

#[cfg(test)]
mod tests {
  use std::io::{Read, Write};
  use std::net::TcpListener;

  use time::macros::utc_datetime;

  use super::*;

  /// 1リクエストだけ `body` を返すローカル HTTP サーバーを起動し、そのベース URL を返します。
  fn serve_once(body: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
      let (mut stream, _) = listener.accept().unwrap();
      let mut buf = [0u8; 4096];
      let _ = stream.read(&mut buf);
      let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
      );
      stream.write_all(response.as_bytes()).unwrap();
    });
    format!("http://{addr}")
  }

  fn window() -> TimeWindow {
    TimeWindow::last_24_hours(utc_datetime!(2026-12-09 0:00))
  }

  #[test]
  fn formats_time_for_nvd() {
    let t = utc_datetime!(2026-12-08 1:02:03);
    assert_eq!(format_time(t), "2026-12-08T01:02:03.000Z");
  }

  #[test]
  fn skips_invalid_records_and_keeps_valid_ones() {
    let url = serve_once(
      r#"{"totalResults":2,"vulnerabilities":[
        {"cve":{"id":"CVE-2026-0001","published":"2026-12-08T00:00:00.000"}},
        {"cve":{"id":"CVE-2026-0002","published":"broken"}}
      ]}"#,
    );
    let client = NvdClient::new().unwrap().with_base_url(url);
    let fetched = client.published_between(&window()).unwrap();
    assert_eq!(fetched.cves.len(), 1);
    assert_eq!(fetched.skipped.len(), 1);
    assert_eq!(fetched.skipped[0].id(), Some("CVE-2026-0002"));
  }

  #[test]
  fn fails_when_every_record_is_invalid() {
    let url = serve_once(
      r#"{"totalResults":2,"vulnerabilities":[
        {"cve":{"id":"CVE-2026-0001"}},
        {"cve":{"id":"CVE-2026-0002"}}
      ]}"#,
    );
    let client = NvdClient::new().unwrap().with_base_url(url);
    assert!(matches!(
      client.published_between(&window()),
      Err(CveError::SchemaMismatch { skipped: 2, .. })
    ));
  }

  #[test]
  fn empty_result_is_not_an_error() {
    let url = serve_once(r#"{"totalResults":0,"vulnerabilities":[]}"#);
    let client = NvdClient::new().unwrap().with_base_url(url);
    let fetched = client.kev_added_between(&window()).unwrap();
    assert!(fetched.cves.is_empty() && fetched.skipped.is_empty());
  }
}

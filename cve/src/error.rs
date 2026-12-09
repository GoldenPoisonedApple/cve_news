use thiserror::Error;

#[derive(Debug, Error)]
pub enum CveError {
  #[error("HTTP request failed: {0}")]
  Http(#[from] reqwest::Error),

  #[error("NVD API returned status {status}: {url}")]
  Status { status: u16, url: String },

  #[error("NVD API rate limit exceeded after retries: {url}")]
  RateLimited { url: String },

  #[error("failed to decode NVD response: {0}")]
  Decode(#[from] serde_json::Error),

  #[error(
    "all {skipped} records failed to map; NVD response format may have changed: {first_reason}"
  )]
  SchemaMismatch {
    skipped: usize,
    first_reason: String,
  },

  #[error("invalid argument: {0}")]
  InvalidArgument(String),
}

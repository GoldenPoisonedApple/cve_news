//! 依存を組み立ててデイリー配信を1回実行する。

use std::error::Error;
use std::process::ExitCode;

use cve::NvdClient;
use cve_news::application::DailyDigestService;
use cve_news::config::Config;
use cve_news::infra::discord::DiscordNotifier;
use cve_news::infra::gemini::GeminiExplainer;
use llm::Gemini;
use time::UtcDateTime;

/// 1回の配信で扱う CVE の件数。
const CVE_COUNT: usize = 2;

fn main() -> ExitCode {
  // .env が無い場合は環境変数だけで動かす
  dotenvy::dotenv().ok();
  match run() {
    Ok(()) => ExitCode::SUCCESS,
    Err(e) => {
      eprintln!("error: {e}");
      ExitCode::FAILURE
    }
  }
}

fn run() -> Result<(), Box<dyn Error + Send + Sync>> {
  let config = Config::from_env()?;
  let explainer =
    GeminiExplainer::new(Gemini::new(config.gemini_api_key())?, config.gemini_model());
  let notifier = DiscordNotifier::new(config.webhooks().clone())?;
  let service = DailyDigestService::new(NvdClient::new()?, explainer, notifier, CVE_COUNT);

  let digest = service.run(UtcDateTime::now())?;
  println!("sent {} CVE(s)", digest.items().len());
  Ok(())
}

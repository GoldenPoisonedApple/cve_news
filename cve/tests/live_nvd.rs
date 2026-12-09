use chrono::Utc;

// 実際の NVD API を呼び出すため、通常のテストからは除外します。
// 実行: cargo test -p cve --test live_nvd -- --ignored --nocapture
#[test]
#[ignore]
fn fetches_important_cves_from_nvd() {
  let n = 10;
  let result = cve::fetch_important_cves(Utc::now(), n).unwrap();
  assert!(result.len() <= n);
  assert!(result.windows(2).all(|w| w[0].score() >= w[1].score()));
  for scored in &result {
    let cve = scored.cve();
    let reasons: Vec<String> = scored.reasons().iter().map(ToString::to_string).collect();
    println!(
      "[{}] {} CVSS={:?} KEV={} {}\n  {}",
      scored.score(),
      cve.id,
      cve.cvss.as_ref().map(|c| c.base_score()),
      cve.is_in_kev(),
      scored.nvd_url(),
      reasons.join(", ")
    );
  }
}

use time::UtcDateTime;

// 実際の NVD API を呼び出すため、通常のテストからは除外します。
// 実行: cargo test -p cve --test live_nvd -- --ignored --nocapture
#[test]
#[ignore]
fn fetches_important_cves_from_nvd() {
  let n = 10;
  let result = cve::fetch_important_cves(UtcDateTime::now(), n).unwrap();
  let items = result.items();
  assert!(items.len() <= n);
  assert!(items.windows(2).all(|w| w[0].score() >= w[1].score()));
  for scored in items {
    let cve = scored.cve();
    let reasons: Vec<String> = scored.reasons().iter().map(ToString::to_string).collect();
    println!(
      "[{}] {} CVSS={:?} KEV={} {}\n  {}",
      scored.score(),
      cve.id(),
      cve.cvss().map(|c| c.base_score()),
      cve.is_in_kev(),
      scored.nvd_url(),
      reasons.join(", ")
    );
  }
  for skipped in result.skipped() {
    println!("skipped: {:?} {}", skipped.id(), skipped.reason());
  }
}

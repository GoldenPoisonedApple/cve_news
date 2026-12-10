//! CVE 1件を1枚の PNG 画像 (カード) にする。
//!
//! `view` で表示用の値に変換し、`layout` で座標を決め、`svg` で SVG 文字列にし、`render` でラスタライズする。

mod font;
mod layout;
mod render;
mod svg;
mod theme;
mod view;

use cve::Cve;

/// カード画像の生成に失敗したときのエラー。
#[derive(Debug, thiserror::Error)]
pub enum CardError {
  #[error("failed to parse generated SVG: {0}")]
  Svg(#[from] resvg::usvg::Error),
  #[error("failed to allocate pixmap: {width}x{height}")]
  Pixmap { width: u32, height: u32 },
  #[error("failed to encode PNG: {0}")]
  Encode(String),
}

/// CVE 1件をカード画像にし、PNG のバイト列を返す。
///
/// 幅は固定で、高さは説明文などの量に合わせて伸びる。
pub fn render_png(cve: &Cve) -> Result<Vec<u8>, CardError> {
  let card = view::CveCard::from_cve(cve);
  let scene = layout::layout(&card);
  render::rasterize(&svg::to_svg(&scene))
}

#[cfg(test)]
mod tests {
  use chrono::{NaiveDate, TimeZone, Utc};
  use cve::{AffectedProduct, CveId, Cvss, CvssVersion, Cwe, Exploitation, KevInfo, VulnStatus};

  use super::*;

  const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

  fn minimal_cve() -> Cve {
    Cve::new(
      CveId::parse("CVE-2026-0001").unwrap(),
      Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap(),
      VulnStatus::Received,
      "",
    )
  }

  fn full_cve() -> Cve {
    let v31 = Cvss::new(
      CvssVersion::V3_1,
      9.8,
      "CRITICAL",
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "nvd@nist.gov",
    )
    .unwrap();
    let v40 = Cvss::new(
      CvssVersion::V4_0,
      9.3,
      "CRITICAL",
      "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A",
      "security@example.com",
    )
    .unwrap();
    Cve::new(
      CveId::parse("CVE-2026-12345").unwrap(),
      Utc.with_ymd_and_hms(2026, 12, 8, 15, 30, 0).unwrap(),
      VulnStatus::Analyzed,
      "A remote code execution vulnerability exists in Example Server when it improperly handles \
       crafted requests. An unauthenticated attacker could exploit this vulnerability to execute \
       arbitrary code in the context of the service account. Supercalifragilisticexpialidocious_\
       extremely_long_identifier_without_any_spaces_that_must_be_split_by_characters.",
    )
    .with_cvss(Some(v31.clone()))
    .with_cvss_by_version([v31, v40])
    .with_kev(Some(KevInfo::new(
      NaiveDate::from_ymd_opt(2026, 12, 9).unwrap(),
      NaiveDate::from_ymd_opt(2026, 12, 30),
      Some("Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.".to_string()),
      Some("Example Server Remote Code Execution Vulnerability".to_string()),
    )))
    .with_exploitation(Some(Exploitation::Active))
    .with_products((1..=7).map(|i| AffectedProduct::new("Example", format!("Server {i}"))))
    .with_cwes([Cwe::parse("CWE-78").unwrap(), Cwe::parse("CWE-20").unwrap()])
  }

  fn png_size(png: &[u8]) -> (u32, u32) {
    // IHDR チャンクの幅と高さ (ビッグエンディアン)
    let width = u32::from_be_bytes(png[16..20].try_into().unwrap());
    let height = u32::from_be_bytes(png[20..24].try_into().unwrap());
    (width, height)
  }

  fn assert_png(name: &str, cve: &Cve) -> (u32, u32) {
    let png = render_png(cve).unwrap();
    assert_eq!(png[..8], PNG_SIGNATURE);
    // 目視確認用。CARD_PREVIEW を指定したときだけ書き出す
    if std::env::var_os("CARD_PREVIEW").is_some() {
      let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/card-preview");
      std::fs::create_dir_all(&dir).unwrap();
      std::fs::write(dir.join(format!("{name}.png")), &png).unwrap();
    }
    png_size(&png)
  }

  #[test]
  fn renders_minimal_cve() {
    let (width, _) = assert_png("minimal", &minimal_cve());
    assert_eq!(width, layout::WIDTH as u32);
  }

  #[test]
  fn renders_full_cve_taller_than_minimal() {
    let (width, full_height) = assert_png("full", &full_cve());
    let (_, minimal_height) = png_size(&render_png(&minimal_cve()).unwrap());
    assert_eq!(width, layout::WIDTH as u32);
    assert!(full_height > minimal_height);
  }
}

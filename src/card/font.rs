//! 埋め込みフォント。実行環境のフォントに依存せず、同じ見た目と折り返し結果を得るために同梱する。
//!
//! Noto Sans JP (SIL Open Font License 1.1, `assets/fonts/OFL.txt`)。

use std::sync::{Arc, LazyLock};

use resvg::usvg::fontdb;
use skrifa::charmap::Charmap;
use skrifa::instance::{LocationRef, Size};
use skrifa::metrics::GlyphMetrics;
use skrifa::{FontRef, MetadataProvider};

/// SVG の `font-family` に指定する名前。フォントファイル内のファミリー名と一致させる。
pub(super) const FAMILY: &str = "Noto Sans JP";

static REGULAR: &[u8] = include_bytes!("../../assets/fonts/NotoSansJP-Regular.otf");
static BOLD: &[u8] = include_bytes!("../../assets/fonts/NotoSansJP-Bold.otf");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Weight {
  Regular,
  Bold,
}

/// resvg に渡すフォントデータベース。
pub(super) fn database() -> fontdb::Database {
  let mut db = fontdb::Database::new();
  for data in [REGULAR, BOLD] {
    db.load_font_source(fontdb::Source::Binary(Arc::new(data)));
  }
  db
}

/// 1つのフォントの文字→字形の対応と、字形の送り幅 (フォント単位)。
struct Face {
  charmap: Charmap<'static>,
  glyphs: GlyphMetrics<'static>,
  units_per_em: f32,
}

impl Face {
  fn parse(data: &'static [u8]) -> Self {
    let font = FontRef::new(data).expect("embedded font must be valid");
    Self {
      charmap: font.charmap(),
      glyphs: font.glyph_metrics(Size::unscaled(), LocationRef::default()),
      units_per_em: f32::from(
        font
          .metrics(Size::unscaled(), LocationRef::default())
          .units_per_em,
      ),
    }
  }
}

/// 折り返し計算のための字形幅の計測器。
pub(super) struct Metrics {
  regular: Face,
  bold: Face,
}

static METRICS: LazyLock<Metrics> = LazyLock::new(|| Metrics {
  regular: Face::parse(REGULAR),
  bold: Face::parse(BOLD),
});

impl Metrics {
  pub(super) fn get() -> &'static Self {
    &METRICS
  }

  /// `text` を `size` px で描いたときの幅。カーニングは考慮しないため、実際の描画幅より概ね広めになる。
  pub(super) fn width(&self, text: &str, size: f32, weight: Weight) -> f32 {
    let face = match weight {
      Weight::Regular => &self.regular,
      Weight::Bold => &self.bold,
    };
    let units: f32 = text
      .chars()
      .map(|c| {
        face
          .charmap
          .map(c)
          .and_then(|id| face.glyphs.advance_width(id))
          // 収録外の文字は全角相当とみなし、はみ出しを防ぐ
          .unwrap_or(face.units_per_em)
      })
      .sum();
    units / face.units_per_em * size
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn embedded_fonts_have_expected_family() {
    let db = database();
    assert_eq!(db.len(), 2);
    assert!(
      db.faces()
        .all(|face| face.families.iter().any(|(name, _)| name == FAMILY))
    );
  }

  #[test]
  fn bold_is_not_narrower_than_regular() {
    let m = Metrics::get();
    let text = "CVE-2026-12345 影響製品";
    assert!(m.width(text, 20.0, Weight::Bold) >= m.width(text, 20.0, Weight::Regular));
  }

  #[test]
  fn width_scales_with_size() {
    let m = Metrics::get();
    let w10 = m.width("abc", 10.0, Weight::Regular);
    let w20 = m.width("abc", 20.0, Weight::Regular);
    assert!((w20 - w10 * 2.0).abs() < 0.01);
  }
}

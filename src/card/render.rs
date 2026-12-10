//! SVG 文字列を resvg でラスタライズし、PNG にエンコードする。

use std::sync::LazyLock;

use resvg::tiny_skia::{Pixmap, Transform};
use resvg::usvg;

use super::CardError;
use super::font;

/// フォントデータベースの構築は重いため、プロセス内で1度だけ行う。
static FONTS: LazyLock<usvg::FontdbResolver> =
  LazyLock::new(|| usvg::FontdbResolver::new(font::database));

pub(super) fn rasterize(svg: &str) -> Result<Vec<u8>, CardError> {
  let options = usvg::Options {
    font_family: font::FAMILY.to_string(),
    ..usvg::Options::default()
  };
  let resolvers = usvg::Resolvers {
    font: &*FONTS,
    ..usvg::Resolvers::default()
  };
  let tree = usvg::Tree::from_str(svg, &options, &resolvers)?;
  let size = tree.size().to_int_size();
  let mut pixmap = Pixmap::new(size.width(), size.height()).ok_or(CardError::Pixmap {
    width: size.width(),
    height: size.height(),
  })?;
  resvg::render(&tree, Transform::default(), &mut pixmap.as_mut());
  pixmap
    .encode_png()
    .map_err(|e| CardError::Encode(e.to_string()))
}

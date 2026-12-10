//! 配置済みの図形列 (`Scene`) を SVG 文字列に直列化する。

use std::fmt::Write;

use super::font::{FAMILY, Weight};
use super::layout::{Anchor, Scene, Shape};
use super::theme;

pub(super) fn to_svg(scene: &Scene) -> String {
  let mut out = String::new();
  // String への書き込みは失敗しないため、write! の結果は捨てる
  let _ = write!(
    out,
    r#"<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" font-family="{FAMILY}">"#,
    w = scene.width,
    h = scene.height,
  );
  let _ = write!(
    out,
    r#"<rect width="100%" height="100%" fill="{}"/>"#,
    theme::BACKGROUND
  );
  for shape in &scene.shapes {
    write_shape(&mut out, shape);
  }
  out.push_str("</svg>");
  out
}

fn write_shape(out: &mut String, shape: &Shape) {
  let _ = match shape {
    Shape::Rect {
      x,
      y,
      width,
      height,
      radius,
      fill,
      border,
    } => {
      let border = border.map_or_else(String::new, |b| {
        format!(r#" stroke="{}" stroke-width="{}""#, b.color, b.width)
      });
      write!(
        out,
        r#"<rect x="{x}" y="{y}" width="{width}" height="{height}" rx="{radius}" fill="{fill}"{border}/>"#
      )
    }
    Shape::Text {
      x,
      y,
      text,
      size,
      weight,
      fill,
      anchor,
    } => {
      let weight = match weight {
        Weight::Regular => "normal",
        Weight::Bold => "bold",
      };
      let anchor = match anchor {
        Anchor::Start => "start",
        Anchor::End => "end",
        Anchor::Middle => "middle",
      };
      write!(
        out,
        r#"<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" fill="{fill}" text-anchor="{anchor}" xml:space="preserve">{}</text>"#,
        escape(text)
      )
    }
    Shape::Line {
      x1,
      y1,
      x2,
      y2,
      stroke,
      width,
    } => write!(
      out,
      r#"<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{stroke}" stroke-width="{width}" stroke-linecap="round"/>"#
    ),
    Shape::Circle { cx, cy, r, fill } => {
      write!(
        out,
        r#"<circle cx="{cx}" cy="{cy}" r="{r}" fill="{fill}"/>"#
      )
    }
  };
}

/// XML のテキストノードとして安全な形にする。
fn escape(text: &str) -> String {
  let mut out = String::with_capacity(text.len());
  for c in text.chars() {
    match c {
      '&' => out.push_str("&amp;"),
      '<' => out.push_str("&lt;"),
      '>' => out.push_str("&gt;"),
      '"' => out.push_str("&quot;"),
      '\'' => out.push_str("&apos;"),
      // XML 1.0 で許されない制御文字は落とす
      c if c.is_control() && !matches!(c, '\t' | '\n' | '\r') => {}
      c => out.push(c),
    }
  }
  out
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn escapes_markup_and_control_chars() {
    assert_eq!(
      escape("<script>&\"'\u{0007}ok"),
      "&lt;script&gt;&amp;&quot;&apos;ok"
    );
  }

  #[test]
  fn serializes_border_only_when_present() {
    let rect = |border| Shape::Rect {
      x: 0.0,
      y: 0.0,
      width: 10.0,
      height: 10.0,
      radius: 2.0,
      fill: "#fff",
      border,
    };
    let mut plain = String::new();
    write_shape(&mut plain, &rect(None));
    assert!(!plain.contains("stroke"));
    let mut outlined = String::new();
    write_shape(
      &mut outlined,
      &rect(Some(super::super::layout::Border {
        color: "#000",
        width: 1.5,
      })),
    );
    assert!(outlined.contains(r##"stroke="#000" stroke-width="1.5""##));
  }

  #[test]
  fn serializes_scene() {
    let scene = Scene {
      width: 100.0,
      height: 50.0,
      shapes: vec![Shape::Text {
        x: 1.0,
        y: 2.0,
        text: "a<b".to_string(),
        size: 10.0,
        weight: Weight::Bold,
        fill: "#fff",
        anchor: Anchor::Start,
      }],
    };
    let svg = to_svg(&scene);
    assert!(svg.starts_with("<svg"));
    assert!(svg.contains(r#"width="100" height="50""#));
    assert!(svg.contains("a&lt;b"));
    assert!(svg.ends_with("</svg>"));
  }
}

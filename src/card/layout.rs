//! 表示内容 (`CveCard`) を座標付きの図形列 (`Scene`) に配置する。
//!
//! 幅は固定、高さは内容の量から算出する。色は `theme` から引き、SVG の書式は `svg` に任せる。

use super::font::{Metrics, Weight};
use super::theme;
use super::view::{Chip, CveCard, CvssRow, KevSection, Tone};

pub(super) const WIDTH: f32 = 1200.0;
const PADDING: f32 = 48.0;
const CONTENT_WIDTH: f32 = WIDTH - PADDING * 2.0;
const SECTION_GAP: f32 = 28.0;

/// 行頭のバージョンラベル (`v3.1` など) の幅。
const ROW_LABEL_WIDTH: f32 = 72.0;
const BAR_WIDTH: f32 = 560.0;
const BAR_HEIGHT: f32 = 22.0;

const CHIP_HEIGHT: f32 = 30.0;
const CHIP_PADDING_X: f32 = 12.0;
const CHIP_GAP: f32 = 8.0;
const CHIP_FONT: f32 = 16.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Anchor {
  Start,
  End,
  Middle,
}

/// 矩形の枠線。
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Border {
  pub(super) color: &'static str,
  pub(super) width: f32,
}

/// 配置済みの図形。座標は左上原点の px。
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Shape {
  Rect {
    x: f32,
    y: f32,
    width: f32,
    height: f32,
    radius: f32,
    fill: &'static str,
    border: Option<Border>,
  },
  /// `y` はベースライン。
  Text {
    x: f32,
    y: f32,
    text: String,
    size: f32,
    weight: Weight,
    fill: &'static str,
    anchor: Anchor,
  },
  Line {
    x1: f32,
    y1: f32,
    x2: f32,
    y2: f32,
    stroke: &'static str,
    width: f32,
  },
  Circle {
    cx: f32,
    cy: f32,
    r: f32,
    fill: &'static str,
  },
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Scene {
  pub(super) width: f32,
  pub(super) height: f32,
  pub(super) shapes: Vec<Shape>,
}

pub(super) fn layout(card: &CveCard) -> Scene {
  let mut b = Builder::new();
  b.header(card);
  b.divider();
  b.cvss_bars(&card.cvss_rows);
  b.vectors(&card.cvss_rows);
  if let Some(kev) = &card.kev {
    b.kev(kev);
  }
  b.chip_section("影響製品", &card.products);
  b.chip_section("CWE", &card.cwes);
  b.divider();
  b.footer(&card.footer);
  b.finish()
}

/// 上から順に図形を積み、現在の y 座標を進める。
struct Builder {
  y: f32,
  shapes: Vec<Shape>,
  metrics: &'static Metrics,
}

impl Builder {
  fn new() -> Self {
    Self {
      y: PADDING,
      shapes: Vec::new(),
      metrics: Metrics::get(),
    }
  }

  fn finish(self) -> Scene {
    Scene {
      width: WIDTH,
      height: (self.y + PADDING).ceil(),
      shapes: self.shapes,
    }
  }

  fn header(&mut self, card: &CveCard) {
    const ID_SIZE: f32 = 40.0;
    let id_width = self.metrics.width(&card.id, ID_SIZE, Weight::Bold);
    self.text(
      PADDING,
      self.y + ID_SIZE,
      &card.id,
      ID_SIZE,
      Weight::Bold,
      theme::TEXT,
    );
    // バッジは ID の右に、ID の縦中央へ揃えて並べる
    let badge_top = self.y + (ID_SIZE + 12.0 - CHIP_HEIGHT) / 2.0;
    self.chip_row(PADDING + id_width + 20.0, badge_top, &card.badges);
    self.y += ID_SIZE + 24.0;

    if let Some(title) = &card.title {
      self.paragraph(title, 24.0, 34.0, Weight::Bold, theme::TEXT);
      self.y += 8.0;
    }
    if card.description.is_empty() {
      self.paragraph("説明文なし", 20.0, 30.0, Weight::Regular, theme::TEXT_MUTED);
    } else {
      self.paragraph(
        &card.description,
        20.0,
        30.0,
        Weight::Regular,
        theme::TEXT_SECONDARY,
      );
    }
  }

  fn cvss_bars(&mut self, rows: &[CvssRow]) {
    self.section_title("CVSS 基本値");
    const ROW_HEIGHT: f32 = 40.0;
    let track_x = PADDING + ROW_LABEL_WIDTH;
    for row in rows {
      let top = self.y;
      let mid = top + BAR_HEIGHT / 2.0;
      self.text(
        PADDING,
        mid + 7.0,
        row.label,
        20.0,
        Weight::Bold,
        theme::TEXT,
      );
      self.rect(track_x, top, BAR_WIDTH, BAR_HEIGHT, 4.0, theme::TRACK);
      let value_x = track_x + BAR_WIDTH + 20.0;
      match &row.bar {
        Some(bar) => {
          let color = theme::severity(bar.severity);
          let filled = BAR_WIDTH * (bar.score / 10.0).clamp(0.0, 1.0);
          if filled > 0.0 {
            self.rect(track_x, top, filled, BAR_HEIGHT, 4.0, color);
          }
          let value = format!("{:.1} {}", bar.score, bar.severity.label());
          self.text(value_x, mid + 8.0, &value, 22.0, Weight::Bold, color);
          let source_x = value_x + self.metrics.width(&value, 22.0, Weight::Bold) + 14.0;
          let source = truncate(self.metrics, &bar.source, 15.0, WIDTH - PADDING - source_x);
          self.text(
            source_x,
            mid + 6.0,
            &source,
            15.0,
            Weight::Regular,
            theme::TEXT_MUTED,
          );
        }
        None => {
          self.text(
            value_x,
            mid + 7.0,
            "評価なし",
            20.0,
            Weight::Regular,
            theme::TEXT_MUTED,
          );
        }
      }
      self.y += ROW_HEIGHT;
    }
    // 目盛り (0 / 5 / 10)
    for (score, anchor) in [
      (0.0, Anchor::Start),
      (5.0, Anchor::Middle),
      (10.0, Anchor::End),
    ] {
      let x = track_x + BAR_WIDTH * score / 10.0;
      self.shapes.push(Shape::Text {
        x,
        y: self.y - 2.0,
        text: format!("{score:.0}"),
        size: 13.0,
        weight: Weight::Regular,
        fill: theme::TEXT_MUTED,
        anchor,
      });
    }
    self.y += SECTION_GAP - 12.0;
  }

  fn vectors(&mut self, rows: &[CvssRow]) {
    self.section_title("攻撃条件 (CVSS ベクター)");
    for row in rows {
      let top = self.y;
      self.text(
        PADDING,
        top + CHIP_HEIGHT / 2.0 + 7.0,
        row.label,
        20.0,
        Weight::Bold,
        theme::TEXT,
      );
      match &row.metrics {
        Some(chips) => self.chip_flow(PADDING + ROW_LABEL_WIDTH, chips),
        None => {
          self.text(
            PADDING + ROW_LABEL_WIDTH,
            top + CHIP_HEIGHT / 2.0 + 7.0,
            "評価なし",
            20.0,
            Weight::Regular,
            theme::TEXT_MUTED,
          );
          self.y += CHIP_HEIGHT;
        }
      }
      self.y += 10.0;
    }
    self.y += SECTION_GAP - 10.0;
  }

  fn kev(&mut self, kev: &KevSection) {
    self.section_title("CISA KEV");
    // ラベル (上) / 点と線 (中) / 日付 (下) の3段
    let label_y = self.y + 14.0;
    let line_y = self.y + 34.0;
    let date_y = self.y + 70.0;
    let inset = 60.0;
    let (start, end) = (PADDING + inset, PADDING + CONTENT_WIDTH - inset);
    self.shapes.push(Shape::Line {
      x1: start,
      y1: line_y,
      x2: end,
      y2: line_y,
      stroke: theme::TRACK,
      width: 3.0,
    });
    let count = kev.timeline.len();
    for (i, point) in kev.timeline.iter().enumerate() {
      let x = if count <= 1 {
        start
      } else {
        start + (end - start) * i as f32 / (count - 1) as f32
      };
      let color = theme::accent(point.tone);
      self.shapes.push(Shape::Circle {
        cx: x,
        cy: line_y,
        r: 8.0,
        fill: color,
      });
      self.shapes.push(Shape::Text {
        x,
        y: label_y,
        text: point.label.to_string(),
        size: 15.0,
        weight: Weight::Regular,
        fill: theme::TEXT_MUTED,
        anchor: Anchor::Middle,
      });
      self.shapes.push(Shape::Text {
        x,
        y: date_y,
        text: point.date.clone(),
        size: 20.0,
        weight: Weight::Bold,
        fill: if point.tone == Tone::Danger {
          color
        } else {
          theme::TEXT
        },
        anchor: Anchor::Middle,
      });
    }
    self.y += 90.0;
    if let Some(action) = &kev.required_action {
      self.paragraph(
        &format!("必要な対応: {action}"),
        18.0,
        28.0,
        Weight::Regular,
        theme::TEXT_SECONDARY,
      );
    }
    self.y += SECTION_GAP;
  }

  fn chip_section(&mut self, title: &str, chips: &[Chip]) {
    self.section_title(title);
    if chips.is_empty() {
      self.paragraph("情報なし", 18.0, 28.0, Weight::Regular, theme::TEXT_MUTED);
    } else {
      self.chip_flow(PADDING, chips);
    }
    self.y += SECTION_GAP;
  }

  fn footer(&mut self, items: &[String]) {
    let mut x = PADDING;
    for item in items {
      self.text(
        x,
        self.y + 16.0,
        item,
        16.0,
        Weight::Regular,
        theme::TEXT_MUTED,
      );
      x += self.metrics.width(item, 16.0, Weight::Regular) + 32.0;
    }
    self.y += 16.0;
  }

  fn section_title(&mut self, title: &str) {
    self.text(
      PADDING,
      self.y + 18.0,
      title,
      18.0,
      Weight::Bold,
      theme::TEXT_MUTED,
    );
    self.y += 18.0 + 14.0;
  }

  fn divider(&mut self) {
    self.y += SECTION_GAP;
    self.shapes.push(Shape::Line {
      x1: PADDING,
      y1: self.y,
      x2: WIDTH - PADDING,
      y2: self.y,
      stroke: theme::DIVIDER,
      width: 1.0,
    });
    self.y += SECTION_GAP;
  }

  /// 折り返したテキストを積む。`line_height` は1行の送り。
  fn paragraph(
    &mut self,
    text: &str,
    size: f32,
    line_height: f32,
    weight: Weight,
    fill: &'static str,
  ) {
    for line in wrap(self.metrics, text, size, weight, CONTENT_WIDTH) {
      // ベースラインは行の高さの中で文字が縦中央に来る位置
      let baseline = self.y + (line_height + size * 0.7) / 2.0;
      self.text(PADDING, baseline, &line, size, weight, fill);
      self.y += line_height;
    }
  }

  /// 1行に収まる前提でチップを横に並べる (バッジ用)。
  fn chip_row(&mut self, mut x: f32, top: f32, chips: &[Chip]) {
    for chip in chips {
      x += self.chip(x, top, chip) + CHIP_GAP;
    }
  }

  /// `left` から右端までの幅でチップを折り返しながら並べ、y を進める。
  fn chip_flow(&mut self, left: f32, chips: &[Chip]) {
    let right = WIDTH - PADDING;
    let mut x = left;
    let mut top = self.y;
    for chip in chips {
      let width = self.chip_width(chip).min(right - left);
      if x > left && x + width > right {
        x = left;
        top += CHIP_HEIGHT + CHIP_GAP;
      }
      x += self.chip(x, top, chip) + CHIP_GAP;
    }
    self.y = top + CHIP_HEIGHT;
  }

  fn chip_width(&self, chip: &Chip) -> f32 {
    self.metrics.width(&chip.text, CHIP_FONT, Weight::Bold) + CHIP_PADDING_X * 2.0
  }

  /// チップを1つ描き、その幅を返す。収まらない文字列は末尾を省略する。
  fn chip(&mut self, x: f32, top: f32, chip: &Chip) -> f32 {
    let max_text = WIDTH - PADDING - x - CHIP_PADDING_X * 2.0;
    let text = truncate(self.metrics, &chip.text, CHIP_FONT, max_text);
    let width = self.metrics.width(&text, CHIP_FONT, Weight::Bold) + CHIP_PADDING_X * 2.0;
    // 枠線は辺の中心に描かれるため、線幅の半分だけ内側に寄せて外形をチップの寸法に合わせる
    let inset = theme::CHIP_BORDER_WIDTH / 2.0;
    self.shapes.push(Shape::Rect {
      x: x + inset,
      y: top + inset,
      width: width - inset * 2.0,
      height: CHIP_HEIGHT - inset * 2.0,
      radius: (CHIP_HEIGHT - inset * 2.0) / 2.0,
      fill: theme::CHIP_FILL,
      border: Some(Border {
        color: theme::chip_border(chip.tone),
        width: theme::CHIP_BORDER_WIDTH,
      }),
    });
    self.text(
      x + CHIP_PADDING_X,
      top + CHIP_HEIGHT / 2.0 + CHIP_FONT * 0.35,
      &text,
      CHIP_FONT,
      Weight::Bold,
      theme::CHIP_TEXT,
    );
    width
  }

  fn rect(&mut self, x: f32, y: f32, width: f32, height: f32, radius: f32, fill: &'static str) {
    self.shapes.push(Shape::Rect {
      x,
      y,
      width,
      height,
      radius,
      fill,
      border: None,
    });
  }

  fn text(&mut self, x: f32, y: f32, text: &str, size: f32, weight: Weight, fill: &'static str) {
    self.shapes.push(Shape::Text {
      x,
      y,
      text: text.to_string(),
      size,
      weight,
      fill,
      anchor: Anchor::Start,
    });
  }
}

/// `max_width` に収まるよう単語単位で折り返す。1語で収まらない場合は文字単位で分割する。
/// 改行は段落の区切りとして保持する。
fn wrap(metrics: &Metrics, text: &str, size: f32, weight: Weight, max_width: f32) -> Vec<String> {
  let fits = |s: &str| metrics.width(s, size, weight) <= max_width;
  let mut lines = Vec::new();
  for paragraph in text.lines() {
    let mut line = String::new();
    for word in paragraph.split_whitespace() {
      let candidate = if line.is_empty() {
        word.to_string()
      } else {
        format!("{line} {word}")
      };
      if fits(&candidate) {
        line = candidate;
        continue;
      }
      if !line.is_empty() {
        lines.push(std::mem::take(&mut line));
      }
      // 1語でも収まらない場合は文字単位で詰める
      for c in word.chars() {
        line.push(c);
        if !fits(&line) {
          line.pop();
          lines.push(std::mem::take(&mut line));
          line.push(c);
        }
      }
    }
    if !line.is_empty() {
      lines.push(line);
    }
  }
  lines
}

/// `max_width` に収まらない場合、末尾を「…」に置き換えて切り詰める。
fn truncate(metrics: &Metrics, text: &str, size: f32, max_width: f32) -> String {
  if metrics.width(text, size, Weight::Bold) <= max_width {
    return text.to_string();
  }
  let mut out = String::new();
  for c in text.chars() {
    out.push(c);
    out.push('…');
    let over = metrics.width(&out, size, Weight::Bold) > max_width;
    out.pop();
    if over {
      out.pop();
      break;
    }
  }
  out.push('…');
  out
}

#[cfg(test)]
mod tests {
  use cve::{Cve, CveId, VulnStatus};
  use time::macros::utc_datetime;

  use super::*;

  fn card(description: &str) -> CveCard {
    CveCard::from_cve(&Cve::new(
      CveId::parse("CVE-2026-0001").unwrap(),
      utc_datetime!(2026-12-09 0:00),
      VulnStatus::Analyzed,
      description,
    ))
  }

  #[test]
  fn wrapped_lines_fit_width() {
    let m = Metrics::get();
    let text = "An attacker could exploit this vulnerability ".repeat(20)
      + "averyveryveryveryveryveryveryveryveryveryveryveryverylongtokenwithoutspaces"
        .repeat(3)
        .as_str();
    let lines = wrap(m, &text, 20.0, Weight::Regular, 400.0);
    assert!(lines.len() > 1);
    assert!(
      lines
        .iter()
        .all(|l| m.width(l, 20.0, Weight::Regular) <= 400.0)
    );
    // 単語が欠けていないこと
    let joined: String = lines.concat().split_whitespace().collect();
    let original: String = text.split_whitespace().collect();
    assert_eq!(joined, original);
  }

  #[test]
  fn keeps_paragraph_breaks() {
    let lines = wrap(
      Metrics::get(),
      "first\nsecond",
      20.0,
      Weight::Regular,
      1000.0,
    );
    assert_eq!(lines, ["first", "second"]);
  }

  #[test]
  fn truncates_with_ellipsis() {
    let m = Metrics::get();
    let out = truncate(m, &"x".repeat(200), 16.0, 100.0);
    assert!(out.ends_with('…'));
    assert!(m.width(&out, 16.0, Weight::Bold) <= 100.0);
    assert_eq!(truncate(m, "short", 16.0, 100.0), "short");
  }

  #[test]
  fn longer_description_makes_taller_scene() {
    let short = layout(&card("short"));
    let long = layout(&card(&"long description ".repeat(100)));
    assert_eq!(short.width, WIDTH);
    assert!(long.height > short.height);
  }

  #[test]
  fn shapes_stay_within_width() {
    let scene = layout(&card(&"word ".repeat(300)));
    for shape in &scene.shapes {
      if let Shape::Rect { x, width, .. } = shape {
        assert!(x + width <= WIDTH - PADDING + 0.01);
      }
    }
  }
}

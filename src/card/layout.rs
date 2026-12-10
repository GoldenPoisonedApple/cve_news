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

/// 文字サイズ。離れて見ても潰れないよう、補足情報でも 18px を下限にする。
const TITLE_FONT: f32 = 26.0;
const BODY_FONT: f32 = 22.0;
const SECTION_FONT: f32 = 20.0;
const ROW_LABEL_FONT: f32 = 22.0;
const VALUE_FONT: f32 = 26.0;
const NOTE_FONT: f32 = 18.0;
const DATE_FONT: f32 = 24.0;

/// チップの文字サイズと、それに合わせた縦方向の寸法。
#[derive(Debug, Clone, Copy)]
struct ChipStyle {
  font: f32,
  /// チップ1行分の高さ (文字 + 下線)。
  height: f32,
  /// チップ上端から文字のベースラインまで。
  baseline: f32,
  /// チップ上端から下線の上端まで。
  underline_y: f32,
}

/// バッジや影響製品のチップ。
const CHIP: ChipStyle = ChipStyle {
  font: 21.0,
  height: 36.0,
  baseline: 24.0,
  underline_y: 30.0,
};
/// CVSS ベクターと CWE 番号。CVSS 基本値の数値と同じ大きさにする。
const LARGE_CHIP: ChipStyle = ChipStyle {
  font: VALUE_FONT,
  height: 42.0,
  baseline: 29.0,
  underline_y: 35.0,
};
const CHIP_GAP_X: f32 = 22.0;
/// チップの本文と補足 (CWE の名称など) の間隔。
const CHIP_DETAIL_GAP: f32 = 12.0;
/// 補足の文字サイズ。本文の大きさによらず一定にする。
const CHIP_DETAIL_FONT: f32 = 21.0;
const CHIP_GAP_Y: f32 = 8.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Anchor {
  Start,
  End,
  Middle,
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
  b.chip_section("影響製品", &card.products, CHIP);
  b.chip_section("CWE", &card.cwes, LARGE_CHIP);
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
    // バッジは ID の右に、文字のベースラインを ID に揃えて並べる
    let badge_top = self.y + ID_SIZE - CHIP.baseline;
    self.chip_row(PADDING + id_width + 28.0, badge_top, &card.badges);
    self.y += ID_SIZE + 24.0;

    if let Some(title) = &card.title {
      self.paragraph(title, TITLE_FONT, 38.0, Weight::Bold, theme::TEXT);
      self.y += 8.0;
    }
    if card.description.is_empty() {
      self.paragraph(
        "説明文なし",
        BODY_FONT,
        34.0,
        Weight::Regular,
        theme::TEXT_MUTED,
      );
    } else {
      self.paragraph(
        &card.description,
        BODY_FONT,
        34.0,
        Weight::Regular,
        theme::TEXT_SECONDARY,
      );
    }
  }

  fn cvss_bars(&mut self, rows: &[CvssRow]) {
    self.section_title("CVSS 基本値");
    const ROW_HEIGHT: f32 = 44.0;
    let track_x = PADDING + ROW_LABEL_WIDTH;
    for row in rows {
      let top = self.y;
      // 文字の縦中央をバーの縦中央に揃える (Noto Sans JP の字面は概ね 0.35em 下にベースラインがある)
      let baseline = |size: f32| top + BAR_HEIGHT / 2.0 + size * 0.35;
      self.text(
        PADDING,
        baseline(ROW_LABEL_FONT),
        row.label,
        ROW_LABEL_FONT,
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
          self.text(
            value_x,
            baseline(VALUE_FONT),
            &value,
            VALUE_FONT,
            Weight::Bold,
            color,
          );
          let source_x = value_x + self.metrics.width(&value, VALUE_FONT, Weight::Bold) + 14.0;
          let source = truncate(
            self.metrics,
            &bar.source,
            NOTE_FONT,
            Weight::Regular,
            WIDTH - PADDING - source_x,
          );
          self.text(
            source_x,
            baseline(NOTE_FONT),
            &source,
            NOTE_FONT,
            Weight::Regular,
            theme::TEXT_MUTED,
          );
        }
        None => {
          self.text(
            value_x,
            baseline(BODY_FONT),
            "評価なし",
            BODY_FONT,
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
        y: self.y - 4.0,
        text: format!("{score:.0}"),
        size: 16.0,
        weight: Weight::Regular,
        fill: theme::TEXT_MUTED,
        anchor,
      });
    }
    self.y += SECTION_GAP - 8.0;
  }

  fn vectors(&mut self, rows: &[CvssRow]) {
    self.section_title("攻撃条件 (CVSS ベクター)");
    for row in rows {
      let top = self.y;
      self.text(
        PADDING,
        top + LARGE_CHIP.baseline,
        row.label,
        ROW_LABEL_FONT,
        Weight::Bold,
        theme::TEXT,
      );
      match &row.metrics {
        Some(chips) => self.chip_flow(PADDING + ROW_LABEL_WIDTH, chips, LARGE_CHIP),
        None => {
          self.text(
            PADDING + ROW_LABEL_WIDTH,
            top + LARGE_CHIP.baseline,
            "評価なし",
            BODY_FONT,
            Weight::Regular,
            theme::TEXT_MUTED,
          );
          self.y += LARGE_CHIP.height;
        }
      }
      self.y += 6.0;
    }
    self.y += SECTION_GAP - 6.0;
  }

  fn kev(&mut self, kev: &KevSection) {
    self.section_title("CISA KEV");
    // ラベル (上) / 点と線 (中) / 日付 (下) の3段
    let label_y = self.y + NOTE_FONT;
    let line_y = self.y + 40.0;
    let date_y = self.y + 80.0;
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
        size: NOTE_FONT,
        weight: Weight::Regular,
        fill: theme::TEXT_MUTED,
        anchor: Anchor::Middle,
      });
      self.shapes.push(Shape::Text {
        x,
        y: date_y,
        text: point.date.clone(),
        size: DATE_FONT,
        weight: Weight::Bold,
        fill: if point.tone == Tone::Danger {
          color
        } else {
          theme::TEXT
        },
        anchor: Anchor::Middle,
      });
    }
    self.y += 100.0;
    if let Some(action) = &kev.required_action {
      self.paragraph(
        &format!("必要な対応: {action}"),
        BODY_FONT,
        34.0,
        Weight::Regular,
        theme::TEXT_SECONDARY,
      );
    }
    self.y += SECTION_GAP;
  }

  fn chip_section(&mut self, title: &str, chips: &[Chip], style: ChipStyle) {
    self.section_title(title);
    if chips.is_empty() {
      self.paragraph(
        "情報なし",
        BODY_FONT,
        34.0,
        Weight::Regular,
        theme::TEXT_MUTED,
      );
    } else {
      self.chip_flow(PADDING, chips, style);
    }
    self.y += SECTION_GAP;
  }

  fn footer(&mut self, items: &[String]) {
    let mut x = PADDING;
    for item in items {
      self.text(
        x,
        self.y + NOTE_FONT,
        item,
        NOTE_FONT,
        Weight::Regular,
        theme::TEXT_MUTED,
      );
      x += self.metrics.width(item, NOTE_FONT, Weight::Regular) + 36.0;
    }
    self.y += NOTE_FONT;
  }

  fn section_title(&mut self, title: &str) {
    self.text(
      PADDING,
      self.y + SECTION_FONT,
      title,
      SECTION_FONT,
      Weight::Bold,
      theme::TEXT_MUTED,
    );
    self.y += SECTION_FONT + 14.0;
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
      x += self.chip(x, top, chip, CHIP) + CHIP_GAP_X;
    }
  }

  /// `left` から右端までの幅でチップを折り返しながら並べ、y を進める。
  fn chip_flow(&mut self, left: f32, chips: &[Chip], style: ChipStyle) {
    let right = WIDTH - PADDING;
    let mut x = left;
    let mut top = self.y;
    for chip in chips {
      let width = self.chip_width(chip, style).min(right - left);
      if x > left && x + width > right {
        x = left;
        top += style.height + CHIP_GAP_Y;
      }
      x += self.chip(x, top, chip, style) + CHIP_GAP_X;
    }
    self.y = top + style.height;
  }

  fn chip_width(&self, chip: &Chip, style: ChipStyle) -> f32 {
    let text = self.metrics.width(&chip.text, style.font, Weight::Regular);
    match &chip.detail {
      Some(detail) => {
        text
          + CHIP_DETAIL_GAP
          + self
            .metrics
            .width(detail, CHIP_DETAIL_FONT, Weight::Regular)
      }
      None => text,
    }
  }

  /// チップを1つ描き、その幅を返す。収まらない文字列は末尾を省略する。
  fn chip(&mut self, x: f32, top: f32, chip: &Chip, style: ChipStyle) -> f32 {
    let right = WIDTH - PADDING;
    let text = truncate(
      self.metrics,
      &chip.text,
      style.font,
      Weight::Regular,
      right - x,
    );
    let width = self.metrics.width(&text, style.font, Weight::Regular);
    self.text(
      x,
      top + style.baseline,
      &text,
      style.font,
      Weight::Regular,
      theme::CHIP_TEXT,
    );
    if let Some(tone) = chip.tone {
      self.rect(
        x,
        top + style.underline_y,
        width,
        theme::CHIP_UNDERLINE_WIDTH,
        theme::CHIP_UNDERLINE_WIDTH / 2.0,
        theme::chip_underline(tone),
      );
    }
    let detail_x = x + width + CHIP_DETAIL_GAP;
    let Some(detail) = chip.detail.as_deref().filter(|_| detail_x < right) else {
      return width;
    };
    let detail = truncate(
      self.metrics,
      detail,
      CHIP_DETAIL_FONT,
      Weight::Regular,
      right - detail_x,
    );
    // 本文とベースラインを揃える
    self.text(
      detail_x,
      top + style.baseline,
      &detail,
      CHIP_DETAIL_FONT,
      Weight::Regular,
      theme::CHIP_TEXT,
    );
    detail_x
      + self
        .metrics
        .width(&detail, CHIP_DETAIL_FONT, Weight::Regular)
      - x
  }

  fn rect(&mut self, x: f32, y: f32, width: f32, height: f32, radius: f32, fill: &'static str) {
    self.shapes.push(Shape::Rect {
      x,
      y,
      width,
      height,
      radius,
      fill,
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
fn truncate(metrics: &Metrics, text: &str, size: f32, weight: Weight, max_width: f32) -> String {
  if metrics.width(text, size, weight) <= max_width {
    return text.to_string();
  }
  let mut out = String::new();
  for c in text.chars() {
    out.push(c);
    out.push('…');
    let over = metrics.width(&out, size, weight) > max_width;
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
    for weight in [Weight::Regular, Weight::Bold] {
      let out = truncate(m, &"x".repeat(200), 16.0, weight, 100.0);
      assert!(out.ends_with('…'));
      assert!(m.width(&out, 16.0, weight) <= 100.0);
      assert_eq!(truncate(m, "short", 16.0, weight, 100.0), "short");
    }
  }

  #[test]
  fn chip_is_text_with_underline_of_same_width() {
    let mut b = Builder::new();
    let chip = Chip {
      text: "AV:N".to_string(),
      detail: None,
      tone: Some(Tone::Danger),
    };
    let width = b.chip(PADDING, 0.0, &chip, CHIP);
    let [text, underline] = b.shapes.as_slice() else {
      panic!("chip must be text and underline only");
    };
    assert!(
      matches!(text, Shape::Text { text, weight: Weight::Regular, fill, .. } if text == "AV:N" && *fill == theme::CHIP_TEXT)
    );
    assert!(matches!(
      underline,
      Shape::Rect { width: w, height, fill, y, .. }
        if *w == width
          && *height == theme::CHIP_UNDERLINE_WIDTH
          && *fill == theme::chip_underline(Tone::Danger)
          && *y == CHIP.underline_y
    ));
  }

  #[test]
  fn chip_without_tone_has_no_underline() {
    let mut b = Builder::new();
    let chip = Chip {
      text: "CWE-79".to_string(),
      detail: None,
      tone: None,
    };
    b.chip(PADDING, 0.0, &chip, CHIP);
    assert!(matches!(b.shapes.as_slice(), [Shape::Text { .. }]));
  }

  #[test]
  fn chip_detail_keeps_its_size_and_shares_baseline() {
    let mut b = Builder::new();
    let chip = Chip {
      text: "CWE-79".to_string(),
      detail: Some("Cross-site Scripting".to_string()),
      tone: None,
    };
    let width = b.chip(PADDING, 0.0, &chip, LARGE_CHIP);
    let [
      Shape::Text {
        y: id_y,
        size: id_size,
        fill: id_fill,
        ..
      },
      Shape::Text {
        x: detail_x,
        y: detail_y,
        size: detail_size,
        fill: detail_fill,
        ..
      },
    ] = b.shapes.as_slice()
    else {
      panic!("chip with detail must be two texts");
    };
    let id_width = b.metrics.width("CWE-79", LARGE_CHIP.font, Weight::Regular);
    assert_eq!(*id_size, VALUE_FONT);
    assert_eq!(*detail_size, CHIP_DETAIL_FONT);
    assert_eq!(*id_fill, theme::CHIP_TEXT);
    assert_eq!(*detail_fill, theme::CHIP_TEXT);
    assert_eq!(id_y, detail_y);
    assert_eq!(*detail_x, PADDING + id_width + CHIP_DETAIL_GAP);
    assert_eq!(width, b.chip_width(&chip, LARGE_CHIP));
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

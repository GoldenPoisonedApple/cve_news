//! NVD CVE API 2.0 のレスポンス DTO。
//! 必要なフィールドのみ定義し、欠落しうるものはすべて既定値で受けます。

use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CveResponse {
  pub total_results: usize,
  // 1件の構造異常でページ全体が失敗しないよう、要素はレコード単位で後から解析します。
  #[serde(default)]
  pub vulnerabilities: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
pub struct VulnerabilityItem {
  pub cve: CveItem,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CveItem {
  pub id: String,
  pub published: String,
  #[serde(default)]
  pub vuln_status: String,
  #[serde(default)]
  pub descriptions: Vec<LangString>,
  #[serde(default)]
  pub affected: Vec<Affected>,
  #[serde(default)]
  pub metrics: Metrics,
  #[serde(default)]
  pub weaknesses: Vec<Weakness>,
  #[serde(default)]
  pub configurations: Vec<Configuration>,
  pub cisa_exploit_add: Option<String>,
  pub cisa_action_due: Option<String>,
  pub cisa_required_action: Option<String>,
  pub cisa_vulnerability_name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LangString {
  pub lang: String,
  pub value: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Affected {
  #[serde(default)]
  pub affected_data: Vec<AffectedData>,
}

#[derive(Debug, Deserialize)]
pub struct AffectedData {
  pub vendor: Option<String>,
  pub product: Option<String>,
  #[serde(default)]
  pub cpes: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Metrics {
  #[serde(default)]
  pub cvss_metric_v40: Vec<CvssMetric>,
  #[serde(default)]
  pub cvss_metric_v31: Vec<CvssMetric>,
  #[serde(default)]
  pub cvss_metric_v30: Vec<CvssMetric>,
  #[serde(default, rename = "ssvcV203")]
  pub ssvc_v203: Vec<SsvcMetric>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CvssMetric {
  pub source: String,
  /// `Primary`（NVD）または `Secondary`（CNA など）。
  #[serde(rename = "type")]
  pub kind: String,
  pub cvss_data: CvssData,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CvssData {
  pub vector_string: String,
  pub base_score: f32,
  #[serde(default)]
  pub base_severity: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SsvcMetric {
  pub ssvc_data: SsvcData,
}

#[derive(Debug, Deserialize)]
pub struct SsvcData {
  // 各要素は `{"exploitation": "active"}` のような単一キーのオブジェクトです。
  #[serde(default)]
  pub options: Vec<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Deserialize)]
pub struct Weakness {
  #[serde(default)]
  pub description: Vec<LangString>,
}

#[derive(Debug, Deserialize)]
pub struct Configuration {
  #[serde(default)]
  pub nodes: Vec<Node>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Node {
  #[serde(default)]
  pub cpe_match: Vec<CpeMatch>,
}

#[derive(Debug, Deserialize)]
pub struct CpeMatch {
  pub vulnerable: bool,
  pub criteria: String,
}

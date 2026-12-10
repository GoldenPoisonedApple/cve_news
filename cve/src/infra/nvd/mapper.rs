use serde_json::Value;
use thiserror::Error;
use time::format_description::BorrowedFormatItem;
use time::macros::format_description;
use time::{Date, PrimitiveDateTime};

use super::dto::{CveItem, CvssMetric, Metrics, VulnerabilityItem};
use crate::domain::{
  AffectedProduct, Cve, CveId, Cvss, CvssVersion, Cwe, DomainError, Exploitation, KevInfo,
  SkippedRecord, VulnStatus,
};

/// 1レコードをドメインモデルへ変換できなかった理由。
#[derive(Debug, Error)]
pub enum MappingError {
  #[error("unexpected structure: {0}")]
  Structure(#[from] serde_json::Error),

  #[error("invalid {field} {value:?}: {source}")]
  Timestamp {
    field: &'static str,
    value: String,
    source: time::error::Parse,
  },

  #[error(transparent)]
  Domain(#[from] DomainError),
}

/// NVD の日時 (例: `2026-12-08T18:18:37.600`)。小数秒の桁数は可変で、省略される場合もあります。
const TIMESTAMP: &[BorrowedFormatItem<'_>] =
  format_description!("[year]-[month]-[day]T[hour]:[minute]:[second][optional [.[subsecond]]]");

const DATE: &[BorrowedFormatItem<'_>] = format_description!("[year]-[month]-[day]");

/// `vulnerabilities[]` の1要素を変換します。失敗した場合は、判明している範囲の ID を添えて除外扱いにします。
pub fn parse_record(value: Value) -> Result<Cve, SkippedRecord> {
  let id = value
    .pointer("/cve/id")
    .and_then(Value::as_str)
    .map(str::to_string);
  serde_json::from_value::<VulnerabilityItem>(value)
    .map_err(MappingError::from)
    .and_then(|item| to_domain(item.cve))
    .map_err(|e| SkippedRecord::new(id, e.to_string()))
}

pub fn to_domain(item: CveItem) -> Result<Cve, MappingError> {
  let id = CveId::parse(&item.id)?;
  // NVD の日時はタイムゾーン表記を持たない UTC です。
  let published = PrimitiveDateTime::parse(&item.published, TIMESTAMP)
    .map_err(|source| MappingError::Timestamp {
      field: "published",
      value: item.published.clone(),
      source,
    })?
    .as_utc();

  let description = item
    .descriptions
    .iter()
    .find(|d| d.lang == "en")
    .map(|d| d.value.clone())
    .unwrap_or_default();

  Ok(
    Cve::new(
      id,
      published,
      VulnStatus::parse(&item.vuln_status),
      description,
    )
    .with_cvss(representative_cvss(&item.metrics))
    .with_cvss_by_version(cvss_by_version(&item.metrics))
    .with_kev(kev(&item)?)
    .with_exploitation(exploitation(&item.metrics))
    .with_products(products(&item))
    .with_cwes(cwes(&item)),
  )
}

fn kev(item: &CveItem) -> Result<Option<KevInfo>, MappingError> {
  let Some(added) = item.cisa_exploit_add.as_deref() else {
    return Ok(None);
  };
  let due_date = item
    .cisa_action_due
    .as_deref()
    .map(|s| parse_date("cisaActionDue", s))
    .transpose()?;
  Ok(Some(KevInfo::new(
    parse_date("cisaExploitAdd", added)?,
    due_date,
    item.cisa_required_action.clone(),
    item.cisa_vulnerability_name.clone(),
  )))
}

fn parse_date(field: &'static str, s: &str) -> Result<Date, MappingError> {
  Date::parse(s, DATE).map_err(|source| MappingError::Timestamp {
    field,
    value: s.to_string(),
    source,
  })
}

/// NVD の Primary を CNA の Secondary より優先し、同じ種別内では v3.1、v4.0、v3.0 の順に選びます。
/// v3.1 を優先するのは、スコアの閾値が v3.1 の分布を前提にしているためです。
// 不正な評価は CVE 全体を除外せず、その評価だけを候補から外します。
fn representative_cvss(metrics: &Metrics) -> Option<Cvss> {
  let by_version = metrics_by_version(metrics);
  let pick = |primary: bool| {
    by_version
      .iter()
      .find_map(|(version, list)| first_valid(*version, list, primary))
  };
  pick(true).or_else(|| pick(false))
}

/// バージョンごとに1件選びます。同じバージョン内では NVD の Primary を CNA の Secondary より優先します。
fn cvss_by_version(metrics: &Metrics) -> Vec<Cvss> {
  metrics_by_version(metrics)
    .into_iter()
    .filter_map(|(version, list)| {
      first_valid(version, list, true).or_else(|| first_valid(version, list, false))
    })
    .collect()
}

fn metrics_by_version(metrics: &Metrics) -> [(CvssVersion, &[CvssMetric]); 3] {
  [
    (CvssVersion::V3_1, &metrics.cvss_metric_v31),
    (CvssVersion::V4_0, &metrics.cvss_metric_v40),
    (CvssVersion::V3_0, &metrics.cvss_metric_v30),
  ]
}

fn first_valid(version: CvssVersion, list: &[CvssMetric], primary: bool) -> Option<Cvss> {
  list
    .iter()
    .filter(|m| (m.kind == "Primary") == primary)
    .find_map(|m| to_cvss(version, m).ok())
}

fn to_cvss(version: CvssVersion, m: &CvssMetric) -> Result<Cvss, DomainError> {
  Cvss::new(
    version,
    m.cvss_data.base_score,
    m.cvss_data.base_severity.clone(),
    m.cvss_data.vector_string.clone(),
    m.source.clone(),
  )
}

/// すべての CVSS v4 評価と CISA SSVC のうち、最も深刻な悪用状況を採用します。
fn exploitation(metrics: &Metrics) -> Option<Exploitation> {
  let from_cvss = metrics
    .cvss_metric_v40
    .iter()
    .filter_map(|m| to_cvss(CvssVersion::V4_0, m).ok()?.exploitation());
  let from_ssvc = metrics
    .ssvc_v203
    .iter()
    .flat_map(|s| &s.ssvc_data.options)
    .filter_map(|o| o.get("exploitation")?.as_str())
    .filter_map(|v| match v {
      "active" => Some(Exploitation::Active),
      "poc" => Some(Exploitation::ProofOfConcept),
      "none" => Some(Exploitation::None),
      _ => None,
    });
  from_cvss.chain(from_ssvc).max()
}

fn products(item: &CveItem) -> Vec<AffectedProduct> {
  let from_affected = item
    .affected
    .iter()
    .flat_map(|a| &a.affected_data)
    .flat_map(|d| {
      let named = match (&d.vendor, &d.product) {
        (Some(vendor), Some(product)) => Some(AffectedProduct::new(vendor, product)),
        _ => None,
      };
      named
        .into_iter()
        .chain(d.cpes.iter().filter_map(|c| AffectedProduct::from_cpe(c)))
    });
  let from_configurations = item
    .configurations
    .iter()
    .flat_map(|c| &c.nodes)
    .flat_map(|n| &n.cpe_match)
    .filter(|m| m.vulnerable)
    .filter_map(|m| AffectedProduct::from_cpe(&m.criteria));
  from_affected.chain(from_configurations).collect()
}

fn cwes(item: &CveItem) -> Vec<Cwe> {
  item
    .weaknesses
    .iter()
    .flat_map(|w| &w.description)
    .filter_map(|d| Cwe::parse(&d.value))
    .collect()
}

#[cfg(test)]
mod tests {
  use serde_json::json;
  use time::macros::{date, utc_datetime};

  use super::*;
  use crate::infra::nvd::dto::CveResponse;

  fn fixture() -> Vec<Cve> {
    let json = include_str!("../../../tests/fixtures/nvd_cves.json");
    let resp: CveResponse = serde_json::from_str(json).unwrap();
    resp
      .vulnerabilities
      .into_iter()
      .map(|v| parse_record(v).unwrap())
      .collect()
  }

  fn find<'a>(cves: &'a [Cve], id: &str) -> &'a Cve {
    cves.iter().find(|c| c.id().as_str() == id).unwrap()
  }

  #[test]
  fn maps_kev_entry() {
    let cves = fixture();
    let c = find(&cves, "CVE-2026-80325");
    let kev = c.kev().unwrap();
    assert_eq!(kev.date_added(), date!(2026 - 12 - 04));
    assert_eq!(kev.due_date(), Some(date!(2026 - 12 - 07)));
    assert!(kev.vulnerability_name().unwrap().contains("PingIDM"));
    assert_eq!(c.exploitation(), Some(Exploitation::Active));
    assert_eq!(c.cwes(), &[Cwe::parse("CWE-732").unwrap()]);
    assert!(
      c.products()
        .contains(&AffectedProduct::new("pingidentity", "pingidm"))
    );
  }

  #[test]
  fn prefers_nvd_primary_v31() {
    let cves = fixture();
    let cvss = find(&cves, "CVE-2026-80325").cvss().unwrap();
    assert_eq!(cvss.version(), CvssVersion::V3_1);
    assert_eq!(cvss.source(), "nvd@nist.gov");
    assert_eq!(cvss.base_score(), 9.9);
  }

  #[test]
  fn keeps_v31_and_v40_independently_of_representative() {
    let cves = fixture();
    let c = find(&cves, "CVE-2026-80325");
    let v31 = c.cvss_of(CvssVersion::V3_1).unwrap();
    assert_eq!(v31.source(), "nvd@nist.gov");
    assert_eq!(v31.vector(), "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H");
    let v40 = c.cvss_of(CvssVersion::V4_0).unwrap();
    assert!(
      v40
        .vector()
        .starts_with("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/")
    );
    assert!(c.cvss_of(CvssVersion::V3_0).is_none());
  }

  #[test]
  fn falls_back_to_cna_v40() {
    let cves = fixture();
    let cvss = find(&cves, "CVE-2026-140445").cvss().unwrap();
    assert_eq!(cvss.version(), CvssVersion::V4_0);
    assert_eq!(cvss.base_score(), 6.3);
  }

  #[test]
  fn maps_entries_without_metrics_and_rejected() {
    let cves = fixture();
    let no_metrics = find(&cves, "CVE-2026-13160");
    assert!(no_metrics.cvss().is_none());
    assert!(no_metrics.exploitation().is_none());
    assert!(find(&cves, "CVE-2027-1066").is_rejected());
  }

  #[test]
  fn maps_cna_affected_products() {
    let cves = fixture();
    let c = find(&cves, "CVE-2026-103566");
    assert_eq!(c.status(), &VulnStatus::AwaitingAnalysis);
    assert!(c.products().contains(&AffectedProduct::new(
      "Microsoft",
      "Windows 11 Version 24H2"
    )));
    assert_eq!(c.published(), utc_datetime!(2026-12-08 18:18:37.600));
  }

  #[test]
  fn parses_timestamp_without_fraction() {
    let cve = parse_record(json!({
      "cve": { "id": "CVE-2026-0004", "published": "2026-12-08T01:02:03" }
    }))
    .unwrap();
    assert_eq!(cve.published(), utc_datetime!(2026-12-08 01:02:03));
  }

  #[test]
  fn skips_record_with_invalid_timestamp_keeping_id() {
    let skipped = parse_record(json!({
      "cve": { "id": "CVE-2026-0001", "published": "yesterday" }
    }))
    .unwrap_err();
    assert_eq!(skipped.id(), Some("CVE-2026-0001"));
    assert!(skipped.reason().contains("published"));
  }

  #[test]
  fn skips_record_with_missing_required_field() {
    let skipped = parse_record(json!({ "cve": { "id": "CVE-2026-0002" } })).unwrap_err();
    assert_eq!(skipped.id(), Some("CVE-2026-0002"));
  }

  #[test]
  fn skips_record_with_invalid_id() {
    let skipped = parse_record(json!({
      "cve": { "id": "not-a-cve", "published": "2026-12-08T00:00:00.000" }
    }))
    .unwrap_err();
    assert!(skipped.reason().contains("invalid CVE ID"));
  }

  #[test]
  fn drops_only_invalid_cvss_metric() {
    let cve = parse_record(json!({
      "cve": {
        "id": "CVE-2026-0003",
        "published": "2026-12-08T00:00:00.000",
        "metrics": {
          "cvssMetricV31": [
            {
              "source": "nvd@nist.gov",
              "type": "Primary",
              "cvssData": { "vectorString": "CVSS:3.1/AV:N", "baseScore": 42.0 }
            },
            {
              "source": "cna@example.com",
              "type": "Secondary",
              "cvssData": { "vectorString": "CVSS:3.1/AV:N/PR:N/UI:N", "baseScore": 7.5 }
            }
          ]
        }
      }
    }))
    .unwrap();
    assert_eq!(cve.cvss().unwrap().base_score(), 7.5);
    assert_eq!(cve.cvss_of(CvssVersion::V3_1).unwrap().base_score(), 7.5);
  }
}

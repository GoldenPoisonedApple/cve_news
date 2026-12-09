use chrono::{NaiveDate, NaiveDateTime};
use serde::de::Error as _;

use super::dto::{CveItem, CvssMetric, Metrics};
use crate::domain::{
  AffectedProduct, Cve, CveId, Cvss, CvssVersion, Cwe, Exploitation, KevInfo, VulnStatus,
};
use crate::error::CveError;

pub fn to_domain(item: CveItem) -> Result<Cve, CveError> {
  // NVD の日時はタイムゾーン表記を持たない UTC です。
  let published = NaiveDateTime::parse_from_str(&item.published, "%Y-%m-%dT%H:%M:%S%.f")
    .map_err(|e| decode_error(format!("{}: published {:?}: {e}", item.id, item.published)))?
    .and_utc();

  let description = item
    .descriptions
    .iter()
    .find(|d| d.lang == "en")
    .map(|d| d.value.clone())
    .unwrap_or_default();

  let kev = item
    .cisa_exploit_add
    .as_deref()
    .map(parse_date)
    .transpose()?
    .map(|date_added| -> Result<KevInfo, CveError> {
      Ok(KevInfo {
        date_added,
        due_date: item
          .cisa_action_due
          .as_deref()
          .map(parse_date)
          .transpose()?,
        required_action: item.cisa_required_action.clone(),
        vulnerability_name: item.cisa_vulnerability_name.clone(),
      })
    })
    .transpose()?;

  let products = products(&item);
  let cwes = cwes(&item);
  Ok(Cve {
    id: CveId::new(item.id),
    published,
    status: VulnStatus::parse(&item.vuln_status),
    description,
    cvss: representative_cvss(&item.metrics),
    kev,
    exploitation: exploitation(&item.metrics),
    products,
    cwes,
  })
}

fn parse_date(s: &str) -> Result<NaiveDate, CveError> {
  NaiveDate::parse_from_str(s, "%Y-%m-%d").map_err(|e| decode_error(format!("date {s:?}: {e}")))
}

fn decode_error(msg: String) -> CveError {
  CveError::Decode(serde_json::Error::custom(msg))
}

/// NVD の Primary を CNA の Secondary より優先し、同じ種別内では v3.1、v4.0、v3.0 の順に選びます。
/// v3.1 を優先するのは、スコアの閾値が v3.1 の分布を前提にしているためです。
fn representative_cvss(metrics: &Metrics) -> Option<Cvss> {
  let by_version = [
    (CvssVersion::V3_1, &metrics.cvss_metric_v31),
    (CvssVersion::V4_0, &metrics.cvss_metric_v40),
    (CvssVersion::V3_0, &metrics.cvss_metric_v30),
  ];
  let pick = |primary: bool| {
    by_version.iter().find_map(|(version, list)| {
      list
        .iter()
        .find(|m| (m.kind == "Primary") == primary)
        .map(|m| to_cvss(*version, m))
    })
  };
  pick(true).or_else(|| pick(false))
}

fn to_cvss(version: CvssVersion, m: &CvssMetric) -> Cvss {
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
    .filter_map(|m| to_cvss(CvssVersion::V4_0, m).exploitation());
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

  let mut products: Vec<AffectedProduct> = Vec::new();
  for p in from_affected.chain(from_configurations) {
    if !products.contains(&p) {
      products.push(p);
    }
  }
  products
}

fn cwes(item: &CveItem) -> Vec<Cwe> {
  let mut cwes: Vec<Cwe> = Vec::new();
  for cwe in item
    .weaknesses
    .iter()
    .flat_map(|w| &w.description)
    .filter_map(|d| Cwe::parse(&d.value))
  {
    if !cwes.contains(&cwe) {
      cwes.push(cwe);
    }
  }
  cwes
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::infra::nvd::dto::CveResponse;

  fn fixture() -> Vec<Cve> {
    let json = include_str!("../../../tests/fixtures/nvd_cves.json");
    let resp: CveResponse = serde_json::from_str(json).unwrap();
    resp
      .vulnerabilities
      .into_iter()
      .map(|v| to_domain(v.cve).unwrap())
      .collect()
  }

  fn find<'a>(cves: &'a [Cve], id: &str) -> &'a Cve {
    cves.iter().find(|c| c.id.as_str() == id).unwrap()
  }

  #[test]
  fn maps_kev_entry() {
    let cves = fixture();
    let c = find(&cves, "CVE-2026-80325");
    let kev = c.kev.as_ref().unwrap();
    assert_eq!(
      kev.date_added,
      NaiveDate::from_ymd_opt(2026, 12, 4).unwrap()
    );
    assert_eq!(kev.due_date, NaiveDate::from_ymd_opt(2026, 12, 7));
    assert!(
      kev
        .vulnerability_name
        .as_deref()
        .unwrap()
        .contains("PingIDM")
    );
    assert_eq!(c.exploitation, Some(Exploitation::Active));
    assert_eq!(c.cwes, vec![Cwe::parse("CWE-732").unwrap()]);
    assert!(
      c.products
        .contains(&AffectedProduct::new("pingidentity", "pingidm"))
    );
  }

  #[test]
  fn prefers_nvd_primary_v31() {
    let cves = fixture();
    let cvss = find(&cves, "CVE-2026-80325").cvss.as_ref().unwrap();
    assert_eq!(cvss.version(), CvssVersion::V3_1);
    assert_eq!(cvss.source(), "nvd@nist.gov");
    assert_eq!(cvss.base_score(), 9.9);
  }

  #[test]
  fn falls_back_to_cna_v40() {
    let cves = fixture();
    let cvss = find(&cves, "CVE-2026-140445").cvss.as_ref().unwrap();
    assert_eq!(cvss.version(), CvssVersion::V4_0);
    assert_eq!(cvss.base_score(), 6.3);
  }

  #[test]
  fn maps_entries_without_metrics_and_rejected() {
    let cves = fixture();
    let no_metrics = find(&cves, "CVE-2026-13160");
    assert!(no_metrics.cvss.is_none());
    assert!(no_metrics.exploitation.is_none());
    assert!(find(&cves, "CVE-2027-1066").is_rejected());
  }

  #[test]
  fn maps_cna_affected_products() {
    let cves = fixture();
    let c = find(&cves, "CVE-2026-103566");
    assert_eq!(c.status, VulnStatus::AwaitingAnalysis);
    assert!(c.products.contains(&AffectedProduct::new(
      "Microsoft",
      "Windows 11 Version 24H2"
    )));
    assert_eq!(
      c.published,
      NaiveDateTime::parse_from_str("2026-12-08T18:18:37.600", "%Y-%m-%dT%H:%M:%S%.f")
        .unwrap()
        .and_utc()
    );
  }
}

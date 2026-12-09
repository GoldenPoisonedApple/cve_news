use std::fmt;

use super::AffectedProduct;

/// 利用者が多く、脆弱性が実害につながりやすい注目製品。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WatchedProduct {
  Chrome,
  Windows,
  LinuxKernel,
  OpenSsh,
  OpenSsl,
  Apache,
  Nginx,
  VMware,
  Cisco,
  Fortinet,
  Exchange,
  Ivanti,
  PaloAlto,
  Citrix,
  Juniper,
  SonicWall,
  Atlassian,
}

impl WatchedProduct {
  pub const ALL: [WatchedProduct; 17] = [
    Self::Chrome,
    Self::Windows,
    Self::LinuxKernel,
    Self::OpenSsh,
    Self::OpenSsl,
    Self::Apache,
    Self::Nginx,
    Self::VMware,
    Self::Cisco,
    Self::Fortinet,
    Self::Exchange,
    Self::Ivanti,
    Self::PaloAlto,
    Self::Citrix,
    Self::Juniper,
    Self::SonicWall,
    Self::Atlassian,
  ];

  pub fn name(&self) -> &'static str {
    match self {
      Self::Chrome => "Chrome",
      Self::Windows => "Windows",
      Self::LinuxKernel => "Linux Kernel",
      Self::OpenSsh => "OpenSSH",
      Self::OpenSsl => "OpenSSL",
      Self::Apache => "Apache",
      Self::Nginx => "Nginx",
      Self::VMware => "VMware",
      Self::Cisco => "Cisco",
      Self::Fortinet => "Fortinet",
      Self::Exchange => "Microsoft Exchange",
      Self::Ivanti => "Ivanti",
      Self::PaloAlto => "Palo Alto Networks",
      Self::Citrix => "Citrix",
      Self::Juniper => "Juniper",
      Self::SonicWall => "SonicWall",
      Self::Atlassian => "Atlassian",
    }
  }

  /// 構造化された製品情報（affected / CPE）に一致するか。
  pub fn matches(&self, product: &AffectedProduct) -> bool {
    let vendor = product.vendor().to_lowercase();
    let name = product.product().to_lowercase();
    let vendor_is = |candidates: &[&str]| candidates.iter().any(|c| vendor == *c);
    match self {
      Self::Chrome => vendor_is(&["google"]) && name.contains("chrome"),
      // 「.NET installed on Windows」のような製品を除外するため前方一致にします。
      Self::Windows => vendor_is(&["microsoft"]) && name.starts_with("windows"),
      Self::LinuxKernel => vendor_is(&["linux"]) && (name == "linux" || name == "linux kernel"),
      Self::OpenSsh => name.contains("openssh"),
      Self::OpenSsl => vendor_is(&["openssl"]) || name == "openssl",
      Self::Apache => {
        vendor_is(&["apache", "apache software foundation"])
          && ["http server", "httpd", "tomcat", "struts", "activemq"]
            .iter()
            .any(|p| name.contains(p))
      }
      Self::Nginx => name.contains("nginx"),
      Self::VMware => vendor_is(&["vmware"]) || name.contains("vmware"),
      Self::Cisco => vendor_is(&["cisco"]),
      Self::Fortinet => vendor_is(&["fortinet"]),
      Self::Exchange => vendor_is(&["microsoft"]) && name.contains("exchange server"),
      Self::Ivanti => vendor_is(&["ivanti"]),
      Self::PaloAlto => vendor_is(&["palo alto networks", "paloaltonetworks"]),
      Self::Citrix => vendor_is(&["citrix"]) || name.contains("netscaler"),
      Self::Juniper => vendor_is(&["juniper", "juniper networks"]),
      Self::SonicWall => vendor_is(&["sonicwall"]),
      Self::Atlassian => vendor_is(&["atlassian"]),
    }
  }

  /// 構造化データが無い場合の、説明文に対する単語境界付きキーワード一致。
  pub fn mentioned_in(&self, description: &str) -> bool {
    let text = description.to_lowercase();
    self
      .keywords()
      .iter()
      .any(|keyword| contains_word(&text, keyword))
  }

  // 単独では誤検出が多い語（「Linux」「Windows」「Apache」など）は含めません。
  fn keywords(&self) -> &'static [&'static str] {
    match self {
      Self::Chrome => &["google chrome"],
      Self::Windows => &["microsoft windows"],
      Self::LinuxKernel => &["linux kernel"],
      Self::OpenSsh => &["openssh"],
      Self::OpenSsl => &["openssl"],
      Self::Apache => &[
        "apache http server",
        "apache tomcat",
        "apache struts",
        "apache activemq",
      ],
      Self::Nginx => &["nginx"],
      Self::VMware => &["vmware"],
      Self::Cisco => &["cisco"],
      Self::Fortinet => &["fortinet", "fortios", "fortigate"],
      Self::Exchange => &["exchange server"],
      Self::Ivanti => &["ivanti"],
      Self::PaloAlto => &["palo alto networks", "pan-os"],
      Self::Citrix => &["citrix", "netscaler"],
      Self::Juniper => &["juniper networks", "junos"],
      Self::SonicWall => &["sonicwall"],
      Self::Atlassian => &["atlassian", "confluence"],
    }
  }
}

impl fmt::Display for WatchedProduct {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.name())
  }
}

/// `text` 中に `word` が単語として現れるか。`text` と `word` は小文字であること。
fn contains_word(text: &str, word: &str) -> bool {
  let is_word_char = |c: char| c.is_alphanumeric() || c == '_';
  text.match_indices(word).any(|(start, _)| {
    let before = text[..start].chars().next_back();
    let after = text[start + word.len()..].chars().next();
    !before.is_some_and(is_word_char) && !after.is_some_and(is_word_char)
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn matches_cna_affected_data() {
    let win = AffectedProduct::new(
      "Microsoft",
      "Windows Server 2025 (Server Core installation)",
    );
    assert!(WatchedProduct::Windows.matches(&win));

    let dotnet = AffectedProduct::new("Microsoft", ".NET 10.0 installed on Windows");
    assert!(!WatchedProduct::Windows.matches(&dotnet));

    let rhel = AffectedProduct::new("Red Hat", "Red Hat Enterprise Linux 9");
    assert!(!WatchedProduct::LinuxKernel.matches(&rhel));
  }

  #[test]
  fn matches_cpe() {
    let cases = [
      (
        "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
        WatchedProduct::LinuxKernel,
      ),
      (
        "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
        WatchedProduct::OpenSsh,
      ),
      (
        "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
        WatchedProduct::Apache,
      ),
      (
        "cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*",
        WatchedProduct::PaloAlto,
      ),
      ("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", WatchedProduct::Nginx),
    ];
    for (cpe, expected) in cases {
      let product = AffectedProduct::from_cpe(cpe).unwrap();
      assert!(expected.matches(&product), "{cpe}");
    }

    let other_apache =
      AffectedProduct::from_cpe("cpe:2.3:a:apache:airflow:*:*:*:*:*:*:*:*").unwrap();
    assert!(!WatchedProduct::Apache.matches(&other_apache));
  }

  #[test]
  fn description_match_requires_word_boundary() {
    assert!(WatchedProduct::OpenSsl.mentioned_in("A flaw in OpenSSL 3.0 allows ..."));
    assert!(!WatchedProduct::OpenSsl.mentioned_in("The libopenssl-compat wrapper ..."));
    assert!(WatchedProduct::LinuxKernel.mentioned_in("In the Linux kernel, the following ..."));
    assert!(!WatchedProduct::LinuxKernel.mentioned_in("Red Hat Enterprise Linux 9 ..."));
  }
}

use std::fmt;

use super::AffectedProduct;

/// 利用者が多く、脆弱性が実害につながりやすい注目製品。
///
/// 言語は処理系・標準ツールチェーンのみを対象とし、その言語で書かれたライブラリ
/// （PyPI / npm / crates.io / Packagist のパッケージや PHP 製アプリ）は含めません。
/// これらは件数が桁違いに多く、対象にすると加点の意味が失われるためです。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WatchedProduct {
  // OS / 基盤
  Chrome,
  Windows,
  LinuxKernel,
  Glibc,
  Sudo,
  Systemd,
  Apt,
  // ネットワーク / 暗号
  OpenSsh,
  OpenSsl,
  Curl,
  // Web サーバー
  Apache,
  Nginx,
  // 仮想化 / コンテナ
  Docker,
  Runc,
  Containerd,
  Proxmox,
  // 開発ツール / 言語処理系
  Git,
  Rust,
  Python,
  Php,
  NodeJs,
  Java,
  Go,
  // データベース
  PostgreSql,
  MySql,
  Redis,
}

impl WatchedProduct {
  pub const ALL: [WatchedProduct; 26] = [
    Self::Chrome,
    Self::Windows,
    Self::LinuxKernel,
    Self::Glibc,
    Self::Sudo,
    Self::Systemd,
    Self::Apt,
    Self::OpenSsh,
    Self::OpenSsl,
    Self::Curl,
    Self::Apache,
    Self::Nginx,
    Self::Docker,
    Self::Runc,
    Self::Containerd,
    Self::Proxmox,
    Self::Git,
    Self::Rust,
    Self::Python,
    Self::Php,
    Self::NodeJs,
    Self::Java,
    Self::Go,
    Self::PostgreSql,
    Self::MySql,
    Self::Redis,
  ];

  pub fn name(&self) -> &'static str {
    match self {
      Self::Chrome => "Chrome",
      Self::Windows => "Windows",
      Self::LinuxKernel => "Linux Kernel",
      Self::Glibc => "glibc",
      Self::Sudo => "sudo",
      Self::Systemd => "systemd",
      Self::Apt => "APT",
      Self::OpenSsh => "OpenSSH",
      Self::OpenSsl => "OpenSSL",
      Self::Curl => "curl",
      Self::Apache => "Apache",
      Self::Nginx => "Nginx",
      Self::Docker => "Docker",
      Self::Runc => "runc",
      Self::Containerd => "containerd",
      Self::Proxmox => "Proxmox",
      Self::Git => "Git",
      Self::Rust => "Rust",
      Self::Python => "Python",
      Self::Php => "PHP",
      Self::NodeJs => "Node.js",
      Self::Java => "Java (OpenJDK)",
      Self::Go => "Go",
      Self::PostgreSql => "PostgreSQL",
      Self::MySql => "MySQL",
      Self::Redis => "Redis",
    }
  }

  /// 構造化された製品情報（affected / CPE）に一致するか。
  pub fn matches(&self, product: &AffectedProduct) -> bool {
    let vendor = product.vendor().to_lowercase();
    let name = product.product().to_lowercase();
    let vendor_is = |candidates: &[&str]| candidates.iter().any(|c| vendor == *c);
    let name_is = |candidates: &[&str]| candidates.iter().any(|c| name == *c);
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
      Self::Glibc => vendor_is(&["gnu", "the gnu c library"]) && name_is(&["glibc"]),
      Self::Sudo => {
        vendor_is(&["sudo project", "sudo-project", "todd miller"]) && name_is(&["sudo"])
      }
      // CNA ごとに vendor 表記が揺れるうえ、同名の別製品が無いため product のみで判定します。
      Self::Systemd => name_is(&["systemd"]),
      // Docker Sandboxes / Buildx / MCP Gateway などの周辺製品は含めません。
      Self::Docker => {
        vendor_is(&["docker", "mobyproject", "moby project"])
          && name_is(&[
            "docker",
            "engine",
            "docker engine",
            "desktop",
            "docker desktop",
            "moby",
          ])
      }
      Self::Runc => name_is(&["runc"]),
      // overlaybd / runwasi など containerd 組織の別製品は完全一致で除外します。
      Self::Containerd => name_is(&["containerd"]),
      Self::Proxmox => vendor_is(&["proxmox", "proxmox server solutions gmbh"]),
      // GitLab / Gitea / GitPython / libgit2 などは別製品として扱います。
      Self::Git => vendor_is(&["git-scm", "git", "git project"]) && name_is(&["git"]),
      // PHP の curl 拡張など、名前だけが同じ別製品を除外するため vendor も確認します。
      Self::Curl => {
        vendor_is(&["curl", "haxx", "daniel stenberg"]) && name_is(&["curl", "libcurl"])
      }
      // apt-cacher / apt-setup などの別製品は完全一致で除外します。
      Self::Apt => {
        vendor_is(&["debian", "ubuntu", "canonical"]) && name_is(&["apt", "advanced package tool"])
      }
      Self::Rust => vendor_is(&["rust-lang"]) && name_is(&["rust", "cargo", "rustup"]),
      Self::Python => {
        vendor_is(&["python", "python software foundation"]) && name_is(&["python", "cpython"])
      }
      Self::Php => vendor_is(&["php", "php group"]) && name_is(&["php"]),
      Self::NodeJs => {
        vendor_is(&["nodejs", "node.js", "joyent", "openjs foundation"])
          && name_is(&["node.js", "nodejs", "node"])
      }
      Self::Java => {
        vendor_is(&["oracle", "oracle corporation", "openjdk"])
          && (name_is(&["openjdk", "jdk", "jre"]) || name.contains("java se"))
      }
      // Go の CNA は vendor に「Go standard library」「Go toolchain」、product にパッケージパスを記載します。
      // golang.org/x/* は準標準のため含めません。
      Self::Go => {
        (vendor_is(&["golang"]) && name_is(&["go"]))
          || vendor_is(&["go standard library", "go toolchain"])
      }
      // PostgreSQL の CNA は vendor を「n/a」と記載します。
      Self::PostgreSql => {
        vendor_is(&["postgresql", "postgresql global development group", "n/a"])
          && name_is(&["postgresql"])
      }
      // Connectors / Router / Cluster は含めず、サーバー本体に限ります。
      Self::MySql => {
        vendor_is(&["oracle", "oracle corporation", "mysql"]) && name_is(&["mysql", "mysql server"])
      }
      Self::Redis => vendor_is(&["redis", "redislabs"]) && name_is(&["redis"]),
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
  // 言語名（「Python」「PHP」「Node.js」「Rust」）や「curl」「apt」も、ライブラリや
  // 再現手順の説明に頻出するため単独では使わず、処理系を指す表現に限ります。
  // 同様に「sudo」「systemd」「git」「docker」「postgresql」「redis」も他製品の説明に頻出するため、
  // 各プロジェクトの公式アドバイザリの定型文に限ります。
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
      Self::Glibc => &["glibc", "gnu c library"],
      Self::Sudo => &["sudo before", "sudoedit"],
      Self::Systemd => &["in systemd", "systemd before"],
      Self::Curl => &["libcurl"],
      Self::Apt => &["advanced package tool"],
      Self::Docker => &["docker engine", "docker desktop", "moby"],
      Self::Runc => &["runc"],
      Self::Containerd => &["containerd"],
      Self::Proxmox => &["proxmox"],
      Self::Git => &["git is a revision control system"],
      Self::Rust => &["rust standard library", "rust compiler", "rustc"],
      Self::Python => &["cpython"],
      Self::Php => &["php interpreter", "in php versions"],
      Self::NodeJs => &["node.js runtime", "in node.js versions"],
      Self::Java => &["openjdk", "java se"],
      Self::Go => &["go standard library", "go toolchain"],
      Self::PostgreSql => &["versions before postgresql"],
      Self::MySql => &["mysql server"],
      Self::Redis => &["redis is an open source"],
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

    let cpython = AffectedProduct::new("Python Software Foundation", "CPython");
    assert!(WatchedProduct::Python.matches(&cpython));

    let apt = AffectedProduct::new("Debian", "APT");
    assert!(WatchedProduct::Apt.matches(&apt));
  }

  #[test]
  fn matches_cna_affected_data_of_infrastructure_products() {
    // NVD の実データで観測された CNA の表記。
    let cases = [
      ("The GNU C Library", "glibc", WatchedProduct::Glibc),
      ("sudo-project", "sudo", WatchedProduct::Sudo),
      ("Docker", "Docker Engine", WatchedProduct::Docker),
      ("Docker", "Docker Desktop", WatchedProduct::Docker),
      ("containerd", "containerd", WatchedProduct::Containerd),
      (
        "Proxmox Server Solutions GmbH",
        "Proxmox Virtual Environment (VE)",
        WatchedProduct::Proxmox,
      ),
      ("Go toolchain", "cmd/go", WatchedProduct::Go),
      ("Go standard library", "net/http", WatchedProduct::Go),
      ("n/a", "PostgreSQL", WatchedProduct::PostgreSql),
      ("Oracle Corporation", "MySQL Server", WatchedProduct::MySql),
      (
        "Oracle Corporation",
        "Java SE JDK and JRE",
        WatchedProduct::Java,
      ),
      ("Redis", "Redis", WatchedProduct::Redis),
    ];
    for (vendor, product, expected) in cases {
      let p = AffectedProduct::new(vendor, product);
      assert!(expected.matches(&p), "{vendor} / {product}");
    }
  }

  #[test]
  fn does_not_match_neighbouring_products() {
    let cases = [
      ("Docker", "Docker Sandboxes", WatchedProduct::Docker),
      ("Docker", "Docker Buildx", WatchedProduct::Docker),
      ("containerd", "overlaybd", WatchedProduct::Containerd),
      ("GitLab", "GitLab", WatchedProduct::Git),
      ("Gitea", "Gitea", WatchedProduct::Git),
      ("gitpython-developers", "GitPython", WatchedProduct::Git),
      (
        "golang.org/x/image",
        "golang.org/x/image/vp8l",
        WatchedProduct::Go,
      ),
      (
        "DALIBO",
        "PostgreSQL Anonymizer",
        WatchedProduct::PostgreSql,
      ),
      (
        "Oracle Corporation",
        "MySQL Connectors",
        WatchedProduct::MySql,
      ),
      ("Oracle Corporation", "MySQL Cluster", WatchedProduct::MySql),
      ("NodeRedis", "redis-parser", WatchedProduct::Redis),
    ];
    for (vendor, product, watched) in cases {
      let p = AffectedProduct::new(vendor, product);
      assert!(!watched.matches(&p), "{vendor} / {product}");
    }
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
      ("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", WatchedProduct::Nginx),
      (
        "cpe:2.3:a:haxx:libcurl:*:*:*:*:*:*:*:*",
        WatchedProduct::Curl,
      ),
      (
        "cpe:2.3:a:daniel_stenberg:curl:*:*:*:*:*:*:*:*",
        WatchedProduct::Curl,
      ),
      (
        "cpe:2.3:a:debian:advanced_package_tool:*:*:*:*:*:*:*:*",
        WatchedProduct::Apt,
      ),
      (
        "cpe:2.3:a:rust-lang:rust:*:*:*:*:*:*:*:*",
        WatchedProduct::Rust,
      ),
      (
        "cpe:2.3:a:python:python:*:*:*:*:*:*:*:*",
        WatchedProduct::Python,
      ),
      ("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", WatchedProduct::Php),
      (
        "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*",
        WatchedProduct::NodeJs,
      ),
      ("cpe:2.3:a:gnu:glibc:*:*:*:*:*:*:*:*", WatchedProduct::Glibc),
      (
        "cpe:2.3:a:sudo_project:sudo:*:*:*:*:*:*:*:*",
        WatchedProduct::Sudo,
      ),
      (
        "cpe:2.3:a:systemd_project:systemd:*:*:*:*:*:*:*:*",
        WatchedProduct::Systemd,
      ),
      (
        "cpe:2.3:a:mobyproject:moby:*:*:*:*:*:*:*:*",
        WatchedProduct::Docker,
      ),
      (
        "cpe:2.3:a:linuxfoundation:runc:*:*:*:*:*:*:*:*",
        WatchedProduct::Runc,
      ),
      (
        "cpe:2.3:a:linuxfoundation:containerd:*:*:*:*:*:*:*:*",
        WatchedProduct::Containerd,
      ),
      (
        "cpe:2.3:a:proxmox:virtual_environment:*:*:*:*:*:*:*:*",
        WatchedProduct::Proxmox,
      ),
      ("cpe:2.3:a:git-scm:git:*:*:*:*:*:*:*:*", WatchedProduct::Git),
      (
        "cpe:2.3:a:oracle:openjdk:*:*:*:*:*:*:*:*",
        WatchedProduct::Java,
      ),
      ("cpe:2.3:a:golang:go:*:*:*:*:*:*:*:*", WatchedProduct::Go),
      (
        "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*",
        WatchedProduct::PostgreSql,
      ),
      (
        "cpe:2.3:a:oracle:mysql_server:*:*:*:*:*:*:*:*",
        WatchedProduct::MySql,
      ),
      (
        "cpe:2.3:a:redis:redis:*:*:*:*:*:*:*:*",
        WatchedProduct::Redis,
      ),
    ];
    for (cpe, expected) in cases {
      let product = AffectedProduct::from_cpe(cpe).unwrap();
      assert!(expected.matches(&product), "{cpe}");
    }
  }

  #[test]
  fn does_not_match_ecosystem_packages_or_similar_names() {
    let cases = [
      (
        "cpe:2.3:a:apache:airflow:*:*:*:*:*:*:*:*",
        WatchedProduct::Apache,
      ),
      // PHP 製アプリ・npm パッケージ・PyPI パッケージ・同名の別製品
      (
        "cpe:2.3:a:phpmyadmin:phpmyadmin:*:*:*:*:*:*:*:*",
        WatchedProduct::Php,
      ),
      (
        "cpe:2.3:a:nodeca:js-yaml:*:*:*:*:*:node.js:*:*",
        WatchedProduct::NodeJs,
      ),
      (
        "cpe:2.3:a:pypa:pip:*:*:*:*:*:python:*:*",
        WatchedProduct::Python,
      ),
      (
        "cpe:2.3:a:debian:apt-cacher:*:*:*:*:*:*:*:*",
        WatchedProduct::Apt,
      ),
      (
        "cpe:2.3:a:webbrowser_project:webbrowser:*:*:*:*:*:rust:*:*",
        WatchedProduct::Rust,
      ),
    ];
    for (cpe, watched) in cases {
      let product = AffectedProduct::from_cpe(cpe).unwrap();
      assert!(!watched.matches(&product), "{cpe}");
    }
  }

  #[test]
  fn description_match_requires_word_boundary() {
    assert!(WatchedProduct::OpenSsl.mentioned_in("A flaw in OpenSSL 3.0 allows ..."));
    assert!(!WatchedProduct::OpenSsl.mentioned_in("The libopenssl-compat wrapper ..."));
    assert!(WatchedProduct::LinuxKernel.mentioned_in("In the Linux kernel, the following ..."));
    assert!(!WatchedProduct::LinuxKernel.mentioned_in("Red Hat Enterprise Linux 9 ..."));
  }

  #[test]
  fn description_match_ignores_language_used_by_libraries() {
    assert!(!WatchedProduct::Python.mentioned_in("A Python library for parsing YAML ..."));
    assert!(!WatchedProduct::Php.mentioned_in("SourceCodester Online Shop 1.0 in PHP ..."));
    assert!(!WatchedProduct::NodeJs.mentioned_in("express is a web framework for Node.js ..."));
    assert!(!WatchedProduct::Curl.mentioned_in("Send a request with curl to /api ..."));
    assert!(WatchedProduct::Python.mentioned_in("A flaw in CPython's tarfile module ..."));
    assert!(WatchedProduct::Php.mentioned_in("In PHP versions 8.1.* before 8.1.29 ..."));
  }

  #[test]
  fn description_match_ignores_incidental_mentions_of_tools() {
    assert!(!WatchedProduct::Sudo.mentioned_in("The installer requires sudo privileges ..."));
    assert!(
      !WatchedProduct::Systemd.mentioned_in("The foo systemd unit file is world-writable ...")
    );
    assert!(!WatchedProduct::Git.mentioned_in("Clone the repository with git and run ..."));
    assert!(!WatchedProduct::Docker.mentioned_in("Acme Docker image ships a default password ..."));
    assert!(
      !WatchedProduct::Redis.mentioned_in("SQL injection in the Redis cache adapter of X ...")
    );
    assert!(
      WatchedProduct::Git.mentioned_in("Git is a revision control system. Prior to 2.43.7 ...")
    );
    assert!(WatchedProduct::Sudo.mentioned_in("Sudo before 1.9.5p2 has a heap-based overflow ..."));
  }
}

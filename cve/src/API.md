# cve クレート API リファレンス

NVD API 2.0 から直近24時間の CVE を取得し、重要度の高い順に返すライブラリの利用者向けリファレンス。内部設計は [DESIGN.md](DESIGN.md) を参照。

---

## 目次

1. [クイックスタート](#1-クイックスタート)
2. [エントリポイント](#2-エントリポイント)
3. [結果: ImportantCves](#3-結果-importantcves)
4. [1件の結果: ScoredCve](#4-1件の結果-scoredcve)
5. [CVE 本体: Cve](#5-cve-本体-cve)
6. [CVE を構成する型](#6-cve-を構成する型)
7. [スコア関連の型](#7-スコア関連の型)
8. [エラー](#8-エラー)
9. [高度な利用](#9-高度な利用)
10. [トレイト実装の一覧](#10-トレイト実装の一覧)

型の関係:

```mermaid
flowchart TD
  fetch["fetch_important_cves(now, n)"] --> result["ImportantCves"]
  result -->|"items()"| scored["ScoredCve (重要度順)"]
  result -->|"skipped()"| skipped["SkippedRecord (除外レコード)"]
  scored -->|"score()"| score["ImportanceScore"]
  scored -->|"reasons()"| reason["ScoreReason (加点内訳)"]
  scored -->|"cve()"| cve["Cve"]
  cve -->|"id()"| id["CveId"]
  cve -->|"status()"| status["VulnStatus"]
  cve -->|"cvss()"| cvss["Cvss"]
  cve -->|"kev()"| kev["KevInfo"]
  cve -->|"exploitation()"| ex["Exploitation"]
  cve -->|"products()"| prod["AffectedProduct"]
  cve -->|"cwes()"| cwe["Cwe"]
  reason -->|"WatchedProduct(..)"| watched["WatchedProduct"]
```

---

## 1. クイックスタート

### 依存関係

ワークスペース内のクレートから利用する場合:

```toml
[dependencies]
cve = { path = "cve" }
time = "0.3"
```

### 最小例

```rust
use time::UtcDateTime;

fn main() -> Result<(), cve::CveError> {
  let result = cve::fetch_important_cves(UtcDateTime::now(), 10)?;

  for scored in result.items() {
    let cve = scored.cve();
    println!("[{}] {} {}", scored.score(), cve.id(), scored.nvd_url());
    for reason in scored.reasons() {
      println!("  - {reason}"); // 例: "リモートコード実行 +30"
    }
  }

  for skipped in result.skipped() {
    eprintln!("skipped {:?}: {}", skipped.id(), skipped.reason());
  }
  Ok(())
}
```

### 通知文を組み立てる例

```rust
fn format(scored: &cve::ScoredCve) -> String {
  let cve = scored.cve();
  let mut lines = vec![format!("{} (score {})", cve.id(), scored.score())];

  if let Some(cvss) = cve.cvss() {
    lines.push(format!(
      "CVSS {} {:.1} {} ({})",
      cvss.version().as_str(),
      cvss.base_score(),
      cvss.severity(),
      cvss.vector()
    ));
  }
  if let Some(kev) = cve.kev() {
    lines.push(format!("KEV 追加日 {} / 対応期限 {:?}", kev.date_added(), kev.due_date()));
  }
  let products: Vec<String> = cve
    .products()
    .iter()
    .map(|p| format!("{} {}", p.vendor(), p.product()))
    .collect();
  lines.push(format!("製品: {}", products.join(", ")));
  lines.push(format!("理由: {}", scored.reasons().iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")));
  lines.push(cve.description().to_string());
  lines.push(scored.nvd_url());
  lines.join("\n")
}
```

### 利用上の注意

| 項目 | 内容 |
| --- | --- |
| 同期 API | 内部で `reqwest::blocking` を使う。tokio などの非同期ランタイムの中から呼ぶ場合は `tokio::task::spawn_blocking` で包むこと（直接呼ぶとランタイムが panic する） |
| 所要時間 | 約12秒。NVD API をキーなしで呼ぶため、リクエスト間に6秒の待機が入る |
| 呼び出し頻度 | 1日1回を想定。短い間隔で繰り返すと NVD のレート制限に掛かる |
| 説明文の言語 | 英語のみ（NVD が英語で提供するため） |
| 時刻 | すべて UTC（`time::UtcDateTime`）。日付のみの値は `time::Date` |

---

## 2. エントリポイント

### `fetch_important_cves`

```rust
pub fn fetch_important_cves(now: UtcDateTime, n: usize) -> Result<ImportantCves, CveError>
```

| 引数 | 型 | 説明 |
| --- | --- | --- |
| `now` | `time::UtcDateTime` | 基準時刻。`now - 24時間` から `now` までが対象期間 |
| `n` | `usize` | 返す最大件数。1以上であること（0 は `CveError::InvalidArgument`） |

対象となる CVE:

- 期間内に NVD で公開された CVE
- 期間内に CISA KEV へ追加された CVE（公開日は問わない）

この2つの和集合から、`Rejected`（取り下げ済み）を除いたものを評価する。候補が `n` 件未満の場合は、ある分だけ返す。

並び順:

1. 合計スコアの降順
2. 代表 CVSS の基本値の降順（CVSS が無いものは最後）
3. `Cve::latest_event_at()` の降順
4. CVE ID の昇順

---

## 3. 結果: `ImportantCves`

`fetch_important_cves` の戻り値。

| メソッド | 戻り値 | 説明 |
| --- | --- | --- |
| `items()` | `&[ScoredCve]` | 重要度の高い順に最大 `n` 件 |
| `skipped()` | `&[SkippedRecord]` | NVD から取得できたが、形式の不備で評価対象から外したレコード。通常は空 |
| `into_items(self)` | `Vec<ScoredCve>` | 所有権ごと `items` を取り出す |

### `SkippedRecord`

| メソッド | 戻り値 | 説明 |
| --- | --- | --- |
| `id()` | `Option<&str>` | 判明している場合の CVE ID（ID 自体が不正な場合があるため文字列のまま） |
| `reason()` | `&str` | 除外理由（例: `invalid published "broken": ...`） |
| `new(id, reason)` | `SkippedRecord` | 生成（テストや独自の `CveSource` 実装向け） |

すべてのレコードが変換に失敗した場合は、`skipped` で返さずに `CveError::SchemaMismatch` になる。

---

## 4. 1件の結果: `ScoredCve`

| メソッド | 戻り値 | 説明 |
| --- | --- | --- |
| `cve()` | `&Cve` | CVE 本体（[5章](#5-cve-本体-cve)） |
| `score()` | `ImportanceScore` | 合計スコア。`reasons()` の点数の合計と必ず一致する |
| `reasons()` | `&[ScoreReason]` | 加点理由の内訳（[7章](#7-スコア関連の型)）。並び順は下表の判定順 |
| `nvd_url()` | `String` | `https://nvd.nist.gov/vuln/detail/<CVE ID>` |
| `into_cve(self)` | `Cve` | 所有権ごと `Cve` を取り出す |

`ScoredCve` は `ScoringPolicy::score` からのみ生成され、利用者が直接組み立てることはできない。

---

## 5. CVE 本体: `Cve`

### 参照用メソッド

| メソッド | 戻り値 | 説明 | 値が無い場合 |
| --- | --- | --- | --- |
| `id()` | `&CveId` | CVE ID | 常にある |
| `published()` | `UtcDateTime` | NVD での公開日時 | 常にある |
| `status()` | `&VulnStatus` | NVD での分析状況 | 常にある |
| `description()` | `&str` | 英語の説明文 | 空文字列 |
| `cvss()` | `Option<&Cvss>` | スコアリングに使った代表 CVSS（1つ） | 評価が1件も無い場合（実測で全体の約4%） |
| `cvss_of(CvssVersion)` | `Option<&Cvss>` | 指定バージョンの CVSS（代表 CVSS とは独立） | そのバージョンの評価が無い |
| `kev()` | `Option<&KevInfo>` | CISA KEV への掲載情報 | KEV に未掲載 |
| `exploitation()` | `Option<Exploitation>` | 悪用状況 | 判断材料が無い |
| `products()` | `&[AffectedProduct]` | 影響を受ける製品（重複なし） | 空 |
| `cwes()` | `&[Cwe]` | 弱点の種類（重複なし） | 空 |

### 判定・導出メソッド

| メソッド | 戻り値 | 説明 |
| --- | --- | --- |
| `is_in_kev()` | `bool` | `kev().is_some()` と同じ |
| `is_rejected()` | `bool` | `status()` が `Rejected` か。結果に含まれる CVE では常に `false` |
| `nvd_url()` | `String` | NVD の詳細ページの URL |
| `latest_event_at()` | `UtcDateTime` | 公開日時と KEV 追加日（00:00 UTC とみなす）の遅い方 |

### 代表 CVSS の選び方

NVD 自身の評価（Primary）を CNA の評価（Secondary）より優先し、同じ種別の中では v3.1、v4.0、v3.0 の順に選ぶ。不正な評価（基本値が範囲外など）は候補から外す。そのため、`cvss().source()` が `nvd@nist.gov` とは限らない。

### バージョン別 CVSS の選び方

`cvss_of` はバージョンごとに1件を返す。同じバージョンの中では Primary を Secondary より優先し、不正な評価は候補から外す。v3.1 と v4.0 のベクター文字列を両方使う場合はこちらを用いる。

```rust
use cve::CvssVersion;

let v31 = cve.cvss_of(CvssVersion::V3_1).map(|c| c.vector());
let v40 = cve.cvss_of(CvssVersion::V4_0).map(|c| c.vector());
```

### 生成・統合メソッド

通常の利用では不要。テストや独自の `CveSource` 実装で使う。

| メソッド | 説明 |
| --- | --- |
| `Cve::new(id, published, status, description)` | 必須項目で生成する。任意項目は空 |
| `with_cvss(Option<Cvss>)` | 代表 CVSS を設定する |
| `with_cvss_by_version(impl IntoIterator<Item = Cvss>)` | バージョン別 CVSS を設定する（同じバージョンは先に現れたものを採用） |
| `with_kev(Option<KevInfo>)` | KEV 情報を設定する |
| `with_exploitation(Option<Exploitation>)` | 悪用状況を設定する |
| `with_products(impl IntoIterator<Item = AffectedProduct>)` | 製品を設定する（重複は除去される） |
| `with_cwes(impl IntoIterator<Item = Cwe>)` | CWE を設定する（重複は除去される） |
| `merge(self, other: Cve) -> Cve` | 同一 CVE の2レコードを統合する。`other` を基準にし、KEV 情報はどちらか一方にあれば保持する |

---

## 6. CVE を構成する型

### `CveId`

| メソッド | 戻り値 | 説明 |
| --- | --- | --- |
| `as_str()` | `&str` | `CVE-2026-12345` 形式の文字列 |
| `nvd_url()` | `String` | NVD の詳細ページの URL |
| `parse(&str)` | `Result<CveId, DomainError>` | `CVE-<4桁の年>-<4桁以上の連番>` のみ受け付ける |

`Display` を実装しているので、`format!("{}", id)` で ID 文字列になる。`Ord` を実装しており、文字列順で比較される。

### `VulnStatus`

NVD での分析状況。

| バリアント | NVD 上の表記 | 意味 |
| --- | --- | --- |
| `Received` | `Received` | NVD が受領した直後 |
| `AwaitingAnalysis` | `Awaiting Analysis` | 分析待ち |
| `UndergoingAnalysis` | `Undergoing Analysis` | 分析中 |
| `Analyzed` | `Analyzed` | 分析完了（NVD の CPE や CVSS が付与済み） |
| `Modified` | `Modified` | 分析後に更新された |
| `Deferred` | `Deferred` | NVD が分析を見送った（CNA の情報のみ） |
| `Rejected` | `Rejected` | 取り下げ済み（結果には含まれない） |
| `Other(String)` | 上記以外 | 将来追加される状態など |

`VulnStatus::parse(&str)` で NVD 上の表記から変換できる。

### `Cvss`

| メソッド | 戻り値 | 説明 |
| --- | --- | --- |
| `version()` | `CvssVersion` | CVSS のバージョン |
| `base_score()` | `f32` | 基本値（0.0〜10.0） |
| `severity()` | `&str` | 深刻度（`CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `NONE`）。NVD が返さない場合は空文字列 |
| `vector()` | `&str` | ベクター文字列（例: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`） |
| `source()` | `&str` | 評価した組織（`nvd@nist.gov` または CNA のメールアドレスや UUID） |
| `attack_vector()` | `Option<AttackVector>` | ベクターの `AV` |
| `privileges_required()` | `Option<PrivilegesRequired>` | ベクターの `PR` |
| `user_interaction()` | `Option<UserInteraction>` | ベクターの `UI` |
| `exploitation()` | `Option<Exploitation>` | ベクターの `E`（v4.0 のみ。v3.x や `E:X` は `None`） |
| `new(version, base_score, severity, vector, source)` | `Result<Cvss, DomainError>` | 生成。基本値が範囲外、またはベクターが `CVSS:<version>/` で始まらない場合はエラー |

#### `CvssVersion`

| バリアント | `as_str()` |
| --- | --- |
| `V3_0` | `"3.0"` |
| `V3_1` | `"3.1"` |
| `V4_0` | `"4.0"` |

#### `AttackVector`（攻撃元の区分）

| バリアント | ベクター | 意味 |
| --- | --- | --- |
| `Network` | `AV:N` | ネットワーク経由 |
| `Adjacent` | `AV:A` | 隣接ネットワーク |
| `Local` | `AV:L` | ローカル |
| `Physical` | `AV:P` | 物理アクセス |

#### `PrivilegesRequired`（必要な権限）

| バリアント | ベクター | 意味 |
| --- | --- | --- |
| `None` | `PR:N` | 認証不要 |
| `Low` | `PR:L` | 一般ユーザー権限 |
| `High` | `PR:H` | 管理者権限 |

#### `UserInteraction`（ユーザー操作）

| バリアント | ベクター | 意味 |
| --- | --- | --- |
| `None` | `UI:N` | 操作不要 |
| `Required` | `UI:R`（v3）、`UI:P` / `UI:A`（v4） | 操作が必要 |

### `Exploitation`（悪用状況）

CVE のすべての CVSS v4 評価の `E` と、CISA SSVC の `exploitation` のうち、最も深刻な値を採る。

| バリアント | CVSS v4 | CISA SSVC | 意味 |
| --- | --- | --- | --- |
| `Active` | `E:A` | `active` | 実際の攻撃が確認されている |
| `ProofOfConcept` | `E:P` | `poc` | PoC（攻撃コード）が公開されている |
| `None` | `E:U` | `none` | 悪用は確認されていない |

`Cve::exploitation()` が `Some(Exploitation::None)` の場合は、「悪用なし」と明示的に評価されたことを表す。`None`（`Option` の `None`）の場合は、判断材料が無いことを表す。順序は `None < ProofOfConcept < Active`（`Ord` 実装）。

### `KevInfo`（CISA KEV への掲載情報）

| メソッド | 戻り値 | 説明 |
| --- | --- | --- |
| `date_added()` | `Date` | KEV への追加日（時刻は持たない） |
| `due_date()` | `Option<Date>` | 米国連邦機関に課される対応期限 |
| `required_action()` | `Option<&str>` | CISA が求める対応（英語） |
| `vulnerability_name()` | `Option<&str>` | CISA が付けた脆弱性名（英語） |
| `new(date_added, due_date, required_action, vulnerability_name)` | `KevInfo` | 生成 |

### `AffectedProduct`（影響を受ける製品）

次の3つの情報源から集めたもの。

- CNA の affected データ（vendor / product）
- その中の CPE
- NVD の configurations の CPE（`vulnerable=true` のもの）

| メソッド | 戻り値 | 説明 |
| --- | --- | --- |
| `vendor()` | `&str` | ベンダー名 |
| `product()` | `&str` | 製品名 |
| `new(vendor, product)` | `AffectedProduct` | 生成 |
| `from_cpe(&str)` | `Option<AffectedProduct>` | `cpe:2.3:<part>:<vendor>:<product>:...` から生成。`_` は空白に置き換える |

表記は情報源によって異なる点に注意（例: CNA は `Microsoft` / `Windows 11 Version 24H2`、CPE は `microsoft` / `windows 11 24h2`）。同じ製品が表記違いで複数入ることがある。

### `Cwe`（弱点の種類）

| メソッド | 戻り値 | 説明 |
| --- | --- | --- |
| `as_str()` | `&str` | `CWE-78` 形式の文字列 |
| `is_code_execution()` | `bool` | コード実行に直結する弱点か（下記） |
| `parse(&str)` | `Option<Cwe>` | `CWE-<数値>` のみ受け付ける（`NVD-CWE-noinfo` / `NVD-CWE-Other` は `None`） |

`is_code_execution()` が `true` になる CWE: CWE-94, CWE-95, CWE-77, CWE-78, CWE-502, CWE-434, CWE-917, CWE-1336

---

## 7. スコア関連の型

### `ImportanceScore`

| メソッド | 戻り値 | 説明 |
| --- | --- | --- |
| `value()` | `u32` | 合計点 |

`Display` は数値のみ。`Ord` を実装しており、大小比較できる。

### `ScoreReason`（加点理由）

`reasons()` には下表の順に、該当したものだけが入る。

| バリアント | 点数 | `Display` の例 | 条件 |
| --- | ---: | --- | --- |
| `Kev` | 100 | `KEV掲載 +100` | KEV に掲載されている |
| `CriticalCvss(f32)` | 40 | `CVSS 9.8 (>= 9.0) +40` | 代表 CVSS が 9.0 以上 |
| `HighCvss(f32)` | 20 | `CVSS 8.1 (>= 8.0) +20` | 代表 CVSS が 8.0 以上 9.0 未満 |
| `ElevatedCvss(f32)` | 10 | `CVSS 7.5 (>= 7.0) +10` | 代表 CVSS が 7.0 以上 8.0 未満 |
| `RemoteCodeExecution` | 30 | `リモートコード実行 +30` | コード実行系の CWE がある、または説明文に `remote code execution` / `arbitrary code` / `arbitrary command` を含む |
| `NoAuthentication` | 5 | `認証不要 +5` | 代表 CVSS が `PR:N` |
| `NetworkAttack` | 5 | `ネットワーク経由で攻撃可能 +5` | 代表 CVSS が `AV:N` |
| `NoUserInteraction` | 5 | `ユーザー操作不要 +5` | 代表 CVSS が `UI:N` |
| `ActivelyExploited` | 50 | `悪用確認済み +50` | `Exploitation::Active` |
| `PublicProofOfConcept` | 5 | `PoC公開 +5` | `Exploitation::ProofOfConcept` |
| `WatchedProduct(WatchedProduct)` | 15 | `注目製品: Windows +15` | 注目製品に一致（複数一致しても1回のみ） |

- CVSS の3つの帯は排他的で、該当する最上位の帯だけが入る。
- `points()` で点数（`u32`）を取得できる。
- `CriticalCvss` / `HighCvss` / `ElevatedCvss` の `f32` は代表 CVSS の基本値。

### `WatchedProduct`（注目製品）

| バリアント | `name()` | 分類 |
| --- | --- | --- |
| `Chrome` | `Chrome` | OS / 基盤 |
| `Windows` | `Windows` | OS / 基盤 |
| `LinuxKernel` | `Linux Kernel` | OS / 基盤 |
| `Glibc` | `glibc` | OS / 基盤 |
| `Sudo` | `sudo` | OS / 基盤 |
| `Systemd` | `systemd` | OS / 基盤 |
| `Apt` | `APT` | OS / 基盤 |
| `OpenSsh` | `OpenSSH` | ネットワーク / 暗号 |
| `OpenSsl` | `OpenSSL` | ネットワーク / 暗号 |
| `Curl` | `curl` | ネットワーク / 暗号 |
| `Apache` | `Apache` | Web サーバー（HTTP Server / Tomcat / Struts / ActiveMQ） |
| `Nginx` | `Nginx` | Web サーバー |
| `Docker` | `Docker` | 仮想化 / コンテナ（Engine / Desktop / Moby） |
| `Runc` | `runc` | 仮想化 / コンテナ |
| `Containerd` | `containerd` | 仮想化 / コンテナ |
| `Proxmox` | `Proxmox` | 仮想化 / コンテナ |
| `Git` | `Git` | 開発ツール |
| `Rust` | `Rust` | 言語処理系（rust / cargo / rustup） |
| `Python` | `Python` | 言語処理系（CPython） |
| `Php` | `PHP` | 言語処理系 |
| `NodeJs` | `Node.js` | 言語処理系 |
| `Java` | `Java (OpenJDK)` | 言語処理系（OpenJDK / Java SE） |
| `Go` | `Go` | 言語処理系（標準ライブラリ / toolchain） |
| `PostgreSql` | `PostgreSQL` | データベース |
| `MySql` | `MySQL` | データベース（Server のみ） |
| `Redis` | `Redis` | データベース |

| 関連項目 | 説明 |
| --- | --- |
| `WatchedProduct::ALL` | 全26製品の配列。判定はこの順で行い、最初に一致した製品を加点理由にする |
| `name()` | 表示名（`&'static str`）。`Display` も同じ文字列 |
| `matches(&AffectedProduct)` | 構造化された製品情報に一致するか |
| `mentioned_in(&str)` | 説明文に一致するか（構造化データが無い CVE にだけ使われる） |

一致条件の詳細は [DESIGN.md](DESIGN.md) の 6.4 節を参照。言語は処理系のみを対象とし、その言語で書かれたライブラリ（PyPI / npm / crates.io / Packagist）は一致しない。

---

## 8. エラー

### `CveError`

`fetch_important_cves` と `NvdClient` が返すエラー。`std::error::Error` と `Display` を実装している。

| バリアント | `Display` | 発生条件 | 推奨対応 |
| --- | --- | --- | --- |
| `Http(reqwest::Error)` | `HTTP request failed: ...` | 通信失敗（タイムアウトと接続失敗は最大3回リトライした後） | 時間を置いて再実行 |
| `Status { status: u16, url: String }` | `NVD API returned status {status}: {url}` | 再試行対象外のステータス（4xx）、または 5xx がリトライ後も続く | 5xx は時間を置いて再実行 |
| `RateLimited { url: String }` | `NVD API rate limit exceeded after retries: {url}` | 403 / 429 が最大3回のリトライ後も続く | 呼び出し頻度を下げる |
| `Decode(serde_json::Error)` | `failed to decode NVD response: ...` | レスポンス全体が JSON として解析できない | NVD 側の障害の可能性 |
| `SchemaMismatch { skipped: usize, first_reason: String }` | `all {skipped} records failed to map; ...` | 1件以上取得したが、すべて変換に失敗した | NVD のレスポンス形式の変更を疑い、ライブラリを更新する |
| `InvalidArgument(String)` | `invalid argument: ...` | `n == 0` | 呼び出し側の修正 |

```rust
match cve::fetch_important_cves(time::UtcDateTime::now(), 10) {
  Ok(result) => { /* ... */ }
  Err(cve::CveError::RateLimited { .. }) => { /* 後で再試行 */ }
  Err(cve::CveError::SchemaMismatch { first_reason, .. }) => { /* 形式変更の可能性 */ }
  Err(e) => eprintln!("{e}"),
}
```

### `DomainError`

型の不変条件に違反したときのエラー。`CveId::parse` と `Cvss::new` が返す。`fetch_important_cves` から直接返ることはない（該当レコードは `skipped` に入る）。

| バリアント | `Display` | 発生条件 |
| --- | --- | --- |
| `InvalidCveId(String)` | `invalid CVE ID: "..."` | CVE ID の書式が不正 |
| `InvalidCvssScore(f32)` | `CVSS base score out of range: ...` | 基本値が 0.0〜10.0 の範囲外、または NaN |
| `InvalidCvssVector(String)` | `CVSS vector does not match its version: "..."` | ベクターが `CVSS:<version>/` で始まらない |

---

## 9. 高度な利用

`fetch_important_cves` は以下を組み立てるだけの薄い関数である。差し替えやテストのために、各部品を直接使える。

```mermaid
flowchart LR
  fetch["fetch_important_cves"] --> service["ImportantCveService::new(NvdClient::new()?)"]
  service -->|"top(now, n)"| result["ImportantCves"]
  service --> source["CveSource trait"]
  nvd["NvdClient"] -.implements.-> source
  fake["独自実装 (テスト用など)"] -.implements.-> source
```

### `ImportantCveService<S: CveSource>`

| メソッド | 説明 |
| --- | --- |
| `new(source: S)` | 取得元を指定して生成する |
| `top(&self, now, n) -> Result<ImportantCves, CveError>` | `fetch_important_cves` と同じ処理を行う |

### `NvdClient`

`CveSource` の NVD 実装。

| メソッド | 説明 |
| --- | --- |
| `new() -> Result<NvdClient, CveError>` | 生成。タイムアウト60秒、User-Agent は `cve_news/<version>` |
| `with_base_url(url)` | 接続先を差し替える（既定は `https://services.nvd.nist.gov/rest/json/cves/2.0`）。モックサーバーやプロキシ向け |

動作: 1ページ2,000件でページングする。リクエスト間隔は6秒以上空け、403 / 429 / 5xx / タイムアウト / 接続失敗は待機時間を倍にしながら（6秒、12秒、24秒）最大3回リトライする。

### `CveSource`（取得元のトレイト）

```rust
pub trait CveSource {
  /// 期間内に公開された CVE。
  fn published_between(&self, window: &TimeWindow) -> Result<FetchedCves, CveError>;
  /// 期間内に KEV へ追加された CVE（公開日は問わない）。
  fn kev_added_between(&self, window: &TimeWindow) -> Result<FetchedCves, CveError>;
}
```

### `FetchedCves`

`CveSource` の戻り値。フィールドは公開されている。

| フィールド | 型 | 説明 |
| --- | --- | --- |
| `cves` | `Vec<Cve>` | 変換に成功した CVE |
| `skipped` | `Vec<SkippedRecord>` | 変換に失敗して除外したレコード |

### `TimeWindow`

| メソッド | 戻り値 | 説明 |
| --- | --- | --- |
| `last_24_hours(now)` | `TimeWindow` | `now - 24時間` から `now` まで |
| `start()` | `UtcDateTime` | 期間の開始 |
| `end()` | `UtcDateTime` | 期間の終了 |

### `ScoringPolicy`

| メソッド | 説明 |
| --- | --- |
| `score(&self, cve: Cve) -> ScoredCve` | 固定規則で評価する。ユニット構造体なので `ScoringPolicy.score(cve)` と書ける |

### テスト用の取得元の例

```rust
use cve::{CveError, CveSource, FetchedCves, ImportantCveService, TimeWindow};

struct FakeSource(FetchedCves);

impl CveSource for FakeSource {
  fn published_between(&self, _: &TimeWindow) -> Result<FetchedCves, CveError> {
    Ok(self.0.clone())
  }
  fn kev_added_between(&self, _: &TimeWindow) -> Result<FetchedCves, CveError> {
    Ok(FetchedCves::default())
  }
}

let service = ImportantCveService::new(FakeSource(FetchedCves::default()));
let result = service.top(time::UtcDateTime::now(), 10)?;
```

---

## 10. トレイト実装の一覧

| 型 | Debug | Clone | Copy | PartialEq | Eq | PartialOrd / Ord | Hash | Default | Display |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| `ImportantCves` | o | o | | o | | | | | |
| `ScoredCve` | o | o | | o | | | | | |
| `SkippedRecord` | o | o | | o | o | | | | |
| `FetchedCves` | o | o | | o | | | | o | |
| `Cve` | o | o | | o | | | | | |
| `CveId` | o | o | | o | o | o | o | | o |
| `VulnStatus` | o | o | | o | o | | | | |
| `Cvss` | o | o | | o | | | | | |
| `CvssVersion` | o | o | o | o | o | o | o | | |
| `AttackVector` | o | o | o | o | o | | | | |
| `PrivilegesRequired` | o | o | o | o | o | | | | |
| `UserInteraction` | o | o | o | o | o | | | | |
| `Exploitation` | o | o | o | o | o | o | | | |
| `KevInfo` | o | o | | o | o | | | | |
| `AffectedProduct` | o | o | | o | o | | o | | |
| `Cwe` | o | o | | o | o | | o | | |
| `ImportanceScore` | o | o | o | o | o | o | o | o | o |
| `ScoreReason` | o | o | o | o | | | | | o |
| `WatchedProduct` | o | o | o | o | o | | o | | o |
| `ScoringPolicy` | o | o | o | | | | | o | |
| `TimeWindow` | o | o | o | o | o | | | | |
| `CveError` | o | | | | | | | | o |
| `DomainError` | o | o | | o | | | | | o |

`CveError` と `DomainError` は `std::error::Error` も実装している。

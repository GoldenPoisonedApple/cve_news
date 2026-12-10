# cve クレート 設計書

NVD API 2.0 から直近24時間の CVE を取得し、重要度の高い順に上位 n 件を返す同期ライブラリ。1日1回の呼び出しを想定する。

```rust
let result = cve::fetch_important_cves(time::UtcDateTime::now(), 10)?;
for scored in result.items() { /* 重要度順 */ }
for skipped in result.skipped() { /* 変換できず除外したレコード */ }
```

---

## 1. 全体像

```mermaid
flowchart LR
  caller["呼び出し側 (cve_news / Discord 通知など)"] -->|"now, n"| lib["cve::fetch_important_cves"]
  lib -->|"pubStartDate / pubEndDate"| nvd[("NVD CVE API 2.0")]
  lib -->|"hasKev / kevStartDate / kevEndDate"| nvd
  lib -->|"ImportantCves"| caller
```

| 項目 | 内容 |
| --- | --- |
| 情報源 | `https://services.nvd.nist.gov/rest/json/cves/2.0`（API キーなし） |
| 対象 | 直近24時間に公開された CVE と、直近24時間に KEV へ追加された CVE の和集合 |
| 実行形態 | 同期（`reqwest::blocking`） |
| 所要時間 | 約12秒（3リクエストと、リクエスト間の6秒待機） |

---

## 2. レイヤ構成

依存の向きは常に外側から内側（ドメイン）へ向ける。ドメイン層は HTTP や JSON を知らない。

```mermaid
flowchart TB
  subgraph api [公開 API]
    lib["lib.rs: fetch_important_cves"]
  end
  subgraph app [application 層]
    service["ImportantCveService"]
    result["ImportantCves"]
  end
  subgraph dom [domain 層]
    entity["Cve / CveId / KevInfo"]
    vo["Cvss / Cwe / AffectedProduct / TimeWindow"]
    policy["ScoringPolicy / ScoreReason / ScoredCve"]
    port["CveSource trait"]
  end
  subgraph inf [infra 層]
    client["NvdClient"]
    mapper["mapper"]
    dto["dto"]
  end

  lib --> service
  lib --> client
  service --> port
  service --> policy
  service --> result
  client -.implements.-> port
  client --> mapper
  mapper --> dto
  mapper --> entity
  mapper --> vo
```

### モジュール配置

```text
cve/src/
├── lib.rs                     公開関数・再エクスポート・依存の組み立て
├── error.rs                   CveError（外部へ返すエラー）
├── application/
│   └── important_cves.rs      ユースケース（統合・除外・評価・並べ替え・切り出し）
├── domain/
│   ├── cve.rs                 Cve, CveId, KevInfo, AffectedProduct, Cwe, Exploitation, VulnStatus
│   ├── cvss.rs                Cvss とベクター解析
│   ├── product.rs             WatchedProduct（注目製品の一致判定）
│   ├── score.rs               ScoringPolicy, ScoreReason, ImportanceScore, ScoredCve
│   ├── source.rs              CveSource（ポート）, FetchedCves, SkippedRecord
│   ├── time_window.rs         TimeWindow
│   └── error.rs               DomainError（不変条件違反）
└── infra/nvd/
    ├── client.rs              NvdClient（HTTP・ページング・レート制限・リトライ）
    ├── dto.rs                 NVD レスポンスの serde 型
    └── mapper.rs              DTO からドメインへの変換、レコード単位の除外
```

---

## 3. ドメインモデル

```mermaid
classDiagram
  class Cve {
    -CveId id
    -UtcDateTime published
    -VulnStatus status
    -String description
    -Option~Cvss~ cvss
    -Vec~Cvss~ cvss_by_version
    -Option~KevInfo~ kev
    -Option~Exploitation~ exploitation
    -Vec~AffectedProduct~ products
    -Vec~Cwe~ cwes
    +new(id, published, status, description) Cve
    +with_cvss() Cve
    +with_cvss_by_version() Cve
    +with_kev() Cve
    +with_products() Cve
    +is_rejected() bool
    +is_in_kev() bool
    +latest_event_at() UtcDateTime
    +merge(other) Cve
  }
  class CveId {
    +parse(str) Result
    +nvd_url() String
  }
  class Cvss {
    -CvssVersion version
    -f32 base_score
    -String vector
    +new(...) Result
    +attack_vector() Option
    +privileges_required() Option
    +user_interaction() Option
    +exploitation() Option
  }
  class KevInfo {
    -Date date_added
    -Option~Date~ due_date
  }
  class AffectedProduct {
    +new(vendor, product)
    +from_cpe(str) Option
  }
  class Cwe {
    +parse(str) Option
    +is_code_execution() bool
  }
  class WatchedProduct {
    <<enumeration>>
    +matches(AffectedProduct) bool
    +mentioned_in(str) bool
  }
  class ScoringPolicy {
    +score(Cve) ScoredCve
  }
  class ScoredCve {
    -Cve cve
    -ImportanceScore score
    -Vec~ScoreReason~ reasons
  }
  class ScoreReason {
    <<enumeration>>
    +points() u32
  }
  class CveSource {
    <<interface>>
    +published_between(TimeWindow) FetchedCves
    +kev_added_between(TimeWindow) FetchedCves
  }

  Cve *-- CveId
  Cve *-- Cvss
  Cve *-- KevInfo
  Cve *-- AffectedProduct
  Cve *-- Cwe
  ScoringPolicy ..> Cve : 評価
  ScoringPolicy ..> WatchedProduct : 一致判定
  ScoringPolicy --> ScoredCve : 生成
  ScoredCve *-- Cve
  ScoredCve *-- ScoreReason
  CveSource ..> Cve : 返す
```

### 不変条件

| 型 | 不変条件 | 違反時 |
| --- | --- | --- |
| `CveId` | `CVE-<4桁の年>-<4桁以上の連番>` | `DomainError::InvalidCveId` |
| `Cvss` | 基本値が 0.0〜10.0、ベクターが `CVSS:<version>/` で始まる | `DomainError::InvalidCvssScore` / `InvalidCvssVector` |
| `Cwe` | `CWE-<数値>`（`NVD-CWE-noinfo` などは対象外） | `None` |
| `Cve` | 生成後は不変、製品と CWE は重複なし | 構築時に重複を除去 |
| `ScoredCve` | `ScoringPolicy` からのみ生成される（合計と内訳が必ず一致する） | 外部から生成不可 |

---

## 4. 処理の流れ

```mermaid
sequenceDiagram
  participant C as 呼び出し側
  participant L as fetch_important_cves
  participant S as ImportantCveService
  participant N as NvdClient
  participant API as NVD API
  participant P as ScoringPolicy

  C->>L: now, n
  L->>S: top(now, n)
  S->>S: TimeWindow::last_24_hours(now)
  S->>N: published_between(window)
  loop startIndex でページング (2000件/頁)
    N->>API: GET ?pubStartDate&pubEndDate
    API-->>N: JSON
    N->>N: 6秒待機
  end
  N-->>S: FetchedCves (cves, skipped)
  S->>N: kev_added_between(window)
  N->>API: GET ?hasKev&kevStartDate&kevEndDate
  API-->>N: JSON
  N-->>S: FetchedCves (cves, skipped)
  S->>S: CVE ID で統合 (KEV 情報は保持)
  S->>S: Rejected を除外
  S->>P: score(cve) を全件
  P-->>S: ScoredCve
  S->>S: 並べ替え・上位 n 件
  S-->>C: ImportantCves (items, skipped)
```

### 候補集合

```mermaid
flowchart LR
  pub["公開が24時間以内"] --> union{"CVE ID で統合"}
  kev["KEV への追加が24時間以内 (公開日は問わない)"] --> union
  union --> reject{"Rejected?"}
  reject -->|"はい"| drop["除外"]
  reject -->|"いいえ"| score["スコアリング"]
```

公開から24時間以内の CVE が当日中に KEV に入ることは稀なため、公開日だけで絞ると KEV の加点がほとんど効かない。そこで、古い CVE が新たに KEV に追加された場合も拾うよう、2系統の和集合にしている。

---

## 5. NVD レスポンスからドメインへの変換

### 5.1 代表 CVSS の選択

1件の CVE には、NVD（Primary）と CNA（Secondary）の評価が、複数バージョンで付きうる。スコアリングに使うものを1つだけ選ぶ。

```mermaid
flowchart TD
  start["metrics"] --> p31{"Primary v3.1 あり?"}
  p31 -->|"yes"| use["採用"]
  p31 -->|"no"| p40{"Primary v4.0 あり?"}
  p40 -->|"yes"| use
  p40 -->|"no"| p30{"Primary v3.0 あり?"}
  p30 -->|"yes"| use
  p30 -->|"no"| s31{"Secondary v3.1 あり?"}
  s31 -->|"yes"| use
  s31 -->|"no"| s40{"Secondary v4.0 あり?"}
  s40 -->|"yes"| use
  s40 -->|"no"| s30{"Secondary v3.0 あり?"}
  s30 -->|"yes"| use
  s30 -->|"no"| none["CVSS なし"]
```

- v3.1 を優先するのは、スコアの閾値（9.0 / 8.0 / 7.0）が v3.1 の分布を前提にしているため。
- 不変条件に違反する評価（値域外など）は、その評価だけを候補から外し、次の候補へ進む。CVE 自体は除外しない。
- 代表 CVSS とは別に、バージョンごとに1件（Primary 優先）を `cvss_by_version` として保持する。v3.1 と v4.0 のベクターは尺度が異なり相互変換できないため、代表の選択とは独立させ、スコアリングに影響させない。

### 5.2 悪用状況の導出

代表 CVSS が v3.1 の場合は v4 の `E` が使えないため、すべての評価から最も深刻な値を集める。

```mermaid
flowchart LR
  v4["全 CVSS v4 の E: A / P / U"] --> max{"最大値"}
  ssvc["CISA SSVC exploitation: active / poc / none"] --> max
  max --> ex["Exploitation: Active, ProofOfConcept, None"]
```

### 5.3 影響製品の収集

```mermaid
flowchart LR
  aff["affected[].affectedData[].vendor / product"] --> merge["AffectedProduct (重複除去)"]
  cpes["affected[].affectedData[].cpes"] --> merge
  conf["configurations[].nodes[].cpeMatch (vulnerable=true)"] --> merge
```

CPE の `vendor:product` は `_` を空白に置き換え、CNA の表記と同じ形で比較できるようにする（例: `linux:linux_kernel` → `linux` / `linux kernel`）。

---

## 6. スコアリング

### 6.1 配点

| 理由 | 点数 | 判定 |
| --- | ---: | --- |
| KEV 掲載 | 100 | `cisaExploitAdd` あり |
| 悪用確認済み | 50 | CVSS v4 `E:A` または SSVC `exploitation: active` |
| CVSS >= 9.0 | 40 | 代表 CVSS の基本値 |
| CVSS >= 8.0 | 20 | 同上（最上位の帯のみ） |
| CVSS >= 7.0 | 10 | 同上（最上位の帯のみ） |
| リモートコード実行 | 30 | CWE-94/95/77/78/502/434/917/1336、または説明文中の語 |
| 注目製品 | 15 | 後述。複数一致しても1回のみ |
| 認証不要 | 5 | `PR:N` |
| ネットワーク経由 | 5 | `AV:N` |
| ユーザー操作不要 | 5 | `UI:N` |
| PoC 公開 | 5 | CVSS v4 `E:P` または SSVC `exploitation: poc` |

### 6.2 配点の考え方

```mermaid
flowchart TB
  subgraph strong [実害の証拠]
    kevR["KEV +100"]
    act["悪用確認 +50"]
  end
  subgraph impact [深刻度と影響範囲]
    cvssR["CVSS 帯 +40/+20/+10"]
    rce["RCE +30"]
    prod["注目製品 +15"]
  end
  subgraph tie [同点を分ける補助]
    av["AV:N +5"]
    pr["PR:N +5"]
    ui["UI:N +5"]
    poc["PoC +5"]
  end
  strong --> impact --> tie
```

- **AV / PR / UI を +5 に抑えている理由**: これらは CVSS 基本値の算出にすでに含まれている。大きく配点すると、CVSS 9.8 の CVE が同じ要素で二重に加点され、上位が同点で並ぶ（初版では上位10件中9件が120点だった）。
- **注目製品を +15 に留めている理由**: 影響範囲の広さは CVSS に表れないため加点する。ただし Patch Tuesday には Windows だけで全体の3割超が一致するため（11章）、大きく配点すると希少性が失われ、上位が Windows で埋まる。そこで、CVSS の帯1段（Critical と High の差 20点）を覆さない値に留め、同じ深刻度の中で順位を上げる役割とする。
- **PoC を +5 に抑えている理由**: VulDB 系の CVE には `E:P` が定型的に付与されており、判別力が低い。

### 6.3 配点の効果

| 例 | 内訳 | 合計 |
| --- | --- | ---: |
| 注目製品の CVSS 10.0 RCE（認証不要・操作不要） | 40 + 30 + 5 + 5 + 5 + 15 | 100 |
| 無名製品の CVSS 10.0 RCE（認証不要・操作不要） | 40 + 30 + 5 + 5 + 5 | 85 |
| Windows の CVSS 8.1 RCE（実データ 2026-12-09） | 20 + 30 + 5 + 5 + 5 + 15 | 80 |

同じ深刻度であれば注目製品が上位に来るが、注目製品の High が無名製品の Critical を追い越すことはない。KEV に掲載されたものは、他の条件にかかわらず最上位群に入る。

### 6.4 注目製品の一致判定

```mermaid
flowchart TD
  start["Cve"] --> has{"構造化された製品情報がある?"}
  has -->|"yes"| structured["vendor / product で判定"]
  has -->|"no"| text["説明文を単語境界付きで検索"]
  structured --> hit{"一致?"}
  text --> hit
  hit -->|"yes"| plus["+15 (最初に一致した製品のみ)"]
  hit -->|"no"| zero["加点なし"]
```

```mermaid
flowchart LR
  subgraph os [OS / 基盤]
    win[Windows]
    linux[LinuxKernel]
    glibc[glibc]
    sudo[sudo]
    systemd[systemd]
    apt[APT]
  end
  subgraph net [ネットワーク / 暗号]
    ssh[OpenSSH]
    ssl[OpenSSL]
    curl[curl]
  end
  subgraph web [Web / ブラウザ]
    chrome[Chrome]
    apache["Apache (httpd / Tomcat / Struts / ActiveMQ)"]
    nginx[Nginx]
  end
  subgraph virt [仮想化 / コンテナ]
    docker["Docker (Engine / Desktop / Moby)"]
    runc[runc]
    containerd[containerd]
    proxmox[Proxmox]
  end
  subgraph dev [開発ツール / 言語処理系]
    git[Git]
    rust["Rust (rust / cargo / rustup)"]
    py["Python (CPython)"]
    php[PHP]
    node[Node.js]
    java["Java (OpenJDK / Java SE)"]
    go["Go (標準ライブラリ / toolchain)"]
  end
  subgraph db [データベース]
    pg[PostgreSQL]
    mysql["MySQL (Server)"]
    redis[Redis]
  end
```

言語は処理系と標準ツールチェーンのみを対象にする。その言語で書かれたライブラリ（PyPI / npm / crates.io / Packagist のパッケージ、PHP 製アプリ）は件数が桁違いに多く、対象にすると加点の意味が失われるためである。

vendor / product の表記は NVD の実データ（CPE と CNA の affected データ）で確認したものに合わせている。

| 製品 | 一致する vendor | 一致する product |
| --- | --- | --- |
| glibc | `gnu` / `the gnu c library` | `glibc` |
| sudo | `sudo project` / `sudo-project` / `todd miller` | `sudo` |
| systemd | （問わない） | `systemd` |
| APT | `debian` / `ubuntu` / `canonical` | `apt` / `advanced package tool` |
| curl | `curl` / `haxx` / `daniel stenberg` | `curl` / `libcurl` |
| Docker | `docker` / `mobyproject` / `moby project` | `docker` / `engine` / `docker engine` / `desktop` / `docker desktop` / `moby` |
| runc | （問わない） | `runc` |
| containerd | （問わない） | `containerd` |
| Proxmox | `proxmox` / `proxmox server solutions gmbh` | （問わない） |
| Git | `git-scm` / `git` / `git project` | `git` |
| Rust | `rust-lang` | `rust` / `cargo` / `rustup` |
| Python | `python` / `python software foundation` | `python` / `cpython` |
| PHP | `php` / `php group` | `php` |
| Node.js | `nodejs` / `node.js` / `joyent` / `openjs foundation` | `node.js` / `nodejs` / `node` |
| Java | `oracle` / `oracle corporation` / `openjdk` | `openjdk` / `jdk` / `jre` / `java se` を含む |
| Go | `golang`（product=`go`）、または `go standard library` / `go toolchain`（product は問わない） | |
| PostgreSQL | `postgresql` / `postgresql global development group` / `n/a` | `postgresql` |
| MySQL | `oracle` / `oracle corporation` / `mysql` | `mysql` / `mysql server` |
| Redis | `redis` / `redislabs` | `redis` |

誤検出を防ぐための規則:

| 規則 | 防ぐ誤検出 |
| --- | --- |
| Windows は product の前方一致 | `.NET installed on Windows` |
| Linux Kernel は vendor=`linux` かつ product=`linux` / `linux kernel` | `Red Hat Enterprise Linux` |
| Apache は製品名を限定 | `apache:airflow` など Apache 財団の全製品 |
| 言語は vendor と product の両方を完全一致で判定 | `phpmyadmin`、`nodeca:js-yaml`、`pypa:pip` などのエコシステム製品 |
| curl / APT は vendor も確認し、product は完全一致 | PHP の curl 拡張、`apt-cacher` |
| 周辺製品は product の完全一致で除外 | Docker Sandboxes / Buildx、containerd の overlaybd、MySQL Connectors / Cluster |
| Git は vendor も確認 | GitLab、Gitea、GitPython、libgit2 |
| Go は準標準ライブラリを除外 | `golang.org/x/*` |
| 説明文検索は構造化データが無い場合のみ | 説明文中で他製品に言及しているだけのもの |
| 説明文検索は単語境界付き、単独語（`linux`、`windows`、`python`、`php`、`curl`、`sudo`、`git`、`docker`、`redis`）は使わない | `libopenssl-compat`、`A Python library ...`、`requires sudo privileges` |

---

## 7. 並べ替え

```mermaid
flowchart LR
  k1["1. 合計スコア 降順"] --> k2["2. 代表 CVSS 降順 (なしは最後)"]
  k2 --> k3["3. 直近の出来事の日時 降順"]
  k3 --> k4["4. CVE ID 昇順"]
```

「直近の出来事の日時」は、公開日時と KEV 追加日（00:00 UTC とみなす）の遅い方とする。

---

## 8. HTTP 通信

### 8.1 レート制限とリトライ

```mermaid
stateDiagram-v2
  [*] --> Wait
  Wait: 前回から6秒経つまで待機
  Wait --> Request
  Request --> Success: 2xx
  Request --> Retryable: 403 / 429 / 5xx / timeout / 接続失敗
  Request --> Fatal: その他の 4xx など
  Retryable --> Backoff: 試行回数が3回以下
  Retryable --> Fatal: 試行回数が上限
  Backoff: 6秒 x 2^n 待機
  Backoff --> Wait
  Success --> [*]
  Fatal --> [*]
```

- API キーなしの制限（30秒あたり5リクエスト）に合わせ、リクエスト間隔を6秒以上空ける。
- NVD はレート制限の超過時に 403 を返すことがあるため、403 も再試行の対象にする。上限に達した場合は `CveError::RateLimited` を返す。
- 日時パラメータは `+` のエンコードを避けるため、`2026-12-08T10:00:00.000Z` 形式で送る。

### 8.2 ページング

`resultsPerPage=2000`（API の上限）で、`startIndex` を進めながら `totalResults` に達するまで取得する。1日あたり約2,400件のため、公開日の取得は通常2リクエストになる。

---

## 9. エラー処理と不正レコード

ページ全体の失敗とレコード単位の失敗を分けて扱う。日次バッチの可用性を優先し、1件の不備で全体を止めない。

```mermaid
flowchart TD
  page["ページ取得"] --> decode{"JSON として解析できる?"}
  decode -->|"no"| errDecode["CveError::Decode"]
  decode -->|"yes"| each["vulnerabilities[] を1件ずつ変換"]
  each --> ok{"DTO 解析とドメイン変換に成功?"}
  ok -->|"yes"| cves["FetchedCves.cves"]
  ok -->|"no"| skipped["FetchedCves.skipped (ID と理由)"]
  cves --> all{"全件失敗?"}
  skipped --> all
  all -->|"yes"| errSchema["CveError::SchemaMismatch (形式変更とみなす)"]
  all -->|"no"| result["ImportantCves.skipped として呼び出し側へ"]
```

| エラー | 発生条件 |
| --- | --- |
| `Http` | 通信失敗（リトライ後） |
| `Status` | 再試行対象外のステータス、または 5xx がリトライ後も続く |
| `RateLimited` | 403 / 429 がリトライ後も続く |
| `Decode` | レスポンス全体が JSON として解析できない |
| `SchemaMismatch` | 1件以上のレコードを取得したが、すべて変換に失敗した |
| `InvalidArgument` | `n == 0` |

レコード単位の除外理由（`mapper::MappingError`）:

```mermaid
flowchart LR
  rec["1レコード"] --> s1{"DTO の構造は正しい?"}
  s1 -->|"no"| e1["Structure"]
  s1 -->|"yes"| s2{"CveId は正しい?"}
  s2 -->|"no"| e2["Domain (InvalidCveId)"]
  s2 -->|"yes"| s3{"日時を解析できる?"}
  s3 -->|"no"| e3["Timestamp"]
  s3 -->|"yes"| done["Cve"]
```

---

## 10. テスト

```mermaid
flowchart LR
  unit["単体テスト: domain"] --> mapperT["変換テスト: 実レスポンス由来のフィクスチャ"]
  mapperT --> clientT["通信テスト: ローカル HTTP サーバー"]
  clientT --> usecase["ユースケーステスト: FakeSource"]
  usecase --> live["実 API テスト: ignore 属性付き"]
```

| 対象 | 内容 |
| --- | --- |
| `domain::cvss` | ベクター解析（`MAV` など類似キーとの混同なし）、不変条件 |
| `domain::cve` | `CveId` の検証、重複除去、`merge` による KEV 情報の保持 |
| `domain::product` | affected / CPE / 説明文での一致、誤検出の防止 |
| `domain::score` | 各配点、CVSS 帯の境界値、注目製品の加点が CVSS の帯1段を覆さないこと |
| `infra::nvd::mapper` | フィクスチャ（`tests/fixtures/nvd_cves.json`）の変換、不正レコードの除外、不正 CVSS のみの除外 |
| `infra::nvd::client` | 一部不正時の除外、全件不正時の `SchemaMismatch`、0件時の正常終了 |
| `application` | 統合、Rejected の除外、並べ替え、切り出し、除外レコードの集約 |
| `tests/live_nvd.rs` | 実 API（`cargo test -p cve --test live_nvd -- --ignored --nocapture`） |

---

## 11. 既知の制約

- **配点は固定**: 調整にはコードの変更が必要。運用データが溜まった段階で、配点を外部から差し替えられるようにする余地がある。
- **Patch Tuesday には Windows の一致が大量に出る**: 2026-12-08 の公開分では2,000件中744件（37%）が Windows に一致し、注目製品の加点が希少でなくなる。このため配点を +15 に抑えているが、同日の上位には Windows が集まりやすい。一方、Windows 以外の注目製品に一致したのは1件だった。
- **同点はまだ残る**: 無名製品の CVSS 9.8 / RCE / 認証不要は85点で並びやすい。現状は CVSS、日時、ID の順で決める。
- **KEV 追加日は日付のみ**: 時刻を持たないため、24時間の境界付近では前日分を拾う、または取りこぼすことがある。
- **NVD の分析遅延**: 公開直後は NVD の評価（Primary）が無く、CNA の評価（Secondary）に依存することが多い。CNA の評価は過大・過小の両方がありうる。

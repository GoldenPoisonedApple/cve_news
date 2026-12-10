# CVE-NEWS

![Rust](https://img.shields.io/badge/rust-1.99%2B-orange.svg)
![License](https://img.shields.io/badge/License-MIT-blue.svg)

毎日Discordに最新のCVE情報が欲しい！

## Installation
```bash
# Download
# Latest
curl -fsSLO https://github.com/GoldenPoisonedApple/cve_news/releases/latest/download/cve_news-x86_64-unknown-linux-musl.tar.gz
curl -fsSLO https://github.com/GoldenPoisonedApple/cve_news/releases/latest/download/cve_news-x86_64-unknown-linux-musl.tar.gz.sha256
# Specific version
# curl -fsSLO https://github.com/GoldenPoisonedApple/cve_news/releases/<version>/download/cve_news-x86_64-unknown-linux-musl.tar.gz
# curl -fsSLO https://github.com/GoldenPoisonedApple/cve_news/releases/<version>/download/cve_news-x86_64-unknown-linux-musl.tar.gz.sha256

# verify & extract
sha256sum -c cve_news-x86_64-unknown-linux-musl.tar.gz.sha256
tar -xzf cve_news-x86_64-unknown-linux-musl.tar.gz

# env
curl -fsSL -o .env https://raw.githubusercontent.com/GoldenPoisonedApple/cve_news/refs/heads/main/.env.example
# setting your .env key

# execute
./cve_news
```

## Information source
NVD API: CVSSだったりの情報をNVDが補完することが多くcvelistV5より欠落が少ないため、あとAPIが楽

## flow
1. cve/ でcve情報取得、スコアリング、重要度の高いn件取得
2. llm/ でcve情報のまとめを取得
3. CVE情報の画像Card作成
4. Discord送信

情報は NVD新規公開 + KEV新規追加(実際に悪用が確認された) を新しい情報として取得している

## LLM Model
Geminiの検索機能を使用可能なモデル
gemini-2.5-flash-liteのみ
検索機能さえつけなければgemini-3.8-flashが使えるんだが....

プロンプト: [gemini.rs](src/infra/gemini.rs)

## 追加予定
モデルの自動ロール選択機能

## LICENSE
This project is licensed under the [MIT License](LICENSE).
This project bundles fonts licensed under the [SIL Open Font License 1.1](assets/fonts/OFL.txt).

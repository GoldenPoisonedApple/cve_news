# CVE-NEWS

![Rust](https://img.shields.io/badge/rust-1.99%2B-orange.svg)
![License](https://img.shields.io/badge/License-MIT-blue.svg)

毎日Discordに最新のCVE情報が欲しい！

## 情報ソース
NVD API: CVSSだったりの情報をNVDが補完することが多くcvelistV5より欠落が少ないため、あとAPIが楽

## フロー
1. cve/ でcve情報取得、スコアリング、重要度の高いn件取得
2. llm/ でcve情報のまとめを取得
3. CVE情報の画像Card作成
4. Discord送信

情報は NVD新規公開 + KEV新規追加(実際に悪用が確認された) を新しい情報として取得している

## モデル
Geminiの検索機能を使用可能なモデル
gemini-2.5-flash-liteのみ
検索機能さえつけなければgemini-3.8-flashが使えるんだが....

プロンプト: [gemini.rs](src/infra/gemini.rs)

## 追加予定
モデルの自動ロール選択機能

## LICENSE
This project is licensed under the [MIT License](LICENSE).
This project bundles fonts licensed under the [SIL Open Font License 1.1](assets/fonts/OFL.txt).

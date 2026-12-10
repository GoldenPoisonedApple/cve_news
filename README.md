モデルの自動選択機能


cvelistV5 ではなく NVD API 使用: CVSSだったりの情報をNVDが補完することが多く欠落が少ないため、あとAPIが楽

情報は NVD新規公開 + KEV新規追加(実際に悪用が確認された) を新しい情報として出す



CVSS: ベクター 3.1と4.0
EPSS: Score と Percentile
KEV: dateAdded, knownRansomwareCampaignUse, requiredAction, dueDate, vulnerability_name
CWE: 全部出す


SCOREは不要
ヘッダーに説明も含めるように
スコア内訳も不要

CVSSは棒グラフで, v3.1とv4.0を出すように
攻撃条件はCVSS Vectorの形式で表示(v3.1とv4.0両方)するように
URL・QRは不要


# LICENSE
This project is licensed under the [MIT License](LICENSE).
This project bundles fonts licensed under the [SIL Open Font License 1.1](assets/fonts/OFL.txt).

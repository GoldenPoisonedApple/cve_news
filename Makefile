# .envファイルを読み込む
# Makeの変数として扱う
# -include: ファイルが存在しない場合はエラーとしない
-include .env
export

# ドキュメントを生成してブラウザで開く
.PHONY: docs
docs:
	cargo doc --all-features --open

# --all: ワークスペース全体
.PHONY: format
format:
	cargo fmt --all

# --all-features: すべての機能をテスト
.PHONY: lint
lint:
	cargo clippy --all-targets -- --deny warnings

# --allow-dirty: コミットしてなくてもいい
# --allow-no-vcs: バージョン管理システムがなくてもいい
.PHONY: lint-fix
lint-fix:
	cargo clippy --all-targets --all-features --fix --allow-dirty --allow-no-vcs

.PHONY : test
test:
	cargo test --workspace --all-targets


# advisories: 脆弱性チェック
# licenses: ライセンスチェック
# bans: 禁止チェック
# sources: 依存元チェック
.PHONY: check
check:
	$(MAKE) format
	$(MAKE) lint
	$(MAKE) test
	cargo deny check




# チェック
.PHONY: ci
ci:
	$(MAKE) lint
	$(MAKE) test
	cargo fmt --all -- --check


# ---------------------------
# アプリケーション関連
# ---------------------------

.PHONY: run
run:
	GEMINI_API_KEY=$(GEMINI_API_KEY) GEMINI_MODEL=$(GEMINI_MODEL) DISCORD_WEBHOOK=$(DISCORD_WEBHOOK) cargo run --release
	
.PHONY: card-test
card-test:
	CARD_PREVIEW=1 cargo test -p cve_news

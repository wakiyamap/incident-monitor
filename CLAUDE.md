# プロジェクト概要
Telegram等のセキュリティ情報チャンネルを監視し、インシデントを
解析してDiscordに通知するRust製デーモン

# コマンド
- ビルド: cargo build
- テスト: cargo test
- Lint: cargo clippy -- -D warnings

# 設計ルール
- 情報源はSource trait、通知先はNotifier traitで抽象化する
- シークレット（APIキー等）は環境変数のみ。コードに書かない
- unwrap()禁止、エラーはanyhow/thiserrorで処理

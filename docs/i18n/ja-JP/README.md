# NetworkHelper-Core

[English](../../../README.md) | [简体中文](../zh-CN/README.md) | [繁體中文](../zh-TW/README.md) | **日本語**

純 Go で記述されたクロスプラットフォーム対応ヘッドレス・ネットワーク最適化およびアンチ SNI デーモン。

## 概要

`NetworkHelper-Core` はスタンドアロンのヘッドレス Go デーモン（`CGO_ENABLED=0`）であり、マルチソース DNS 名前解決、複数ラウンドの並列ネットワークプローブ、マルチプロバイダ CDN エッジ IP 最適化、トランザクション型 hosts 管理、フェイルクローズ（fail-closed）ローカル TLS リバースプロキシ、スケジュール自動化、および読み取り専用システム診断を提供します。

独立したフロントエンドや自動化ツール向けに、ループバック HTTP+SSE、Unix ドメインソケット（Linux/macOS）、Windows 名前付きパイプを通じてバージョン管理された **Control API v1** を公開します。

## 動作原理

### 動作モード

`modes.hostsOptimize` と `modes.sniGuard` を組み合わせることで、2 つのモードを個別または同時に有効化できます。

| Hosts 最適化 | SNI ガード | 有効モード | 動作内容 |
|---|---|---|---|
| **ON** | **OFF** | `hosts_optimize` | 候補 IP の名前解決とベンチマークを行い、検証済みの最速 IP を管理対象 hosts ブロックへ直接書き込みます。ローカルプロキシや Root CA は不要です。 |
| **OFF** | **ON** | `sni_guard` | ローカルのループバック TLS リバースプロキシを通じてアンチ SNI 遮断のみを実行します（デコイまたは空のアップストリーム SNI を使用し、実ホスト名で証明書を検証）。レイテンシプローブと IP 高速化はスキップします。 |
| **ON** | **ON** | `combined` | SNI 回避 TLS 検証を用いて最速のアップストリームエッジ IP をプローブ・ランク付けし、最適化された IP 経由でローカルプロキシのアップストリームをアンチ SNI 保護付きでルーティングします。 |

### 名前解決・プローブパイプライン

1. **階層型暗号化 DNS カスケード**：純 Go の RFC 1035 ワイヤコーデックにより候補 A/AAAA レコードを解決します。暗号化プライマリ層（早期終了クォーラム対応の RFC 8484 DoH および RFC 7858 DoT）を優先し、必要に応じてパブリック UDP DNS およびオプションのシステムリゾルバへフォールバックします。singleflight による重複排除と TTL キャッシュも備えます。
2. **マルチプロバイダ CDN エッジ IP プール**：6 社の CDN プロバイダ（`Cloudflare`、`Fastly`、`AWS CloudFront`、`Akamai`、`Gcore`、`Bunny CDN`）のエッジ IP 候補を検出・展開します。組み込み IP レンジ、ディスクキャッシュ付きの HTTPS 公開フィード取得、ユーザー指定のカスタム IP 上書きを組み合わせて利用します。
3. **複数ラウンド並列プローブ**：TCP 接続、オプションの ICMP、TLS-SNI 証明書／ハンドシェイク検証、オプションの HTTPS ダウンロードスループット測定を並列に実行します。ローカル TUN インターフェースがリモートエッジ到達前に TCP を終端する擬似ローカル TCP ハンドシェイクを検出し、擬似的なローカル TCP レイテンシではなく実際のリモート TLS ハンドシェイク RTT で候補をランク付けします。

### トランザクション型 Hosts 管理とローカルアンチ SNI プロキシ

- **トランザクション型 Hosts 管理**：OS ファイルロック（`flock` / `LockFileEx`）とアトミックなファイル置換により更新を直列化し、書き込み範囲を `#networkhelper-start` と `#networkhelper-end` マーカー間に厳格に限定します。対話的な適用では、設定バージョン・ルールバージョン・hosts ダイジェストに紐づく使い捨てプランを用いたプレビュー後コミット（Preview-then-Commit）フローを採用し、不変の初期ベースラインバックアップ、タイムスタンプ付き時点バックアップ、マルチ OS DNS キャッシュフラッシュを提供します。
- **フェイルクローズ・ループバック TLS リバースプロキシ**：ループバックインターフェースのみにバインドし、許可リスト対象ドメインをアップストリーム SNI 回避戦略（`auto` / `real` / `random` / `empty` / `fragment`）でルーティングしつつ、アップストリーム TLS 証明書を実ターゲットホスト名に対して厳格に検証します。SNI が一致しない接続は TLS 終端を行わず生 TCP トンネルとして透過転送します。オンデマンドの Root CA 生成・ローテーション、および OS / Chromium NSS トラストストアへのインストールに対応します。

### コントロールプレーンと自動化

- **マルチトランスポート Control API v1**：以下のトランスポート上で同一の HTTP/1.1 JSON + SSE プロトコルを提供します。
  - **ループバック HTTP+SSE**：定数時間 Bearer トークン認証、使い捨て 30 秒 SSE チケット、ループバック `Host` ヘッダ強制検証、および `Origin` / `Sec-Fetch-Site` チェック。
  - **Unix ドメインソケット（Linux/macOS）**：親ディレクトリ `0700`、ソケット `0600` パーミッション、および `SO_PEERCRED` / `LOCAL_PEERCRED` によるピア UID 検証。
  - **Windows 名前付きパイプ**：明示的 SDDL DACL（`SYSTEM`、`BUILTIN\Administrators`、`OWNER RIGHTS (OW)` のみ許可）、リモートクライアント拒否、およびクライアント側でのサーバー所有者 SID 検証。
- **サブスクリプション・スケジューリング・可観測性**：ETag・SHA-256・オプションの Ed25519 署名検証を備えた HTTPS 限定のクラウドルール／IP サブスクリプション、スケジュール実行による IP リスト自動更新および定期スループット速度テスト、機密情報をマスクした構造化ログ（リングバッファ、サイズローテーション対応プライベートログファイル、監査ログ、機密除去済みサポートバンドル、Prometheus メトリクス）をサポートします。

## 使い方

### CLI コマンド

```bash
# Control API デーモンを起動（サブコマンド省略時は serve がデフォルト）
networkhelper-core serve --data-dir ./data --mode user --control-listen 127.0.0.1:35566

# IPC ソケットまたは Windows 名前付きパイプを指定して起動
networkhelper-core serve --data-dir ./data --control-ipc /run/networkhelper/core.sock
networkhelper-core serve --data-dir ./data --control-ipc '\\.\pipe\networkhelper-core'

# 読み取り専用システム診断を実行（プレーンテキストまたは JSON）
networkhelper-core doctor --data-dir ./data --lang ja-JP
networkhelper-core doctor --data-dir ./data --json

# デーモンを起動せずに config.yaml を検証
networkhelper-core config-check --data-dir ./data --lang ja-JP

# バージョンとビルドメタデータを表示
networkhelper-core version
```

主なフラグ：

- `--data-dir`：ランタイムデータディレクトリ（デフォルトは `NETWORKHELPER_DATA_DIR` または OS のユーザー設定ディレクトリ）。
- `--mode`：`serve` の実行モード：`user`（デフォルト）または `service`。
- `--control-listen`：制御 HTTP バインドアドレス（例：`127.0.0.1:35566`、IPC のみ使用する場合は `off`）。
- `--control-ipc`：Unix ドメインソケットパス（Linux/macOS）または名前付きパイプパス（Windows）。
- `--lang`：`doctor` および `config-check` の出力言語（`auto`、`en-US`、`zh-CN`、`zh-TW`、`ja-JP`）。

### 権限とランタイムデータファイル

- **権限**：`doctor` と `config-check` は厳密に読み取り専用であり、特権昇格を一切必要としません。システム hosts ファイルの変更、OS Root CA トラストのインストール／削除、特権ポート `443` のバインド、Linux ループバックリダイレクト管理には管理者権限・root 権限・システムサービス権限が必要です。
- **ランタイムデータファイル**（`--data-dir` 配下にプライベート権限／ACL 付きで保存）：
  - `config.yaml`：永続化されたデーモン設定ファイル。
  - `rules.yaml`：カスタムルールおよび組み込みルールへのスパース上書き。
  - `state.json`：永続化されたランタイム状態および直近のプローブ／適用メタデータ。
  - `core-endpoint.json`：`serve` 実行中に書き込まれ、正常終了時に削除される一時的な接続ディスカバリ記述子。
  - `logs/core.log`：サイズローテーション対応の構造化デーモンログファイル。

## ソースからのビルド

### 前提条件

- **Go 1.27+**（純 Go、`CGO_ENABLED=0`、C ツールチェーン不要）。

### Linux / macOS

```bash
make build   # 静的バイナリを bin/networkhelper-core にビルド
make check   # go vet と全テストスイートを実行
make dist    # linux/windows/darwin（amd64 & arm64）向けクロスコンパイルを dist/ に出力
```

### Windows (PowerShell)

```powershell
.\build.ps1 -Target build   # 静的バイナリを bin/networkhelper-core.exe にビルド
.\build.ps1 -Target check   # go vet と全テストスイートを実行
.\build.ps1 -Target dist    # linux/windows/darwin（amd64 & arm64）向けクロスコンパイルを dist/ に出力
```

## ドキュメントとライセンス

- [アーキテクチャ概要](ARCHITECTURE.md)
- [Control API v1 仕様](PROTOCOL_V1.md)
- [OpenAPI v1 スキーマ](../../../api/openapi-v1.yaml)
- [セキュリティポリシー](SECURITY.md)
- **MIT + NO CLAUDE License**（`MITNC-1.0` / `LicenseRef-MITNC-1.0`）の下でライセンスされています。詳細は [LICENSE](../../../LICENSE) を参照してください。

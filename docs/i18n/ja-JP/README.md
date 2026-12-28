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

1. **階層型暗号化 DNS カスケード**：RFC 8484 DoH / RFC 7858 DoT 優先の名前解決と singleflight・TTL・ECH（`HTTPS` Type 65）キャッシュを備えます。ループバック DNS フォワーダ（`dnsServer.listen`）は RFC 7766 TCP 再利用・ワイルドカード・QUIC 抑制・ループ防止付きプライベート/LAN ドメイン転送（`privateDomains` / `allowPrivateForward`）および OS システム DNS 自動切替・クラッシュ復旧（`autoConfigureSystemDns`、ループバック 53 ポート限定）に対応します。
2. **マルチプロバイダおよびカスタム CDN エッジ IP プール**：8 つの組み込み CDN プロバイダ（`cloudflare`、`fastly`、`cloudfront`、`akamai`、`gcore`、`bunny`、`google-gfe`、`azure-frontdoor`）に加え、`probe.cdnCustomIPs` および `probe.cdnSources` で定義したカスタム CDN プロバイダ ID（`^[a-z0-9][a-z0-9-]{1,31}$`）を展開します。
3. **複数ラウンド並列プローブ・物理 NIC バインド・柔軟なドメイン照合**：オプションの `outboundInterface`（`GET /api/v1/network/interfaces`、Linux `SO_BINDTODEVICE` / macOS `IP_BOUND_IF` / Windows `IP_UNICAST_IF`）で VPN/TUN 環境下でも物理 NIC へ固定送出でき、規則は完全一致・`*.example.com`・中間ワイルドカード（`cdn-*.example.com`）・線形時間 RE2 正規表現（`re:...`）と個別上書きに対応します。

### トランザクション型 Hosts 管理とローカルアンチ SNI プロキシ（厳格な単一マシン・ループバック限定）

- **トランザクション型 Hosts 管理**：OS ファイルロック（`flock` / `LockFileEx`）とアトミック置換により `#networkhelper-start`〜`#networkhelper-end` ブロックを安全に更新します。オプションのデュアルスタック・ループバック出力（`hosts.dualStackLoopback: true` で `loopbackIP` と `::1` を併記し `[::1]` プロキシを自動併設）、プレビュー後コミット、不変ベースラインバックアップ、時点バックアップ、マルチ OS DNS キャッシュフラッシュに対応します。
- **フェイルクローズ・ループバック TLS リバースプロキシ & フォワードプロキシ**：
  - **リバースプロキシ（`proxy.listen`、`proxy.httpListen`、`proxy.extraPorts`）**：ループバック限定で `auto` / `ech`（ネイティブ TLS 1.3 RFC 9460 暗号化 ClientHello＋自動リトライ）/ `real` / `random` / `empty` / `fragment` / `passthrough` を提供し、HTTP/2 Trailer（gRPC）も透過します。
  - **ローカル QUIC 遮断（`proxy.blockQuic`）**：HTTPS ポートのループバック UDP ソケットでローカル QUIC パケットを破棄し、ブラウザを即座に TCP/443 へフォールバックさせます。
  - **ループバック・フォワードプロキシ（`proxy.forwardListen`）**：HTTP `CONNECT` と SOCKS5（`CONNECT` IPv4/ドメイン/IPv6）を自動判別し、許可リストと SSRF 公衆 IP 検証・Core 最適化アップストリーム IP・ゼロ MITM ClientHello SNI 分割を適用します。
  - **CA トラスト管理**：Root CA 生成・ローテーション、OS / Chromium NSS 登録（Windows 非昇格時は `CurrentUser\Root` 自動フォールバック）、統合公開 CA バンドル出力（`GET /api/v1/ca/bundle`）、および Firefox Enterprise ポリシーのワンクリック適用／削除（`POST /api/v1/ca/firefox-policy/apply`・`/remove`）を提供します。

### コントロールプレーン・診断・テレメトリ・自動化

- **マルチトランスポート Control API v1**：ループバック HTTP+SSE、Unix ドメインソケット（`0700`/`0600` + `SO_PEERCRED`）、Windows 名前付きパイプ（明示的 SDDL DACL + 所有者 SID 検証）で同一プロトコルを提供します。
- **診断・リアルタイムテレメトリ・履歴**：単一ドメイン総合診断（`POST /api/v1/diagnostics/domain`、5 秒 DNS タイムアウト＋キャッシュフォールバックおよび `HTTPS`(65) ECH 検出）、ドメイン別リアルタイムトラフィック統計（`GET` / `DELETE /api/v1/proxy/stats`）、`state.json` 永続化 200 点プローブ履歴（`GET /api/v1/diagnostics/history`）、`doctor` の VPN/TUN/Clash 競合検出（`vpn-conflict`）、拡張 Prometheus OpenMetrics メトリクスを提供します。
- **マルチフォーマット取り込み・サブスクリプション・ヘッドレスアラート・設定マイグレーション**：`POST /api/v1/rules/import` が CloudPack YAML/JSON・Clash/Mihomo・Hosts・Geosite・プレーンドメイン一覧を自動判別。クールダウン・SSRF 保護付きヘッドレスアラート（`webhook` / `telegram` / `gotify` / `bark`、`POST /api/v1/alerts/test`）、HTTPS サブスクリプション（ETag / SHA-256 / Ed25519）、スケジュール IP 更新・速度測定、`config.yaml` スキーマ自動マイグレーション（`schemaVersion: 2`）を備えます。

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

### ルールの更新、マッピング、再試行

- `GET /api/v1/snapshot` の `rulesVersion` を編集時の `expectedVersion` に指定します。省略した項目は変わりません。`clearTlsCheck: true` または `tlsCheck: null` で TLS の全体設定を継承します。競合時は HTTP 409 が返ります。
- プリセットを適用するには `POST /api/v1/rules/selection` に `expectedVersion` と空でない `enabledRuleIds` を渡します。Core はすべての ID を検証してから一括保存します。グループ名は大文字と小文字を区別します。`*` は全選択用の予約名です。
- カスタムルールを復元するには `POST /api/v1/rules/restore` に `expectedVersion` と空でない `rules` の配列を渡します。一括処理は書き込み 1 回分で、失敗してもルールは変更されません。組み込みルールと購読ルールは上書きできません。
- `hosts.entryCount` は静的エントリ数、`hosts.dynamicEntryCount` は適用中の動的パターン数です。マッピングを解除してもリスナーとスケジュールは動作を続けます。速度テストの再試行には同じ `requestId` とパラメーターを使います。ルールを指定するとその範囲だけが更新されます。
- `outboundInterface` は UTF-8 で最大 64 バイトです。バインド時に ICMP は採点しません。システムリゾルバーとプライベート DNS 転送には OS の経路を使います。`re:` に続く RE2 式は最大 128 バイトで、テキストでは 1 行に 1 件ずつ指定します。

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

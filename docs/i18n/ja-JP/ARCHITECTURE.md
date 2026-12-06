# NetworkHelper-Core アーキテクチャ

[English](../../ARCHITECTURE.md) | [简体中文](../zh-CN/ARCHITECTURE.md) | [繁體中文](../zh-TW/ARCHITECTURE.md) | **日本語**

`NetworkHelper-Core` は NetworkHelper のヘッドレスコアデーモンです。ネットワーク通信、プローブ、DNS 名前解決、hosts トランザクション管理、ローカル TLS リバースプロキシ、CA／トラストストア管理、スケジューリング、状態永続化を一元的に担い、分離されたクライアント（`NetworkHelper-Desktop`、`NetworkHelper-TUI`、自動化スクリプト）向けに厳格にバージョン管理されたコントロールプレーン API（`v1`）を公開します。

## 動作モード

- **Hosts 最適化（`hosts_optimize`）**：候補をプローブし、検証済みの最速 IP を管理対象 hosts ブロックへ直接書き込みます。
- **SNI ガード（`sni_guard`）**：レイテンシプローブやアップストリーム IP 最適化を行わず、ローカルのループバック TLS プロキシ経由でアンチ SNI 遮断のみを実行します。
- **コンバインド（`combined`）**：SNI 回避 TLS 検証を用いたレイテンシ最適化によってランク付けされたアップストリームエッジ IP を算出し、それら最速 IP 経由でローカルのアンチ SNI プロキシからトラフィックを中継します。

## レイヤー依存グラフ（厳格な非巡回構造）

```
cmd/networkhelper-core        コンポジションルートおよびヘッドレスデーモン起動フラグ
        │
        ▼
internal/control              Loopback/UDS/NamedPipe 上の HTTP/1.1 + SSE Control API v1
        │
        ▼
internal/runtime              デーモンファサード、ジョブオーケストレータ、プレビュープランナー、
        │                     パイプライン、スケジューラ、EventBus、LogRing、Doctor
        ├──► internal/dns/{wire,resolver}   RFC 1035 コーデック + DoH/DoT/UDP/システムカスケード
        ├──► internal/netprobe              TCP/ICMP/TLS/SNI/スループット/スコアラー/マルチ CDN プール
        ├──► internal/hosts                 管理マーカーブロック、バックアップ、マルチ OS DNS フラッシュ
        ├──► internal/proxy                 ループバック MITM プロキシ、SNI 回避、CA ローテーション、OS/NSS トラスト
        ├──► internal/redirect              Linux ループバックポートリダイレクト（nftables/iptables）
        ├──► internal/catalog               組み込み宣言型 builtin.yaml + パッチ/パック/サブスクリプションストア
        ├──► internal/audit                 プライベート JSONL 特権操作監査ロガー
        ├──► internal/redact                ログ/監査/サポートバンドル向け再帰的機密情報スクラバー
        ├──► internal/i18n                  組み込み BCP-47 ローカライズカタログ
        ├──► internal/netguard              アウトバウンド HTTPS 限定 SSRF 防御 & RFC 1035 ホスト名検証器
        └──► internal/config                YAML 設定、検証、ホットリロードスナップショット
                │
                ▼
        internal/storage/{lock,atomic,state}  OS ファイルロック、アトミック書き込み、バージョン管理状態
        internal/platform                     クロスプラットフォーム IPC、サブプロセス非表示、単一インスタンスロック
        pkg/api/v1                            共有バージョン化 API DTO、エラー型、Go クライアント SDK
```

## 主要な設計不変条件

1. **UI 依存ゼロ**：本リポジトリ内には GUI、システムトレイ、TUI、ブラウザランチャー、Web フロントエンドアセットは一切存在しません。
2. **副作用前の安全ゲート**：
   - ループバック hosts モードでは、稼働中かつ最新状態のプロキシリスナーが必須です。
   - SNI 遮断されたルールが壊れた IP で hosts ファイルを汚染することは決してありません。
   - プレビュープランは `configVersion`、`rulesVersion`、`hostsDigest` に紐づけられ、OS hosts ファイルロック内で検証された上で書き込まれます。
3. **純 Go クロスプラットフォームビルド**：`CGO_ENABLED=0` により `linux`、`windows`、`darwin`（`amd64` / `arm64`）向けにクリーンにビルドできます。
4. **並行制御とリソース予算**：
   - グローバルセマフォによりプローブ並列数を制限します。
   - singleflight により同時 DNS クエリを重複排除します。
   - プロキシは `maxConnections`、アイドルタイムアウト、厳格な HTTP/1.x ヘッダ予算、上限 512 エントリの LRU リーフ証明書キャッシュを強制します。
   - リングバッファ方式のイベントバスとログは、低速なコンシューマによってワーカーをブロックしません。

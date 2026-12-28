# NetworkHelper Control API v1 仕様

[English](../../PROTOCOL_V1.md) | [简体中文](../zh-CN/PROTOCOL_V1.md) | [繁體中文](../zh-TW/PROTOCOL_V1.md) | **日本語**

プロトコルバージョン：`1.0`  
Content-Type：`application/json; charset=utf-8`（イベントストリーム：`text/event-stream`）  
機械可読スキーマ：[api/openapi-v1.yaml](../../../api/openapi-v1.yaml)

## 1. トランスポートとセキュリティ

`NetworkHelper-Core` は、1 つ以上のローカルトランスポート上で完全に同一の HTTP/1.1 REST + SSE プロトコルを提供します。

1. **ループバック HTTP**（`--control-listen 127.0.0.1:35566`）
   - デフォルトでは非ループバックアドレス（`0.0.0.0`、LAN IP）へのバインドを拒否します。
   - ループバック `Host` ヘッダを強制検証します（DNS リバインディング対策）。
   - `/api/v1/healthz` を除くすべてのルートで `Authorization: Bearer <secret>`（定数時間比較）を必須とします（`/api/v1/events` および `/api/v1/logs/stream` では使い捨て 30 秒の `?ticket=` も利用可能）。
   - `Sec-Fetch-Site` によるクロスサイト拒否、厳格な `Origin` 照合（`control.allowExternal=true` 時は明示的な `control.allowedOrigins` が必須）、およびブラウザからの状態変更リクエストに対する `X-NH-Control: 1` を強制します。
2. **Unix ドメインソケット**（Linux/macOS の `--control-ipc /run/networkhelper/core.sock`）
   - ソケットディレクトリは `0700`、ソケットは `0600` で作成されます。
   - サーバーおよび SDK クライアント（`pkg/api/v1`）の双方がピア資格情報（`SO_PEERCRED` / `LOCAL_PEERCRED`）を検証し、許可された UID（所有者または root）と一致することを確認します。
3. **Windows 名前付きパイプ**（`--control-ipc \\.\pipe\networkhelper-core`）
   - `SYSTEM`、`BUILTIN\Administrators`、`OWNER RIGHTS (OW)` のみを許可する明示的 SDDL DACL で作成されます。
   - SMB／ネットワーク経由のリモートクライアントを遮断するため `PIPE_REJECT_REMOTE_CLIENTS` を指定して作成されます。
   - SDK クライアント（`pkg/api/v1`）はローカルパイプ乗っ取り対策として、`CreateFile` 直後にパイプサーバーの所有者 SID（`SY`、`BA`、または現在のユーザー）を検証します。

## 2. エラーエンベロープ

すべての `4xx` / `5xx` レスポンスは以下の形式で返されます。

```json
{
  "error": {
    "code": "VERSION_CONFLICT",
    "message": "Config version mismatch: expected 4, actual 5",
    "details": { "expected": 4, "actual": 5 },
    "retryable": true
  }
}
```

### 標準エラーコード
- `UNAUTHORIZED` (401)
- `FORBIDDEN` (403)
- `NOT_FOUND` (404)
- `VALIDATION_FAILED` (400)
- `VERSION_CONFLICT` (409)
- `JOB_BUSY` (409)
- `PLAN_EXPIRED` (410)
- `PLAN_CONFLICT` (409)
- `PROXY_NOT_READY` (409)
- `PROXY_RESTART_REQUIRED` (409)
- `HOSTS_PERMISSION_DENIED` (403)
- `RATE_LIMITED` (429)
- `UNSUPPORTED_PLATFORM` (501)
- `INTERNAL_ERROR` (500)

## 3. エンドポイント一覧

| メソッド | パス | 説明 |
|---|---|---|
| `GET` | `/api/v1/healthz` | 最小限の生存確認（`{"status":"ok"}`） |
| `GET` | `/api/v1/info` | コアバージョン、ビルドメタデータ、プロトコルバージョン、インスタンス ID、機能一覧、解決済みパス |
| `GET` | `/api/v1/snapshot` | アトミックな完全動作スナップショット（有効動作モード `hostsOptimize`/`sniGuard`/`effectiveMode`、各バージョン、設定、ルール、グループ、サブスクリプション、hosts、プロキシ、dnsServer、CA、リダイレクト、スケジューラ、ipAutoUpdate、speedTestSchedule、cloudflare、logging、実行中ジョブ、直近結果、イベントカーソル） |
| `POST` | `/api/v1/events/ticket` | 使い捨て 30 秒 SSE 認証チケットを発行（`ticket`、`expiresAt`） |
| `GET` | `/api/v1/events` | SSE イベントストリーム（`?cursor=N` または `Last-Event-ID`、`?includeLogs=false` で `log.entry` を除外可能、Bearer ヘッダまたは使い捨て `?ticket=`）。カーソルがリングバッファから外れた場合は `resync_required` を送出 |
| `GET` | `/api/v1/logs/stream` | メインの `EventBus` から分離されたログ専用 SSE ストリーム（`?cursor=N` / `Last-Event-ID`、Bearer または使い捨て `?ticket=`） |
| `GET` | `/api/v1/jobs` | 直近の非同期ジョブ一覧を取得 |
| `GET` | `/api/v1/jobs/{id}` | 指定ジョブのスナップショットと終了レポートを取得 |
| `POST` | `/api/v1/jobs/probe` | プローブジョブを開始（`requestId`、`ruleIds`、`fresh`、`withSpeed`） |
| `POST` | `/api/v1/jobs/health` | ヘルスチェックジョブを開始（`requestId`） |
| `POST` | `/api/v1/jobs/resolvers` | DNS リゾルバのベンチマークを実行（`requestId`、`domain`） |
| `POST` | `/api/v1/jobs/{id}/cancel` | 実行中ジョブをグレースフルにキャンセル |
| `POST` | `/api/v1/apply/previews` | 非同期プレビュージョブを開始。終了レポートに使い捨て `planId`（TTL 5 分）と正確な hosts 差分を格納 |
| `GET` | `/api/v1/apply/previews/{planId}` | 保存済みプレビュープランを参照 |
| `POST` | `/api/v1/apply/previews/{planId}/commit` | OS hosts ロック内でバージョンと hosts ダイジェストを検証し、プレビュープランをアトミックにコミット |
| `POST` | `/api/v1/hosts/apply` | プローブから適用までを直接実行（CLI／自動化／スケジューラ向け、`force=true` で大幅縮小保護をバイパス） |
| `GET` | `/api/v1/hosts/raw` | 手動編集用にシステム生 hosts ファイルの内容、書き込み可否、サイズ、SHA-256 ダイジェストを取得 |
| `PUT` | `/api/v1/hosts/raw` | 構文と管理ブロックマーカーを検証し、既存 hosts ファイルに対して `expectedDigest` を必須要求（欠落・不正は `400 VALIDATION_FAILED`、ドリフト時は `409 VERSION_CONFLICT`）。必要に応じてバックアップと DNS フラッシュを行い、生 hosts をアトミックに書き込み（`action="manual"`） |
| `GET` | `/api/v1/hosts/backups` | 時点ロールバック用に保持中のタイムスタンプ付き hosts バックアップと不変の `hosts.initial.bak` ベースラインを一覧表示 |
| `GET` | `/api/v1/hosts/backups/{backupId}` | 指定 ID の保持中 hosts バックアップスナップショットの生内容とメタデータを取得（`HostsBackupDocument`） |
| `POST` | `/api/v1/hosts/flush` | OS の DNS リゾルバキャッシュを即時フラッシュ（`FlushResult`） |
| `POST` | `/api/v1/hosts/restore` | hosts を復元（`fromBackup`、または `restoreInitial=true` で不変の `hosts.initial.bak` を復元）し、DNS をフラッシュして状態を更新 |
| `POST` | `/api/v1/hosts/restore/{backupId}` | 指定 ID の保持中タイムスタンプ付き hosts バックアップを復元 |
| `GET` | `/api/v1/rules` | マージ済みの有効ルールとグループを一覧表示 |
| `POST` | `/api/v1/rules` | 完全なカスタム／上書きルールを作成または更新（Upsert） |
| `PATCH` | `/api/v1/rules/{id}` | `expectedVersion` で古い編集を拒否します。`tlsCheck` の省略時は現在値を保持し、`tlsCheck: null` または `clearTlsCheck: true` で継承に戻します。 |
| `DELETE` | `/api/v1/rules/{id}` | カスタムルールを削除、または組み込みルールをトゥームストーン化 |
| `POST` | `/api/v1/rules/{id}/reset` | 単一の組み込みルールのスパースオーバーレイ／トゥームストーンを削除して既定定義へ復元 |
| `POST` | `/api/v1/rules/reset-builtins` | すべての組み込みルールのオーバーレイとトゥームストーンを削除（カスタム／サブスクリプションルールは保持） |
| `POST` | `/api/v1/rules/group-toggle` | グループ内全ルールを一括有効化／無効化（`group="*"` で全ルールをアトミックに切替。未変更の組み込みルールにはスパースな `{id, enabled}` オーバーレイのみを書き込み、変更ゼロ時はショートサーキット） |
| `POST` | `/api/v1/rules/selection` | `expectedVersion` を指定し、空でない `enabledRuleIds` を一括保存します。不明な ID は拒否されます。グループ名の大文字と小文字は区別されます。 |
| `POST` | `/api/v1/rules/restore` | `expectedVersion` を指定してローカルのカスタム `rules` を一括復元します。組み込みと購読ルールの上書き、重複 ID、空の配列は拒否され、古いバージョンには `409 VERSION_CONFLICT` が返ります。一括処理は書き込み 1 回分で、上限は要求ごとに 5 MiB、ルールごとに 512 KiB、オーバーレイ全体で 16,384 件です。 |
| `POST` | `/api/v1/rules/import` | YAML/JSON ルールパックをインポート（生ペイロードまたは URL。厳格なノード数および 8 MiB 展開スカラー DoS 予算、オプションの `expectedSha256`/`ed25519PublicKey`/`signature` 検証、偽装 `subscriptionId` の除去、`allowOverwrite=true` 指定時以外の組み込みルール保護を実施） |
| `GET` | `/api/v1/rules/export` | 有効なルールを YAML としてエクスポート |
| `GET` | `/api/v1/config` | 有効な設定と現在の `configVersion` を取得 |
| `PATCH` | `/api/v1/config` | 楽観ロック `expectedVersion` によるトランザクション設定更新（`hostsOptimize`/`sniGuard` モード切替、`cdnCustomIPs`/`cloudflareCustomIPs` IP 検証、SSRF 検証付き `cdnSources` フィード上書き、`speedTestSchedule` 部分更新、`logging`（`logLevel`/`logFileEnabled`/`logMaxFileMB`/`logMaxBackups`）のライブ再設定、`control.allowedOrigins` のライブ適用に対応） |
| `GET` | `/api/v1/proxy/status` | プロキシの実行状態、統計情報、`httpListenError`、`restartRequired` フラグを取得 |
| `GET` | `/api/v1/proxy/upstreams` | ローカルリバースプロキシの有効な `domain -> upstream IP[]` ルーティングマップを参照 |
| `GET` | `/api/v1/proxy/sni-cache` | 有効期限内の上流 SNI 回避戦略キャッシュと期限を参照 |
| `POST` | `/api/v1/proxy/start` | ローカル MITM リバースプロキシを起動 |
| `POST` | `/api/v1/proxy/stop` | プロキシを停止し、有効なループバック hosts マッピングを復元（`modes.sniGuard` 有効時は `400 VALIDATION_FAILED` を返却） |
| `POST` | `/api/v1/proxy/restart` | プロキシを停止・再起動してステージング済み設定を適用 |
| `GET` | `/api/v1/ca/status` | CA 証明書とトラストストア状態の読み取り専用検査（短 TTL キャッシュ付き、ファイルは一切作成しない） |
| `GET` | `/api/v1/ca/cert` | ローカル Root CA 公開証明書を PEM 形式でダウンロード（`application/x-pem-file`） |
| `POST` | `/api/v1/ca/init` | ローカル Root CA 鍵ペアが存在しない場合に明示的に生成 |
| `POST` | `/api/v1/ca/install` | （未作成なら）初期化のうえ OS および Chromium NSS トラストストアへ CA をインストール |
| `POST` | `/api/v1/ca/remove` | OS および Chromium NSS トラストストアから CA を削除 |
| `POST` | `/api/v1/ca/rotate` | 新しい Root CA 鍵ペアを生成し、オプションで OS + NSS トラストを再インストール（`{"reinstallTrust": true}`） |
| `GET` | `/api/v1/redirect/status` | ループバック 443 リダイレクト状態を確認 |
| `POST` | `/api/v1/redirect/install` | 冪等なループバックリダイレクトをインストール（Linux `iptables` / `ip6tables` / `nftables`）し、`redirect.updated` SSE イベントを送出 |
| `POST` | `/api/v1/redirect/remove` | ループバックリダイレクトを削除（`iptables` / `ip6tables` / `nftables`）し、`redirect.updated` SSE イベントを送出 |
| `GET` | `/api/v1/scheduler/status` | デュアルサイクルスケジューラの状態と直近イベントを確認 |
| `POST` | `/api/v1/scheduler/start` | スケジューラを開始（オプションのランタイム上書き対応） |
| `POST` | `/api/v1/scheduler/stop` | スケジューラを停止 |
| `GET` | `/api/v1/cloudflare/status` | マルチプロバイダ CDN（`providers`：`cloudflare`、`fastly`、`cloudfront`、`akamai`、`gcore`、`bunny`、各プロバイダの `source`、`origin`、`updatedAt`、`lastError`）および Cloudflare エッジ IP プールのメタデータとサンプル IP を確認 |
| `POST` | `/api/v1/cloudflare/refresh` | すべての公開 CDN エッジ IP プール（または `?provider=<id>` で指定したプロバイダ）を強制更新し、`cloudflare.updated` SSE イベントを送出 |
| `GET` | `/api/v1/dns/resolve` | Core の DNS カスケードで単一ドメインを解決（`?domain=<host>&fresh=true`） |
| `POST` | `/api/v1/dns/cache/clear` | キャッシュ済みの正・負 DNS エントリを消去 |
| `GET` | `/api/v1/subscriptions` | 設定済みのリモートクラウドサブスクリプションソースを一覧表示 |
| `POST` | `/api/v1/subscriptions` | クラウドサブスクリプション高速化ソースを作成または更新 |
| `PATCH` | `/api/v1/subscriptions/{id}` | サブスクリプションを部分更新（URL、interval、autoApply、groupPrefix、enabled） |
| `DELETE` | `/api/v1/subscriptions/{id}` | サブスクリプションを削除（`?removeRules=false` でインポート済みルールを保持） |
| `POST` | `/api/v1/subscriptions/{id}/preview` | クラウドサブスクリプションのドライラン取得および SHA-256/Ed25519 検証を実行 |
| `POST` | `/api/v1/subscriptions/{id}/sync` | サブスクリプション URL からクラウド設定を取得（HTTPS 限定、ETag + SHA-256 + オプション Ed25519）し、必要に応じてローカルへ適用 |
| `POST` | `/api/v1/subscriptions/sync-all` | 有効なすべてのサブスクリプションを取得 |
| `GET` | `/api/v1/ip-update/status` | スケジュール IP リスト自動更新の状態、間隔、間隔あたりの試行回数、間隔調整、直近イベントを確認 |
| `POST` | `/api/v1/ip-update/start` | スケジュール IP リスト自動更新のバックグラウンドループを開始 |
| `POST` | `/api/v1/ip-update/stop` | スケジュール IP リスト自動更新のバックグラウンドループを停止 |
| `POST` | `/api/v1/ip-update/run` | IP リストの即時更新と設定済みプローブ／適用試行を実行 |
| `GET` | `/api/v1/speed-test/status` | スケジュール速度テストの状態、間隔、`applyOnSuccess`、`lastAvgKBps`/`lastMaxKBps`、直近イベントを確認 |
| `POST` | `/api/v1/speed-test/start` | 定期スケジュール速度テストのバックグラウンドループを開始 |
| `POST` | `/api/v1/speed-test/stop` | 定期スケジュール速度テストのバックグラウンドループを停止 |
| `POST` | `/api/v1/speed-test/run` | 速度テストを開始して `202` を返します。`ruleIds` は `applyOnSuccess` の書き込み対象を制限します。記録中の `requestId` と同じ引数で再試行すると元のジョブを返します。引数の変更は `409 PLAN_CONFLICT`、処理中は `409 JOB_BUSY` になることがあります。 |
| `GET` | `/api/v1/locales` | 設定済み／有効な BCP-47 ロケールおよびサポート対象ロケール（`en-US`、`zh-CN`、`zh-TW`、`ja-JP`）を返却 |
| `GET` | `/api/v1/doctor` | 読み取り専用システム診断を実行（`?lang=` と `Accept-Language` を尊重） |
| `GET` | `/api/v1/logs` | 構造化ログリングバッファをクエリ（`?level=&minLevel=&component=&q=&limit=&sinceSeq=`、`limit` 上限 2000） |
| `DELETE` | `/api/v1/logs` | メモリ上の構造化ログリングバッファを消去（`{"cleared": true}`、監査ログ記録対象） |
| `GET` | `/api/v1/logs/download` | アクティブまたはローテーション済みデーモンログファイルをダウンロード（`?file=core.log` または `core.log.1..20`、`text/plain`、上限 16 MiB） |
| `POST` | `/api/v1/state/reset` | 永続化された `state.json` をバックアップしてリセットし、メモリ上のプローブ／上流キャッシュを消去 |
| `GET` | `/api/v1/audit` | 構造化特権操作監査ログをクエリ（`?limit=`） |
| `GET` | `/api/v1/support-bundle` | 機密情報マスクおよび URL クリーニング済みの診断サポートバンドルをエクスポート |
| `GET` | `/api/v1/metrics` | Prometheus / OpenMetrics テキスト形式テレメトリをエクスポート |
| `POST` | `/api/v1/shutdown` | デーモンのグレースフルシャットダウンを開始 |

## 4. SSE イベントエンベロープ

`rules.updated` イベントは、ルールの Upsert・パッチ・削除・有効なグループ切替・パックインポートのすべてにおいて、正規化された `RulesResponse` ペイロード（`{version, rules, groups}`）を常に送出します。`cloudflare.updated` は明示的なリフレッシュおよびスケジュール更新時に `CloudflarePoolStatus` を送出します。`speedtest.event` はスケジュール速度テストの開始・停止・完了・エラー時に `SpeedTestScheduleStatus` を送出します。`hosts.applied` は管理適用および手動生 hosts 書き込み（`action="manual"`）時に `ApplyOutcome` を送出します。`proxy.started` と `proxy.stopped` は `ProxyStatus` を送出します（再起動失敗により稼働中プロキシが停止した場合を含む）。`redirect.updated` は OS のループバックリダイレクトをインストールまたは削除した際に `RedirectStatus` を送出します。`job.started`、`job.progress`、`job.canceling`、`job.completed`、`job.failed`、`job.canceled` イベントは完全な `JobSnapshot` オブジェクトを `payload` として送出します。オプションの `time.Time` フィールドには `omitzero` が使用されており、未設定のタイムスタンプは `0001` 年としてシリアライズされず省略されます。

```json
{
  "instanceId": "nhc-9f2a1b4c",
  "generation": 1,
  "seq": 42,
  "type": "job.progress",
  "jobId": "job-0007",
  "timestamp": "2026-11-24T04:40:00Z",
  "payload": {
    "jobId": "job-0007",
    "kind": "probe",
    "source": "api",
    "status": "running",
    "seq": 13,
    "phase": "probe",
    "done": 12,
    "total": 42,
    "message": "Steam Store (ok)",
    "startedAt": "2026-11-24T04:39:55Z",
    "updatedAt": "2026-11-24T04:40:00Z"
  }
}
```

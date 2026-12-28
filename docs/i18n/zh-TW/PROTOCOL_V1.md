# NetworkHelper Control API v1 規格

[English](../../PROTOCOL_V1.md) | [简体中文](../zh-CN/PROTOCOL_V1.md) | **繁體中文** | [日本語](../ja-JP/PROTOCOL_V1.md)

協定版本：`1.0`  
Content-Type：`application/json; charset=utf-8`（事件串流：`text/event-stream`）  
機器可讀 Schema：[api/openapi-v1.yaml](../../../api/openapi-v1.yaml)

## 1. 傳輸通道與安全機制

`NetworkHelper-Core` 透過一種或多種本機傳輸通道提供完全相同的 HTTP/1.1 REST + SSE 協定：

1. **本機回環 HTTP**（`--control-listen 127.0.0.1:35566`）
   - 預設拒絕繫結非回環位址（`0.0.0.0`、區域網路 IP）。
   - 強制驗證回環 `Host` 標頭（緩解 DNS 重繫結攻擊）。
   - 除了 `/api/v1/healthz` 以外，所有路由均強制要求 `Authorization: Bearer <secret>`（常數時間比對）；`/api/v1/events` 與 `/api/v1/logs/stream` 另支援一次性 30 秒 `?ticket=` 票證。
   - 強制執行 `Sec-Fetch-Site` 跨站拒絕、嚴格 `Origin` 比對（啟用 `control.allowExternal=true` 時必須明確設定 `control.allowedOrigins`），以及瀏覽器異動請求的 `X-NH-Control: 1` 標頭檢查。
2. **Unix 網域通訊端**（Linux/macOS 上 `--control-ipc /run/networkhelper/core.sock`）
   - 通訊端目錄權限為 `0700`，通訊端檔案權限為 `0600`。
   - 伺服器與 SDK 用戶端（`pkg/api/v1`）皆會驗證對端憑證（`SO_PEERCRED` / `LOCAL_PEERCRED`），確認符合允許的 UID（擁有者或 root）。
3. **Windows 具名管線**（`--control-ipc \\.\pipe\networkhelper-core`）
   - 建立時指定明確 SDDL DACL，僅允許 `SYSTEM`、`BUILTIN\Administrators` 與 `OWNER RIGHTS (OW)`。
   - 啟用 `PIPE_REJECT_REMOTE_CLIENTS` 以封鎖 SMB／網路遠端用戶端。
   - SDK 用戶端（`pkg/api/v1`）在呼叫 `CreateFile` 後立即驗證管線伺服器擁有者 SID（`SY`、`BA` 或目前使用者），以緩解本機管線搶佔風險。

## 2. 錯誤回應封包

所有 `4xx` / `5xx` 回應均回傳下列格式：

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

### 標準錯誤碼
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

## 3. 端點列表

| 方法 | 路徑 | 說明 |
|---|---|---|
| `GET` | `/api/v1/healthz` | 最小存活檢查（`{"status":"ok"}`） |
| `GET` | `/api/v1/info` | 核心版本、建置中繼資料、協定版本、執行個體 ID、功能清單與解析後路徑 |
| `GET` | `/api/v1/snapshot` | 完整原子運作快照（目前運作模式 `hostsOptimize`/`sniGuard`/`effectiveMode`、各版本號、設定、規則、群組、訂閱、hosts、代理、dnsServer、CA、重新導向、排程器、ipAutoUpdate、speedTestSchedule、cloudflare、logging、執行中作業、最近結果、事件游標） |
| `POST` | `/api/v1/events/ticket` | 核發一次性 30 秒 SSE 驗證票證（`ticket`、`expiresAt`） |
| `GET` | `/api/v1/events` | SSE 事件串流（支援 `?cursor=N` 或 `Last-Event-ID`，選用 `?includeLogs=false` 略過 `log.entry`，使用 Bearer 標頭或一次性 `?ticket=` 驗證）。若游標落後於環形緩衝區則會送出 `resync_required` |
| `GET` | `/api/v1/logs/stream` | 獨立日誌專用 SSE 事件串流（支援 `?cursor=N` 或 `Last-Event-ID` 及 Bearer／一次性 `?ticket=`），與主控制面 `EventBus` 隔離 |
| `GET` | `/api/v1/jobs` | 列出近期非同步作業 |
| `GET` | `/api/v1/jobs/{id}` | 取得特定作業的快照與終態報告 |
| `POST` | `/api/v1/jobs/probe` | 啟動探測作業（`requestId`、`ruleIds`、`fresh`、`withSpeed`） |
| `POST` | `/api/v1/jobs/health` | 啟動健康檢查作業（`requestId`） |
| `POST` | `/api/v1/jobs/resolvers` | 基準測試 DNS 解析器（`requestId`、`domain`） |
| `POST` | `/api/v1/jobs/{id}/cancel` | 優雅取消執行中的作業 |
| `POST` | `/api/v1/apply/previews` | 啟動非同步預覽作業；終態報告包含一次性 `planId`（5 分鐘 TTL）與精確 hosts 差異 |
| `GET` | `/api/v1/apply/previews/{planId}` | 檢視已儲存的預覽計畫 |
| `POST` | `/api/v1/apply/previews/{planId}/commit` | 於作業系統 hosts 鎖定期間原子提交預覽計畫，並驗證版本號與 hosts 摘要 |
| `POST` | `/api/v1/hosts/apply` | 直接執行探測並套用作業（適用於 CLI／自動化／排程器；傳入 `force=true` 可跳過大幅回撤保護） |
| `GET` | `/api/v1/hosts/raw` | 讀取原始系統 hosts 檔案內容、可寫入性、大小與 SHA-256 摘要，供手動編輯使用 |
| `PUT` | `/api/v1/hosts/raw` | 驗證語法與受管區塊標記，對既有的 hosts 檔案強制要求 `expectedDigest`（缺少或格式錯誤回傳 `400 VALIDATION_FAILED`，發生變動回傳 `409 VERSION_CONFLICT`），選擇性備份並清除 DNS 快取後原子寫入原始 hosts（`action="manual"`） |
| `GET` | `/api/v1/hosts/backups` | 列出保留的帶時間戳記 hosts 備份與不可變的 `hosts.initial.bak` 基準備份，支援時間點復原 |
| `GET` | `/api/v1/hosts/backups/{backupId}` | 讀取指定保留 hosts 備份快照的原始內容與中繼資料（`HostsBackupDocument`） |
| `POST` | `/api/v1/hosts/flush` | 立即清除作業系統 DNS 解析快取（`FlushResult`） |
| `POST` | `/api/v1/hosts/restore` | 還原 hosts（`fromBackup`，或 `restoreInitial=true` 還原不可變 `hosts.initial.bak`）、清除 DNS 快取並更新狀態 |
| `POST` | `/api/v1/hosts/restore/{backupId}` | 依 ID 還原指定的帶時間戳記 hosts 備份 |
| `GET` | `/api/v1/rules` | 列出合併後的生效規則與群組 |
| `POST` | `/api/v1/rules` | 新增或更新完整的自訂／覆寫規則 |
| `PATCH` | `/api/v1/rules/{id}` | 傳入 `expectedVersion` 可拒絕過期編輯。省略 `tlsCheck` 會保留原值，傳送 `tlsCheck: null` 或 `clearTlsCheck: true` 恢復繼承。 |
| `DELETE` | `/api/v1/rules/{id}` | 移除自訂規則或為內建規則寫入墓碑標記 |
| `POST` | `/api/v1/rules/{id}/reset` | 清除單條內建規則的稀疏覆寫或墓碑，還原其預設定義 |
| `POST` | `/api/v1/rules/reset-builtins` | 清除所有內建規則的覆寫層與墓碑（保留使用者自訂與訂閱規則） |
| `POST` | `/api/v1/rules/group-toggle` | 批次啟用／停用指定群組內所有規則（傳入 `group="*"` 可原子切換所有規則；針對未修改的內建規則僅寫入稀疏 `{id, enabled}` 覆寫層，無變更時直接短路回傳） |
| `POST` | `/api/v1/rules/selection` | 使用 `expectedVersion` 一次儲存非空的 `enabledRuleIds`。不接受未知 ID，群組名稱區分大小寫。 |
| `POST` | `/api/v1/rules/restore` | 使用 `expectedVersion` 整批還原本機自訂 `rules`，禁止覆寫內建或訂閱規則，不接受重複 ID 和空批次。版本過期回傳 `409 VERSION_CONFLICT`。整批計一次寫入，每個請求上限 5 MiB，單條 512 KiB，覆寫層共 16,384 條。 |
| `POST` | `/api/v1/rules/import` | 匯入 YAML/JSON 規則包（支援原始負載或 URL；嚴格實施節點數與 8 MiB 展開純量 DoS 預算、選用 `expectedSha256`/`ed25519PublicKey`/`signature` 驗證、剝除偽造的 `subscriptionId`，除非 `allowOverwrite=true` 否則保護內建規則） |
| `GET` | `/api/v1/rules/export` | 將目前生效規則匯出為 YAML |
| `GET` | `/api/v1/config` | 取得生效設定與目前 `configVersion` |
| `PATCH` | `/api/v1/config` | 搭配樂觀鎖 `expectedVersion` 執行交易式設定更新，涵蓋 `hostsOptimize`/`sniGuard` 模式切換、`cdnCustomIPs`/`cloudflareCustomIPs` IP 驗證、經 SSRF 驗證的 `cdnSources` 廠商來源覆寫、`speedTestSchedule` 部分更新、`logging`（`logLevel`/`logFileEnabled`/`logMaxFileMB`/`logMaxBackups`）即時重設，以及 `control.allowedOrigins` 即時生效 |
| `GET` | `/api/v1/proxy/status` | 代理執行狀態、統計數據、`httpListenError` 與 `restartRequired` 旗標 |
| `GET` | `/api/v1/proxy/upstreams` | 檢視本機反向代理目前生效的 `domain -> upstream IP[]` 路由對應 |
| `GET` | `/api/v1/proxy/sni-cache` | 檢視未過期的上游 SNI 規避策略快取與到期時間 |
| `POST` | `/api/v1/proxy/start` | 啟動本機 MITM 反向代理 |
| `POST` | `/api/v1/proxy/stop` | 停止代理並在啟用時還原回環 hosts 對應（若 `modes.sniGuard` 為啟用狀態則回傳 `400 VALIDATION_FAILED`） |
| `POST` | `/api/v1/proxy/restart` | 停止並重新啟動代理以套用暫存設定 |
| `GET` | `/api/v1/ca/status` | 唯讀檢視 CA 憑證與信任存放區狀態（附短 TTL 快取，絕不建立檔案） |
| `GET` | `/api/v1/ca/cert` | 下載 PEM 格式的本機根 CA 公鑰憑證（`application/x-pem-file`） |
| `POST` | `/api/v1/ca/init` | 若本機根 CA 金鑰對不存在則明確產生 |
| `POST` | `/api/v1/ca/install` | 初始化（如不存在）並將 CA 安裝至作業系統與 Chromium NSS 信任存放區 |
| `POST` | `/api/v1/ca/remove` | 自作業系統與 Chromium NSS 信任存放區移除 CA |
| `POST` | `/api/v1/ca/rotate` | 產生全新的 Root CA 金鑰對並選擇性重新安裝 OS + NSS 信任（`{"reinstallTrust": true}`） |
| `GET` | `/api/v1/redirect/status` | 檢視本機回環 443 重新導向狀態 |
| `POST` | `/api/v1/redirect/install` | 安裝冪等的本機回環重新導向規則（Linux `iptables` / `ip6tables` / `nftables`）並發送 `redirect.updated` SSE 事件 |
| `POST` | `/api/v1/redirect/remove` | 移除本機回環重新導向規則（`iptables` / `ip6tables` / `nftables`）並發送 `redirect.updated` SSE 事件 |
| `GET` | `/api/v1/scheduler/status` | 檢視雙週期排程器狀態與近期事件 |
| `POST` | `/api/v1/scheduler/start` | 啟動排程器（支援選用執行期覆寫參數） |
| `POST` | `/api/v1/scheduler/stop` | 停止排程器 |
| `GET` | `/api/v1/cloudflare/status` | 檢視多廠商 CDN（`providers`：`cloudflare`、`fastly`、`cloudfront`、`akamai`、`gcore`、`bunny`，包含各廠商的 `source`、`origin`、`updatedAt`、`lastError`）與 Cloudflare 邊緣 IP 池中繼資料及範例 IP |
| `POST` | `/api/v1/cloudflare/refresh` | 強制重新整理所有公開 CDN 邊緣 IP 池（或指定 `?provider=<id>`）並發送 `cloudflare.updated` SSE 事件 |
| `GET` | `/api/v1/dns/resolve` | 透過 Core 的 DNS 串聯解析單一網域（`?domain=<host>&fresh=true`） |
| `POST` | `/api/v1/dns/cache/clear` | 清除已快取的正向與負向 DNS 解析記錄 |
| `GET` | `/api/v1/subscriptions` | 列出已設定的遠端雲端訂閱來源 |
| `POST` | `/api/v1/subscriptions` | 建立或更新雲端訂閱加速來源 |
| `PATCH` | `/api/v1/subscriptions/{id}` | 部分更新訂閱設定（URL、interval、autoApply、groupPrefix、enabled） |
| `DELETE` | `/api/v1/subscriptions/{id}` | 刪除訂閱（傳入 `?removeRules=false` 可保留其已匯入的規則） |
| `POST` | `/api/v1/subscriptions/{id}/preview` | 試跑擷取雲端訂閱並執行 SHA-256/Ed25519 驗證 |
| `POST` | `/api/v1/subscriptions/{id}/sync` | 自訂閱 URL 拉取雲端設定（僅限 HTTPS，支援 ETag + SHA-256 + 選用 Ed25519）並選擇性套用至本機 |
| `POST` | `/api/v1/subscriptions/sync-all` | 拉取所有已啟用的訂閱來源 |
| `GET` | `/api/v1/ip-update/status` | 檢視排程 IP 清單自動更新狀態、週期、每週期嘗試次數、間隔與近期事件 |
| `POST` | `/api/v1/ip-update/start` | 啟動排程 IP 清單自動更新背景迴圈 |
| `POST` | `/api/v1/ip-update/stop` | 停止排程 IP 清單自動更新背景迴圈 |
| `POST` | `/api/v1/ip-update/run` | 立即執行一次 IP 清單更新與設定的探測／套用嘗試 |
| `GET` | `/api/v1/speed-test/status` | 檢視排程測速狀態、週期、`applyOnSuccess`、`lastAvgKBps`/`lastMaxKBps` 與近期事件 |
| `POST` | `/api/v1/speed-test/start` | 啟動週期性排程測速背景迴圈 |
| `POST` | `/api/v1/speed-test/stop` | 停止週期性排程測速背景迴圈 |
| `POST` | `/api/v1/speed-test/run` | 啟動測速並回傳 `202`。`ruleIds` 限制 `applyOnSuccess` 的寫回範圍。以相同參數重試仍有記錄的 `requestId` 會回傳原工作，參數變更回傳 `409 PLAN_CONFLICT`，忙碌時可能回傳 `409 JOB_BUSY`。 |
| `GET` | `/api/v1/locales` | 回傳已設定／目前生效的 BCP-47 語系與支援語系列表（`en-US`、`zh-CN`、`zh-TW`、`ja-JP`） |
| `GET` | `/api/v1/doctor` | 執行唯讀系統診斷（遵循 `?lang=` 與 `Accept-Language`） |
| `GET` | `/api/v1/logs` | 查詢結構化日誌環形緩衝區（`?level=&minLevel=&component=&q=&limit=&sinceSeq=`，`limit` 上限為 2000） |
| `DELETE` | `/api/v1/logs` | 清除記憶體中的結構化日誌環形緩衝區（回傳 `{"cleared": true}` 並寫入稽核日誌） |
| `GET` | `/api/v1/logs/download` | 下載使用中或輪替後的常駐服務日誌檔案（`?file=core.log` 或 `core.log.1..20`，`text/plain`，上限 16 MiB） |
| `POST` | `/api/v1/state/reset` | 備份並重設持久化的 `state.json`，同時清除記憶體快取的探測／上游狀態 |
| `GET` | `/api/v1/audit` | 查詢結構化特權操作稽核日誌（`?limit=`） |
| `GET` | `/api/v1/support-bundle` | 匯出已經過敏感資訊遮蔽與 URL 清理的診斷支援套件 |
| `GET` | `/api/v1/metrics` | 匯出 Prometheus / OpenMetrics 純文字格式遙測指標 |
| `POST` | `/api/v1/shutdown` | 發起常駐服務優雅關閉流程 |

## 4. SSE 事件封包

在規則新增／更新、部分修補、刪除、生效的群組批次切換與規則包匯入中，`rules.updated` 事件一律送出標準化的 `RulesResponse` 負載（`{version, rules, groups}`）。`cloudflare.updated` 於明確重新整理與排程池更新時送出 `CloudflarePoolStatus`。`speedtest.event` 於排程測速啟動、停止、完成或發生錯誤時送出 `SpeedTestScheduleStatus`。`hosts.applied` 於受管套用及手動原始 hosts 寫入（`action="manual"`）時送出 `ApplyOutcome`。`proxy.started` 與 `proxy.stopped` 送出 `ProxyStatus`（包含重新啟動失敗導致原本執行中的代理停止之情形）。`redirect.updated` 於安裝或移除作業系統本機回環重新導向規則時送出 `RedirectStatus`。`job.started`、`job.progress`、`job.canceling`、`job.completed`、`job.failed` 與 `job.canceled` 事件皆以完整的 `JobSnapshot` 物件作為 `payload`。選用 `time.Time` 欄位使用 `omitzero`，未設定的時間戳記會直接省略，而不會序列化為 `0001` 年。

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

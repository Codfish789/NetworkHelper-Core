# NetworkHelper-Core

[English](../../../README.md) | [简体中文](../zh-CN/README.md) | **繁體中文** | [日本語](../ja-JP/README.md)

以純 Go 編寫的跨平台無介面網路最佳化與反 SNI 常駐服務。

## 概述

`NetworkHelper-Core` 是一個獨立的無介面 Go 常駐服務（`CGO_ENABLED=0`），提供多來源 DNS 解析、多輪並行網路探測、多廠商 CDN 邊緣 IP 最佳化、交易式 hosts 管理、故障關閉（fail-closed）本機 TLS 反向代理、排程自動化以及唯讀系統診斷功能。

它透過本機回環 HTTP+SSE、Unix 網域通訊端（Linux/macOS）以及 Windows 具名管線（Named Pipe）提供版本化的 **Control API v1**，供獨立前端介面與自動化工具整合使用。

## 工作原理

### 運作模式

透過 `modes.hostsOptimize` 與 `modes.sniGuard`，可單獨或組合啟用以下兩種模式：

| Hosts 最佳化 | SNI 防護 | 實際生效模式 | 行為說明 |
|---|---|---|---|
| **開啟** | **關閉** | `hosts_optimize` | 解析並實測候選 IP，將通過驗證且最快的 IP 直接寫入受管 hosts 區塊。不需要本機代理或根憑證（Root CA）。 |
| **關閉** | **開啟** | `sni_guard` | 僅透過本機回環 TLS 反向代理執行反 SNI 阻斷（使用偽裝或空的上游 SNI，並依據真實主機名稱驗證上游憑證）。略過延遲探測與 IP 加速。 |
| **開啟** | **開啟** | `combined` | 採用具備 SNI 規避能力的 TLS 驗證探測並排序最快的上游邊緣 IP，再由本機代理透過這些最佳化 IP 進行反 SNI 保護轉發。 |

### 解析與探測管線

1. **分級加密 DNS 串聯解析**：使用純 Go 實作的 RFC 1035 協定編解碼器解析候選 A/AAAA 紀錄，優先經由加密層級（RFC 8484 DoH 與 RFC 7858 DoT）查詢並配合 singleflight 去重、TTL 與 ECH（`HTTPS` Type 65）快取。選用的本機回環 DNS 轉發器（`dnsServer.listen`）支援 RFC 7766 TCP 連線複用、萬用字元、QUIC 抑制、無迴圈私網域名直通（`privateDomains` / `allowPrivateForward`），以及系統 DNS 自動接管與崩潰回滾（`autoConfigureSystemDns`，限回環 53 連接埠）。
2. **多廠商與自訂 CDN 邊緣 IP 池**：支援偵測並展開 8 家內建 CDN 廠商（`cloudflare`、`fastly`、`cloudfront`、`akamai`、`gcore`、`bunny`、`google-gfe`、`azure-frontdoor`）以及使用者在 `probe.cdnCustomIPs`（公網 IP/CIDR）與 `probe.cdnSources`（HTTPS 來源）中自訂的 CDN 廠商 ID（`^[a-z0-9][a-z0-9-]{1,31}$`）。
3. **多輪並行探測、實體網卡繫結與彈性網域比對**：支援選用的 `outboundInterface` 出站實體網卡繫結（`GET /api/v1/network/interfaces`，跨平台支援 `SO_BINDTODEVICE` / `IP_BOUND_IF` / `IP_UNICAST_IF`）以與 VPN/TUN 和平共存；規則支援精確網域、`*.example.com`、中間萬用字元（`cdn-*.example.com`）與線性時間 RE2 正規表達式（`re:...`）及單規則覆寫。

### 交易式 Hosts 管理與本機反 SNI 代理（嚴格單機回環）

- **交易式 Hosts 管理**：透過作業系統檔案鎖（`flock` / `LockFileEx`）序列化更新並執行原子檔案取代，寫入範圍嚴格限制於 `#networkhelper-start` 與 `#networkhelper-end` 標記之間。支援選用的雙堆疊回環寫入（`hosts.dualStackLoopback: true` 同時輸出 `loopbackIP` 與 `::1` 並盡力啟動 `[::1]` 代理監聽），亦提供先預覽後提交、不可變基準備份、歷史備份及多作業系統 DNS 快取清除。
- **故障關閉本機 TLS 反向代理與正向代理**：
  - **反向代理（`proxy.listen`、`proxy.httpListen`、`proxy.extraPorts`）**：僅繫結本機回環介面（最多追加 8 個回環 HTTPS 連接埠），支援 `auto` / `ech`（原生 TLS 1.3 RFC 9460 加密 ClientHello，含自動重試與回退）/ `real` / `random` / `empty` / `fragment` / `passthrough` 策略並完整保留 HTTP/2 Trailer。
  - **本機 QUIC 阻斷（`proxy.blockQuic`）**：選用繫結回環 UDP 連接埠丟棄本機 QUIC 封包，促使瀏覽器迅速回退至 TCP/443。
  - **本機正向代理（`proxy.forwardListen`）**：選用雙協定回環監聽器，自動處理 HTTP `CONNECT` 與 SOCKS5（`CONNECT` IPv4/網域/IPv6），強制允許清單與 SSRF 公網 IP 檢查、複用 Core 最佳化上游 IP 表並對 HTTPS 執行零 MITM SNI 分片。
  - **CA 信任管理**：支援按需產生、輪替 Root CA，安裝至作業系統與 Chromium NSS（Windows 非提權自動回退至 `CurrentUser\Root`），匯出合併系統根憑證與本地 CA 的憑證包（`GET /api/v1/ca/bundle`），並提供 Firefox 企業原則一鍵原子套用／移除（`POST /api/v1/ca/firefox-policy/apply`、`/remove`）。

### 控制平面、診斷、遙測與自動化

- **多傳輸通道 Control API v1**：於本機回環 HTTP+SSE、Unix 網域通訊端（`0700`/`0600` + `SO_PEERCRED`）及 Windows 具名管線（顯式 SDDL DACL + 擁有者 SID 驗證）提供完全一致的協定。
- **診斷、即時遙測與歷史趨勢**：提供單網域端到端診斷（`POST /api/v1/diagnostics/domain`，含 5 秒 DNS 回退與 `HTTPS`(65) ECH 偵測）、有界即時代理網域流量統計（`GET` / `DELETE /api/v1/proxy/stats`）、200 點持久化探測歷史（`GET /api/v1/diagnostics/history`）、`doctor` VPN/TUN/Clash 衝突偵測（`vpn-conflict`）與擴展 Prometheus OpenMetrics 指標。
- **多格式規則匯入、訂閱、無介面告警與設定遷移**：`POST /api/v1/rules/import` 自動辨識 CloudPack YAML/JSON、Clash/Mihomo、Hosts、Geosite 與純網域清單；提供具冷卻去抖與 SSRF 防護的無介面告警（`webhook`、`telegram`、`gotify`、`bark`，含 `POST /api/v1/alerts/test`）、HTTPS 雲端訂閱（ETag / SHA-256 / Ed25519）、定時 IP 更新與測速，以及自動 `config.yaml` Schema 遷移（`schemaVersion: 2`）。

## 使用方式

### CLI 指令

```bash
# 執行 Control API 常駐服務（省略子指令時預設為 serve）
networkhelper-core serve --data-dir ./data --mode user --control-listen 127.0.0.1:35566

# 搭配 IPC 通訊端或 Windows 具名管線執行
networkhelper-core serve --data-dir ./data --control-ipc /run/networkhelper/core.sock
networkhelper-core serve --data-dir ./data --control-ipc '\\.\pipe\networkhelper-core'

# 執行唯讀系統診斷（純文字或 JSON 格式）
networkhelper-core doctor --data-dir ./data --lang zh-TW
networkhelper-core doctor --data-dir ./data --json

# 不啟動常駐服務即驗證 config.yaml
networkhelper-core config-check --data-dir ./data --lang zh-TW

# 顯示版本與建置中繼資料
networkhelper-core version
```

主要參數：

- `--data-dir`：執行階段資料目錄（預設為 `NETWORKHELPER_DATA_DIR` 或作業系統使用者設定目錄）。
- `--mode`：`serve` 的執行模式，可選 `user`（預設）或 `service`。
- `--control-listen`：控制 API 的 HTTP 監聽位址（例如 `127.0.0.1:35566`；僅使用 IPC 時可設為 `off`）。
- `--control-ipc`：Unix 網域通訊端路徑（Linux/macOS）或具名管線路徑（Windows）。
- `--lang`：`doctor` 與 `config-check` 的輸出語言（`auto`、`en-US`、`zh-CN`、`zh-TW`、`ja-JP`）。

### 權限與執行階段資料檔案

- **權限需求**：`doctor` 與 `config-check` 嚴格為唯讀操作，絕不需要提升權限。修改系統 hosts 檔案、安裝／移除作業系統 Root CA 信任、繫結特權連接埠 `443` 或管理 Linux 本機回環重新導向，則需要系統管理員、root 或系統服務權限。
- **執行階段資料檔案**（存放於 `--data-dir` 下，並套用私密權限／ACL）：
  - `config.yaml`：持久化常駐服務設定檔。
  - `rules.yaml`：自訂規則與內建規則的稀疏覆寫設定。
  - `state.json`：持久化執行狀態與最近一次探測／套用中繼資料。
  - `core-endpoint.json`：`serve` 執行期間寫入的暫時性連線探索描述檔，於優雅結束時自動移除。
  - `logs/core.log`：依大小輪替的結構化常駐服務日誌檔。

### 規則更新、對應與重試

- 從 `GET /api/v1/snapshot` 讀取 `rulesVersion`，編輯規則時以 `expectedVersion` 送出。省略的欄位維持原值，`clearTlsCheck: true` 或 `tlsCheck: null` 會恢復全域 TLS 設定。版本衝突回傳 HTTP 409。
- 套用預設時向 `POST /api/v1/rules/selection` 送出 `expectedVersion` 與非空的 `enabledRuleIds` 清單。Core 先驗證所有 ID，再一次儲存。群組名稱區分大小寫，`*` 保留給明確的全選操作。
- 還原自訂規則時，向 `POST /api/v1/rules/restore` 傳送 `expectedVersion` 和非空的 `rules` 陣列。整批只計一次寫入，全部成功或維持原狀，無法覆寫內建或訂閱規則。
- `hosts.entryCount` 統計靜態項目，`hosts.dynamicEntryCount` 統計已生效的動態模式。還原對應會清除兩者，監聽器與排程繼續執行。測速重試時沿用同一 `requestId` 與參數，指定規則時只寫回選取範圍。
- `outboundInterface` 最長 64 個 UTF-8 位元組。繫結網卡的探測會略過 ICMP 評分，系統解析器與私網 DNS 轉送繼續使用平台路由。`re:` 後的 RE2 表示式最長 128 個 UTF-8 位元組，文字匯入時每行只放一條。

## 從原始碼編譯

### 環境需求

- **Go 1.27+**（純 Go，`CGO_ENABLED=0`，不需要 C 工具鏈）。

### Linux / macOS

```bash
make build   # 編譯靜態執行檔至 bin/networkhelper-core
make check   # 執行 go vet 與完整測試套件
make dist    # 交叉編譯 linux/windows/darwin（amd64 與 arm64）至 dist/
```

### Windows (PowerShell)

```powershell
.\build.ps1 -Target build   # 編譯靜態執行檔至 bin/networkhelper-core.exe
.\build.ps1 -Target check   # 執行 go vet 與完整測試套件
.\build.ps1 -Target dist    # 交叉編譯 linux/windows/darwin（amd64 與 arm64）至 dist/
```

## 文件與授權條款

- [架構概覽](ARCHITECTURE.md)
- [Control API v1 規格](PROTOCOL_V1.md)
- [OpenAPI v1 Schema](../../../api/openapi-v1.yaml)
- [資安政策](SECURITY.md)
- 本專案採用 **MIT + NO CLAUDE License**（`MITNC-1.0` / `LicenseRef-MITNC-1.0`）授權條款。詳見 [LICENSE](../../../LICENSE)。

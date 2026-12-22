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

1. **分級加密 DNS 串聯解析**：使用純 Go 實作的 RFC 1035 協定編解碼器解析候選 A/AAAA 紀錄，優先經由加密層級（RFC 8484 DoH 與 RFC 7858 DoT，支援提前結束的法定人數機制）查詢，必要時回退至公開 UDP DNS 與選用的系統解析器，並搭配 singleflight 去重與 TTL 快取。
2. **多廠商 CDN 邊緣 IP 池**：偵測並展開 6 家 CDN 廠商（`Cloudflare`、`Fastly`、`AWS CloudFront`、`Akamai`、`Gcore`、`Bunny CDN`）的邊緣 IP 候選集合，結合內建網段、具磁碟快取的 HTTPS 即時公開來源擷取，以及使用者自訂 IP 覆寫。
3. **多輪並行探測**：並行執行 TCP 連線、選用 ICMP、TLS-SNI 憑證／交握驗證與選用 HTTPS 下載吞吐量基準測試。能偵測由本機 TUN 介面偽造的 TCP 交握（本機 TUN 在抵達遠端邊緣節點前即終止 TCP），並改以真實遠端 TLS 交握 RTT 排序候選節點，而非失真的本機 TCP 延遲。

### 交易式 Hosts 管理與本機反 SNI 代理

- **交易式 Hosts 管理**：透過作業系統檔案鎖（`flock` / `LockFileEx`）序列化更新並執行原子檔案取代，寫入範圍嚴格限制於 `#networkhelper-start` 與 `#networkhelper-end` 標記之間。互動式套用遵循「先預覽後提交（Preview-then-Commit）」流程，一次性計畫綁定設定版本、規則版本與 hosts 摘要，並提供不可變的初始基準備份、帶時間戳記的歷史備份及多作業系統 DNS 快取清除。
- **故障關閉本機 TLS 反向代理**：僅繫結本機回環介面，將允許清單中的網域透過上游 SNI 規避策略（`auto` / `real` / `random` / `empty` / `fragment`）轉發至上游，同時嚴格針對真實目標主機名稱驗證上游 TLS 憑證。未符合 SNI 的連線將以原始 TCP 通道透傳，不進行 TLS 終止。支援按需產生、輪替 Root CA，並安裝至作業系統與 Chromium NSS 信任存放區。

### 控制平面與自動化

- **多傳輸通道 Control API v1**：於以下傳輸通道提供完全一致的 HTTP/1.1 JSON + SSE 協定：
  - **本機回環 HTTP+SSE**：常數時間 Bearer 權杖驗證、一次性 30 秒 SSE 票證、回環 `Host` 標頭強制檢查，以及 `Origin` / `Sec-Fetch-Site` 來源檢查。
  - **Unix 網域通訊端（Linux/macOS）**：`0700` 上層目錄權限、`0600` 通訊端權限，以及 `SO_PEERCRED` / `LOCAL_PEERCRED` 對端 UID 驗證。
  - **Windows 具名管線**：明確 SDDL DACL（僅允許 `SYSTEM`、`BUILTIN\Administrators` 與 `OWNER RIGHTS (OW)`）、拒絕遠端用戶端連線，以及用戶端的伺服器擁有者 SID 驗證。
- **訂閱、排程與可觀測性**：支援僅限 HTTPS 的雲端規則／IP 訂閱（支援 ETag、SHA-256 及選用 Ed25519 簽章驗證）；支援排程 IP 清單自動更新與週期性吞吐量測速；提供經敏感資訊遮蔽的結構化日誌（環形緩衝區、依大小輪替的私密日誌檔、稽核日誌、去識別化診斷支援套件與 Prometheus 指標）。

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

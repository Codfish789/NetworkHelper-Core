# NetworkHelper-Core 架構概覽

[English](../../ARCHITECTURE.md) | [简体中文](../zh-CN/ARCHITECTURE.md) | **繁體中文** | [日本語](../ja-JP/ARCHITECTURE.md)

`NetworkHelper-Core` 是 NetworkHelper 的無介面核心常駐服務。它負責所有網路連線、探測、DNS 解析、hosts 交易管理、本機 TLS 反向代理、CA／信任存放區管理、排程與狀態持久化，並向解耦的用戶端（`NetworkHelper-Desktop`、`NetworkHelper-TUI` 及自動化腳本）提供嚴格版本化的控制平面 API（`v1`）。

## 運作模式

- **Hosts 最佳化（`hosts_optimize`）**：探測候選位址並將通過驗證且最快的 IP 直接寫入受管 hosts 區塊。
- **SNI 防護（`sni_guard`）**：僅透過本機回環 TLS 代理執行反 SNI 阻斷，不進行延遲探測或上游 IP 最佳化。
- **組合模式（`combined`）**：以具備 SNI 規避能力的 TLS 驗證執行延遲最佳化以建立排序後的上游邊緣 IP，接著透過本機反 SNI 代理經由這些最快 IP 轉發流量。

## 分層相依圖（嚴格無循環）

```
cmd/networkhelper-core        組合根與無介面常駐服務旗標
        │
        ▼
internal/control              基於 Loopback/UDS/NamedPipe 的 HTTP/1.1 + SSE Control API v1
        │
        ▼
internal/runtime              常駐服務介面、作業編排器、預覽規劃器、
        │                     管線、排程器、EventBus、LogRing、Doctor
        ├──► internal/dns/{wire,resolver}   RFC 1035 編解碼器 + DoH/DoT/UDP/系統解析器串聯
        ├──► internal/netprobe              TCP/ICMP/TLS/SNI/吞吐量/評分器/多 CDN IP 池
        ├──► internal/hosts                 受管標記區塊、備份、多作業系統 DNS 快取清除
        ├──► internal/proxy                 本機回環 MITM 代理、SNI 規避、CA 輪替、OS/NSS 信任管理
        ├──► internal/redirect              Linux 本機回環連接埠重新導向（nftables/iptables）
        ├──► internal/catalog               內嵌宣告式 builtin.yaml + 修補/規則包/訂閱存放區
        ├──► internal/audit                 私密 JSONL 特權操作稽核日誌記錄器
        ├──► internal/redact                面向日誌/稽核/支援套件的遞迴敏感資訊遮蔽器
        ├──► internal/i18n                  內嵌 BCP-47 在地化語言目錄
        ├──► internal/netguard              對外僅限 HTTPS 的 SSRF 防護與 RFC 1035 主機名稱驗證器
        └──► internal/config                YAML 設定、驗證與熱重載快照
                │
                ▼
        internal/storage/{lock,atomic,state}  OS 檔案鎖、原子寫入、版本化狀態儲存
        internal/platform                     跨平台 IPC、子行程視窗隱藏、單一執行個體鎖
        pkg/api/v1                            共用版本化 API DTO、錯誤型別、Go 用戶端 SDK
```

## 關鍵設計不變量

1. **零 UI 相依性**：本程式碼庫中不存在任何 GUI、系統匣、TUI、瀏覽器啟動器或 Web 前端資源。
2. **副作用前的安全閘門**：
   - 本機回環 hosts 模式要求代理監聽器處於活躍且最新狀態。
   - 遭 SNI 阻斷的規則絕不會以無法使用的 IP 汙染 hosts 檔案。
   - 預覽計畫綁定 `configVersion`、`rulesVersion` 與 `hostsDigest`，並於取得作業系統 hosts 檔案鎖後驗證通過才會寫入。
3. **純 Go 跨平台編譯**：在 `CGO_ENABLED=0` 下可順利編譯適用於 `linux`、`windows` 與 `darwin`（`amd64` / `arm64`）的執行檔。
4. **並行與資源預算**：
   - 全域信號量限制探測並行數量。
   - singleflight 針對並行 DNS 查詢進行去重。
   - 代理嚴格實施 `maxConnections`、閒置逾時、HTTP/1.x 標頭預算與上限 512 筆的 LRU 葉憑證快取。
   - 環形緩衝事件匯流排與日誌佇列絕不會因緩慢消費者而阻塞工作協程。

# 資安政策

[English](../../../SECURITY.md) | [简体中文](../zh-CN/SECURITY.md) | **繁體中文** | [日本語](../ja-JP/SECURITY.md)

## 架構安全邊界

`NetworkHelper-Core` 以嚴格的縱深防禦不變量運作：

1. **僅限本機回環的資料平面與控制平面**：
   - Control HTTP/SSE 監聽器預設僅繫結本機回環介面（`127.0.0.1`、`::1`、`localhost`），強制檢查回環 `Host` 標頭，驗證 `Origin` 與 `Sec-Fetch-Site` Fetch Metadata，要求常數時間 Bearer 權杖驗證（或一次性 30 秒 SSE 票證），並拒絕未驗證的外部繫結。當明確啟用 `control.allowExternal=true` 時，CORS 必須明確指定 `control.allowedOrigins`。
   - Unix 網域通訊端強制實施私密目錄權限（`0700`）、`0600` 通訊端權限、解除連結前的活躍通訊端檢查，以及 `SO_PEERCRED` / `LOCAL_PEERCRED` 對端 UID 驗證。
   - Windows 具名管線強制實施明確 SDDL DACL（僅允許 `SYSTEM`、`Administrators` 與 `OWNER RIGHTS (OW)`）、`FILE_FLAG_FIRST_PIPE_INSTANCE`、`PIPE_REJECT_REMOTE_CLIENTS` 以及匿名用戶端 SQOS 旗標。
2. **故障關閉（Fail-Closed）MITM 反向代理與對外 SSRF 防護**：
   - 選用的本機反向代理嚴格繫結本機回環位址，驗證具體的 RFC 1035 SNI 主機名稱（即使在 `allowAll=true` 下亦拒絕 IP 字面值與萬用字元），嚴格限制 HTTP/1.x 標頭／讀取預算，於 WebSocket 升級時驗證上游 `101 Switching Protocols` 回應，並將非允許清單流量以原始 TCP 透傳而不終止 TLS。
   - 所有遠端擷取（雲端訂閱、規則包匯入、CDN 邊緣 IP 來源、自訂 IP 來源與測速探測）均強制使用僅限 HTTPS 的 URL、封鎖 `https:// -> http://` 重新導向降級，並透過 `netguard.IsRoutablePublicIP` 驗證每一個解析出來的撥號 IP。
3. **私鑰與檔案系統完整性**：
   - 唯讀狀態查詢絕不會產生 Root CA 私鑰，且可透過 `POST /api/v1/ca/rotate` 輪替金鑰。
   - 交易式檔案寫入（`config.yaml`、`rules.yaml`、`subscriptions.yaml`、`state.json`、`audit.jsonl`、`control.secret`）拒絕符號連結／重新剖析點，透過作業系統檔案鎖（`flock` / `LockFileEx`）序列化跨行程存取，並強制執行私密檔案 ACL／權限模式。
4. **防範不受信任的反序列化與 DoS**：
   - 規則包強制限制負載大小（4 MiB）、規則總數（4096）、YAML 巢狀深度（32）以及節點展開上限（100,000）。

## 回報資安漏洞

請透過本程式碼庫的 GitHub Security Advisories 私下回報安全問題，並提供重現步驟、作業系統／架構與受影響版本。在問題修復前，請勿公開揭露漏洞細節。

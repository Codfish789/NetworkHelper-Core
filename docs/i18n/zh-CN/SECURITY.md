# 安全策略

[English](../../../SECURITY.md) | **简体中文** | [繁體中文](../zh-TW/SECURITY.md) | [日本語](../ja-JP/SECURITY.md)

## 架构安全边界

`NetworkHelper-Core` 遵循严格的纵深防御不变量运行：

1. **仅限本地回环的数据平面与控制平面**：
   - Control HTTP/SSE 监听器默认仅绑定本地回环接口（`127.0.0.1`、`::1`、`localhost`），强制校验回环 `Host` 请求头，验证 `Origin` 与 `Sec-Fetch-Site` Fetch Metadata，要求常量时间 Bearer 令牌鉴权（或一次性 30 秒 SSE 票据），并拒绝未鉴权的外部绑定。当显式启用 `control.allowExternal=true` 时，CORS 必须显式配置 `control.allowedOrigins`。
   - Unix 域套接字强制执行私有目录权限（`0700`）、`0600` 套接字权限、解除链接前的活跃套接字检查，以及 `SO_PEERCRED` / `LOCAL_PEERCRED` 对端 UID 校验。
   - Windows 命名管道强制执行显式 SDDL DACL（仅允许 `SYSTEM`、`Administrators` 与 `OWNER RIGHTS (OW)`）、`FILE_FLAG_FIRST_PIPE_INSTANCE`、`PIPE_REJECT_REMOTE_CLIENTS` 以及匿名客户端 SQOS 标志。
2. **故障关闭（Fail-Closed）MITM 反向代理与出站 SSRF 防护**：
   - 可选本地反向代理严格绑定本地回环地址，校验具体的 RFC 1035 SNI 主机名（即使在 `allowAll=true` 下也拒绝 IP 字面量与通配符），严格限制 HTTP/1.x 头部/读取预算，在 WebSocket 升级时验证上游 `101 Switching Protocols` 响应，并将非白名单流量以原始 TCP 透传而不终结 TLS。
   - 所有远端拉取请求（云端订阅、规则包导入、CDN 边缘 IP 源、自定义 IP 源与测速探测）均强制使用 HTTPS URL、阻断 `https:// -> http://` 重定向降级，并基于 `netguard.IsRoutablePublicIP` 校验每一个解析得到的拨号 IP。
3. **私钥与文件系统完整性**：
   - 只读状态查询绝不会触发 Root CA 私钥生成，且支持通过 `POST /api/v1/ca/rotate` 轮换密钥。
   - 事务性文件写入（`config.yaml`、`rules.yaml`、`subscriptions.yaml`、`state.json`、`audit.jsonl`、`control.secret`）拒绝符号链接/重解析点，通过操作系统文件锁（`flock` / `LockFileEx`）串行化跨进程访问，并强制施加私有文件 ACL/权限模式。
4. **防范不可信反序列化与 DoS**：
   - 规则包严格执行负载体积（4 MiB）、规则数量（4096）、YAML 嵌套深度（32）以及节点展开数量（100,000）上限。

## 报告安全漏洞

请通过本仓库的 GitHub Security Advisories 私密报告安全问题，并在报告中附上复现步骤、操作系统/架构及受影响版本。在漏洞修复前，请勿公开披露细节。

# NetworkHelper Control API v1 规范

[English](../../PROTOCOL_V1.md) | **简体中文** | [繁體中文](../zh-TW/PROTOCOL_V1.md) | [日本語](../ja-JP/PROTOCOL_V1.md)

协议版本：`1.0`  
Content-Type：`application/json; charset=utf-8`（事件流：`text/event-stream`）  
机器可读 Schema：[api/openapi-v1.yaml](../../../api/openapi-v1.yaml)

## 1. 传输通道与安全机制

`NetworkHelper-Core` 通过一种或多种本地传输通道提供完全一致的 HTTP/1.1 REST + SSE 协议：

1. **本地回环 HTTP**（`--control-listen 127.0.0.1:35566`）
   - 默认拒绝绑定非回环地址（如 `0.0.0.0`、局域网 IP）。
   - 强制校验回环 `Host` 请求头（防范 DNS 重绑定攻击）。
   - 除 `/api/v1/healthz` 外，所有路由均强制要求 `Authorization: Bearer <secret>`（常量时间比较）；`/api/v1/events` 与 `/api/v1/logs/stream` 还支持一次性 30 秒 `?ticket=` 票据。
   - 强制执行 `Sec-Fetch-Site` 跨站拒绝、严格 `Origin` 匹配（启用 `control.allowExternal=true` 时必须显式配置 `control.allowedOrigins`），以及针对浏览器变更请求的 `X-NH-Control: 1` 头检查。
2. **Unix 域套接字**（Linux/macOS 上 `--control-ipc /run/networkhelper/core.sock`）
   - 套接字目录权限为 `0700`，套接字文件权限为 `0600`。
   - 服务端与 SDK 客户端（`pkg/api/v1`）均校验对端凭据（`SO_PEERCRED` / `LOCAL_PEERCRED`），确保匹配允许的 UID（所有者或 root）。
3. **Windows 命名管道**（`--control-ipc \\.\pipe\networkhelper-core`）
   - 使用显式 SDDL DACL 创建，仅授权 `SYSTEM`、`BUILTIN\Administrators` 与 `OWNER RIGHTS (OW)`。
   - 启用 `PIPE_REJECT_REMOTE_CLIENTS` 以阻止 SMB/网络远程客户端。
   - SDK 客户端（`pkg/api/v1`）在调用 `CreateFile` 后立即校验管道服务端所有者 SID（`SY`、`BA` 或当前用户），防范本地管道抢占。

## 2. 错误响应结构

所有 `4xx` / `5xx` 响应均返回如下结构：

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

### 标准错误码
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

## 3. 接口端点

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET` | `/api/v1/healthz` | 最小存活探针（`{"status":"ok"}`） |
| `GET` | `/api/v1/info` | 核心版本、构建元数据、协议版本、实例 ID、能力集与解析后的路径 |
| `GET` | `/api/v1/snapshot` | 完整原子运行态快照（当前运行模式 `hostsOptimize`/`sniGuard`/`effectiveMode`、各版本号、配置、规则、分组、订阅、hosts、代理、dnsServer、CA、重定向、调度器、ipAutoUpdate、speedTestSchedule、cloudflare、logging、活跃作业、最近结果、事件游标） |
| `POST` | `/api/v1/events/ticket` | 签发一次性 30 秒 SSE 鉴权票据（`ticket`、`expiresAt`） |
| `GET` | `/api/v1/events` | SSE 事件流（支持 `?cursor=N` 或 `Last-Event-ID`，可选 `?includeLogs=false` 过滤 `log.entry`，使用 Bearer 请求头或一次性 `?ticket=` 鉴权）。若游标落后于环形缓冲区则会下发 `resync_required` |
| `GET` | `/api/v1/logs/stream` | 独立日志专用 SSE 事件流（支持 `?cursor=N` 或 `Last-Event-ID` 及 Bearer/一次性 `?ticket=`），与主控制面 `EventBus` 隔离 |
| `GET` | `/api/v1/jobs` | 列出近期异步作业 |
| `GET` | `/api/v1/jobs/{id}` | 获取指定作业的快照及终态报告 |
| `POST` | `/api/v1/jobs/probe` | 启动探测作业（`requestId`、`ruleIds`、`fresh`、`withSpeed`） |
| `POST` | `/api/v1/jobs/health` | 启动健康检查作业（`requestId`） |
| `POST` | `/api/v1/jobs/resolvers` | 基准测试 DNS 解析器（`requestId`、`domain`） |
| `POST` | `/api/v1/jobs/{id}/cancel` | 优雅取消正在运行的作业 |
| `POST` | `/api/v1/apply/previews` | 启动异步预览作业；终态报告包含一次性 `planId`（有效期 5 分钟）与精确 hosts 差异 |
| `GET` | `/api/v1/apply/previews/{planId}` | 查看已存储的预览计划 |
| `POST` | `/api/v1/apply/previews/{planId}/commit` | 在操作系统 hosts 锁保护下原子提交预览计划，并校验版本号与 hosts 摘要 |
| `POST` | `/api/v1/hosts/apply` | 直接执行探测并应用作业（适用于 CLI/自动化/调度器；传入 `force=true` 可跳过大幅回撤保护） |
| `GET` | `/api/v1/hosts/raw` | 读取系统原始 hosts 文件内容、可写性、大小及 SHA-256 摘要，用于手动编辑 |
| `PUT` | `/api/v1/hosts/raw` | 校验语法及受管区块标记，针对已有 hosts 文件强制要求 `expectedDigest`（缺失或格式无效返回 `400 VALIDATION_FAILED`，发生漂移返回 `409 VERSION_CONFLICT`），按需备份并刷新 DNS，原子写入原始 hosts（`action="manual"`） |
| `GET` | `/api/v1/hosts/backups` | 列出保留的带时间戳 hosts 备份以及不可变的 `hosts.initial.bak` 基线备份，支持按时间点回滚 |
| `GET` | `/api/v1/hosts/backups/{backupId}` | 读取指定保留 hosts 备份快照的原始内容与元数据（`HostsBackupDocument`） |
| `POST` | `/api/v1/hosts/flush` | 立即刷新操作系统 DNS 解析缓存（`FlushResult`） |
| `POST` | `/api/v1/hosts/restore` | 恢复 hosts（`fromBackup`，或 `restoreInitial=true` 恢复不可变 `hosts.initial.bak`）、刷新 DNS 并更新状态 |
| `POST` | `/api/v1/hosts/restore/{backupId}` | 按 ID 恢复指定的带时间戳 hosts 备份 |
| `GET` | `/api/v1/rules` | 列出合并后的生效规则与分组 |
| `POST` | `/api/v1/rules` | 新增或更新完整的自定义/覆盖规则 |
| `PATCH` | `/api/v1/rules/{id}` | 传入 `expectedVersion` 可拒绝过期编辑。省略 `tlsCheck` 保留原值，发送 `tlsCheck: null` 或 `clearTlsCheck: true` 恢复继承。 |
| `DELETE` | `/api/v1/rules/{id}` | 删除自定义规则或对内置规则写入墓碑标记 |
| `POST` | `/api/v1/rules/{id}/reset` | 清除单条内置规则的稀疏覆盖或墓碑，恢复其默认定义 |
| `POST` | `/api/v1/rules/reset-builtins` | 清除所有内置规则的覆盖层与墓碑（保留用户自定义与订阅规则） |
| `POST` | `/api/v1/rules/group-toggle` | 批量启用/禁用指定分组中的全部规则（传入 `group="*"` 可原子切换所有规则；对未修改的内置规则仅写入稀疏 `{id, enabled}` 覆盖层，无变更时直接短路返回） |
| `POST` | `/api/v1/rules/selection` | 使用 `expectedVersion` 一次性保存非空 `enabledRuleIds`。未知 ID 会被拒绝，分组名区分大小写。 |
| `POST` | `/api/v1/rules/restore` | 使用 `expectedVersion` 整批恢复本地自定义 `rules`，禁止覆盖内置或订阅规则，拒绝重复 ID 和空批次。版本过期返回 `409 VERSION_CONFLICT`。整批计一次写入，请求上限 5 MiB，单条 512 KiB，覆盖层共 16,384 条。 |
| `POST` | `/api/v1/rules/import` | 导入 YAML/JSON 规则包（支持原始负载或 URL；严格执行节点数与 8 MiB 展开标量 DoS 预算、可选 `expectedSha256`/`ed25519PublicKey`/`signature` 校验、剥离伪造的 `subscriptionId`，除非 `allowOverwrite=true` 否则保护内置规则） |
| `GET` | `/api/v1/rules/export` | 将当前生效规则导出为 YAML |
| `GET` | `/api/v1/config` | 获取生效配置与当前 `configVersion` |
| `PATCH` | `/api/v1/config` | 基于乐观锁 `expectedVersion` 的事务性配置更新，支持 `hostsOptimize`/`sniGuard` 模式开关、`cdnCustomIPs`/`cloudflareCustomIPs` IP 校验、经 SSRF 校验的 `cdnSources` 厂商源覆盖、`speedTestSchedule` 局部更新、`logging`（`logLevel`/`logFileEnabled`/`logMaxFileMB`/`logMaxBackups`）热更新，以及 `control.allowedOrigins` 实时生效 |
| `GET` | `/api/v1/proxy/status` | 获取代理运行状态、统计信息、`httpListenError` 及 `restartRequired` 标记 |
| `GET` | `/api/v1/proxy/upstreams` | 查看本地反向代理当前生效的 `domain -> upstream IP[]` 路由映射 |
| `GET` | `/api/v1/proxy/sni-cache` | 查看未过期的上游 SNI 规避策略缓存及过期时间 |
| `POST` | `/api/v1/proxy/start` | 启动本地 MITM 反向代理 |
| `POST` | `/api/v1/proxy/stop` | 停止代理并在需要时还原回环 hosts 映射（当 `modes.sniGuard` 启用时返回 `400 VALIDATION_FAILED`） |
| `POST` | `/api/v1/proxy/restart` | 停止并重启代理以应用暂存配置 |
| `GET` | `/api/v1/ca/status` | 只读检查 CA 证书与信任库状态（带短 TTL 缓存，绝不创建文件） |
| `GET` | `/api/v1/ca/cert` | 下载 PEM 格式的本地根 CA 公钥证书（`application/x-pem-file`） |
| `POST` | `/api/v1/ca/init` | 若本地根 CA 密钥对不存在则显式生成 |
| `POST` | `/api/v1/ca/install` | 初始化（如不存在）并将 CA 安装至操作系统与 Chromium NSS 信任库 |
| `POST` | `/api/v1/ca/remove` | 从操作系统与 Chromium NSS 信任库移除 CA |
| `POST` | `/api/v1/ca/rotate` | 生成全新的 Root CA 密钥对，并可选重新安装 OS + NSS 信任（`{"reinstallTrust": true}`） |
| `GET` | `/api/v1/redirect/status` | 查看本地回环 443 端口重定向状态 |
| `POST` | `/api/v1/redirect/install` | 安装幂等的回环重定向规则（Linux `iptables` / `ip6tables` / `nftables`），并发送 `redirect.updated` SSE 事件 |
| `POST` | `/api/v1/redirect/remove` | 移除回环重定向规则（`iptables` / `ip6tables` / `nftables`），并发送 `redirect.updated` SSE 事件 |
| `GET` | `/api/v1/scheduler/status` | 查看双周期调度器状态与近期事件 |
| `POST` | `/api/v1/scheduler/start` | 启动调度器（支持可选运行时覆盖参数） |
| `POST` | `/api/v1/scheduler/stop` | 停止调度器 |
| `GET` | `/api/v1/cloudflare/status` | 查看多厂商 CDN（`providers`：`cloudflare`、`fastly`、`cloudfront`、`akamai`、`gcore`、`bunny`，含各厂商的 `source`、`origin`、`updatedAt`、`lastError`）与 Cloudflare 边缘 IP 池元数据及示例 IP |
| `POST` | `/api/v1/cloudflare/refresh` | 强制刷新所有公开 CDN 边缘 IP 池（或指定 `?provider=<id>`），并发送 `cloudflare.updated` SSE 事件 |
| `GET` | `/api/v1/dns/resolve` | 通过 Core 的 DNS 级联解析单个域名（`?domain=<host>&fresh=true`） |
| `POST` | `/api/v1/dns/cache/clear` | 清空已缓存的正向与负向 DNS 解析记录 |
| `GET` | `/api/v1/subscriptions` | 列出已配置的远程云端订阅源 |
| `POST` | `/api/v1/subscriptions` | 创建或更新云端订阅加速源 |
| `PATCH` | `/api/v1/subscriptions/{id}` | 局部更新订阅配置（URL、interval、autoApply、groupPrefix、enabled） |
| `DELETE` | `/api/v1/subscriptions/{id}` | 删除订阅（传入 `?removeRules=false` 可保留其已导入的规则） |
| `POST` | `/api/v1/subscriptions/{id}/preview` | 演练拉取云端订阅并执行 SHA-256/Ed25519 校验 |
| `POST` | `/api/v1/subscriptions/{id}/sync` | 从订阅 URL 拉取云端配置（仅限 HTTPS，支持 ETag + SHA-256 + 可选 Ed25519）并按需应用至本地 |
| `POST` | `/api/v1/subscriptions/sync-all` | 拉取所有已启用的订阅源 |
| `GET` | `/api/v1/ip-update/status` | 查看定时 IP 列表自动更新状态、周期、单周期尝试次数、间隔及近期事件 |
| `POST` | `/api/v1/ip-update/start` | 启动定时 IP 列表自动更新后台循环 |
| `POST` | `/api/v1/ip-update/stop` | 停止定时 IP 列表自动更新后台循环 |
| `POST` | `/api/v1/ip-update/run` | 立即执行一次 IP 列表刷新与预设的探测/应用尝试 |
| `GET` | `/api/v1/speed-test/status` | 查看定时测速状态、周期、`applyOnSuccess`、`lastAvgKBps`/`lastMaxKBps` 及近期事件 |
| `POST` | `/api/v1/speed-test/start` | 启动周期性定时测速后台循环 |
| `POST` | `/api/v1/speed-test/stop` | 停止周期性定时测速后台循环 |
| `POST` | `/api/v1/speed-test/run` | 启动测速并返回 `202`。`ruleIds` 限制 `applyOnSuccess` 的写回范围。相同参数重试仍在记录中的 `requestId` 返回原任务，参数变化返回 `409 PLAN_CONFLICT`，任务忙时可返回 `409 JOB_BUSY`。 |
| `GET` | `/api/v1/locales` | 返回已配置/当前生效的 BCP-47 语言及受支持的语言列表（`en-US`、`zh-CN`、`zh-TW`、`ja-JP`） |
| `GET` | `/api/v1/doctor` | 执行只读系统诊断（遵循 `?lang=` 参数与 `Accept-Language` 请求头） |
| `GET` | `/api/v1/logs` | 查询结构化日志环形缓冲区（支持 `?level=&minLevel=&component=&q=&limit=&sinceSeq=`，`limit` 上限为 2000） |
| `DELETE` | `/api/v1/logs` | 清空内存中的结构化日志环形缓冲区（返回 `{"cleared": true}` 并记录审计日志） |
| `GET` | `/api/v1/logs/download` | 下载活跃或轮转后的守护进程日志文件（`?file=core.log` 或 `core.log.1..20`，`text/plain`，上限 16 MiB） |
| `POST` | `/api/v1/state/reset` | 备份并重置持久化的 `state.json`，同时清空内存缓存的探测/上游状态 |
| `GET` | `/api/v1/audit` | 查询结构化特权操作审计日志（`?limit=`） |
| `GET` | `/api/v1/support-bundle` | 导出已执行敏感信息脱敏与 URL 清洗的诊断支持包 |
| `GET` | `/api/v1/metrics` | 导出 Prometheus / OpenMetrics 文本格式监控指标 |
| `POST` | `/api/v1/shutdown` | 触发守护进程优雅关闭 |

## 4. SSE 事件结构

在规则新增/更新、局部修补、删除、生效的分组批量切换以及规则包导入场景中，`rules.updated` 事件始终发送标准化的 `RulesResponse` 负载（`{version, rules, groups}`）。`cloudflare.updated` 在显式刷新和定时池更新时发送 `CloudflarePoolStatus`。`speedtest.event` 在定时测速启动、停止、完成或出错时发送 `SpeedTestScheduleStatus`。`hosts.applied` 在受管应用与手动原始 hosts 写入（`action="manual"`）时发送 `ApplyOutcome`。`proxy.started` 与 `proxy.stopped` 发送 `ProxyStatus`（包括重启失败导致原运行代理停止的情形）。`redirect.updated` 在安装或移除系统回环重定向规则时发送 `RedirectStatus`。`job.started`、`job.progress`、`job.canceling`、`job.completed`、`job.failed` 与 `job.canceled` 事件以完整的 `JobSnapshot` 对象作为 `payload`。可选 `time.Time` 字段使用 `omitzero`，未设置的时间戳将被省略，不会序列化为 `0001` 年。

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

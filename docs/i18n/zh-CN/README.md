# NetworkHelper-Core

[English](../../../README.md) | **简体中文** | [繁體中文](../zh-TW/README.md) | [日本語](../ja-JP/README.md)

基于纯 Go 编写的跨平台无界面网络优化与反 SNI 守护进程。

## 概述

`NetworkHelper-Core` 是一个独立的无界面 Go 守护进程（`CGO_ENABLED=0`），提供多源 DNS 解析、多轮并发网络探测、多厂商 CDN 边缘 IP 优选、事务性 hosts 管理、故障关闭（fail-closed）本地 TLS 反向代理、定时自动化任务以及只读系统诊断功能。

它通过本地回环 HTTP+SSE、Unix 域套接字（Linux/macOS）以及 Windows 命名管道暴露版本化的 **Control API v1**，供独立前端和自动化工具调用。

## 工作原理

### 运行模式

通过 `modes.hostsOptimize` 和 `modes.sniGuard`，可单独或组合启用以下两种运行模式：

| Hosts 优化 | SNI 防护 | 实际生效模式 | 行为说明 |
|---|---|---|---|
| **开** | **关** | `hosts_optimize` | 解析并测速候选 IP，将验证通过且最快的 IP 直接写入受管 hosts 区块。无需本地代理或根证书（Root CA）。 |
| **关** | **开** | `sni_guard` | 仅通过本地回环 TLS 反向代理执行反 SNI 阻断（使用伪装或空的上游 SNI，并基于真实主机名校验上游证书）。跳过延迟探测与 IP 加速。 |
| **开** | **开** | `combined` | 使用支持 SNI 规避的 TLS 校验探测并排序最快的上游边缘 IP，随后由本地代理通过这些优选 IP 进行反 SNI 转发。 |

### 解析与探测流水线

1. **分级加密 DNS 级联解析**：基于纯 Go 实现的 RFC 1035 协议编解码器解析候选 A/AAAA 记录，优先走加密解析层级（RFC 8484 DoH 与 RFC 7858 DoT，支持提前退出法定人数机制），按需回退至公共 UDP DNS 及可选的系统解析器，并配合 singleflight 去重、TTL 缓存、ECH（`HTTPS` Type 65 SvcParam key 5）缓存及命中率遥测。可选的本地回环 DNS 转发器（`dnsServer.listen`）支持 RFC 7766 TCP 连接复用、精确与 `*.example.com` 通配符规则、加速域名 `HTTPS`/`SVCB` QUIC 抑制、无环路内网私有域名直通（`privateDomains`/`allowPrivateForward`），以及可选的操作系统 DNS 自动接管与崩溃回滚（`autoConfigureSystemDns`，仅限回环 53 端口，通过 `sysdns_backup.json` 持久化保护）。
2. **多厂商与自定义 CDN 边缘 IP 池**：支持识别并扩展 8 家内置 CDN 提供商（`cloudflare`、`fastly`、`cloudfront`、`akamai`、`gcore`、`bunny`、`google-gfe`、`azure-frontdoor`）以及用户在 `probe.cdnCustomIPs`（公网 IP/CIDR）和 `probe.cdnSources`（HTTPS 订阅源）中定义的自定义 CDN 提供商 ID（`^[a-z0-9][a-z0-9-]{1,31}$`）。
3. **多轮并发探测、物理网卡绑定与灵活域名匹配**：并发执行 TCP、ICMP、TLS-SNI 与多域名回退下载测速；支持可选的 `outboundInterface` 出站物理网卡绑定（`GET /api/v1/network/interfaces`，Linux `SO_BINDTODEVICE` / macOS `IP_BOUND_IF` / Windows `IP_UNICAST_IF`），可在开启 Clash/VPN TUN 时直连物理网卡；规则支持单规则覆写（`mode`、`sniMode`、`customSni`、`preferFamily`、`tlsCheck`、`cdnProvider`、`excludeDomains`）以及精确域名、`*.example.com`、中间通配符（`cdn-*.example.com`）与线性时间 RE2 正则（`re:...`）。

### 事务性 Hosts 管理与本地反 SNI 代理（严格单机回环）

- **事务性 Hosts 管理**：使用操作系统文件锁（`flock` / `LockFileEx`）串行化更新并执行原子文件替换，写入范围严格限定在 `#networkhelper-start` 与 `#networkhelper-end` 标记之间。支持可选的双栈回环写入（`hosts.dualStackLoopback: true` 同时写入 `loopbackIP` 与 `::1`，并尽力启动 `[::1]` 代理监听）。交互式应用遵循“先预览后提交（Preview-then-Commit）”流程，同时提供不可变初始基线备份、带时间戳的历史备份以及多操作系统 DNS 缓存刷新。
- **故障关闭本地 TLS 反向代理与正向代理**：
  - **反向代理（`proxy.listen`、`proxy.httpListen`、`proxy.extraPorts`）**：仅监听本地回环地址（支持通过 `extraPorts` 追加最多 8 个回环 HTTPS 端口），将白名单域名通过上游 SNI 规避策略（`auto` / `ech` / `real` / `random` / `empty` / `fragment` / `passthrough`）路由至目标节点，并严格按真实主机名校验上游 TLS 证书。`ech` 使用 DNS `HTTPS`(65) ECHConfigList 发起原生 TLS 1.3 加密 ClientHello（RFC 9460，支持 `RetryConfigList` 自动重试与 `auto` 回退）；`fragment` 对 TLS ClientHello 按 SNI 边界分片；`passthrough` 提供零 MITM 的 ClientHello 分片透传，无需安装本地 Root CA。完整透传 HTTP/2 响应 Trailer，保留 gRPC `grpc-status` / `grpc-message`。
  - **本地 QUIC 阻断（`proxy.blockQuic`）**：可选在 HTTPS 端口绑定回环 UDP 套接字丢弃本地 QUIC 数据包，促使浏览器快速回退至 TCP/443。
  - **本地正向代理（`proxy.forwardListen`）**：可选双协议回环监听器，自动识别 HTTP `CONNECT`/绝对 URI 请求与 SOCKS5（`CONNECT` IPv4/域名/IPv6），强制白名单与 SSRF 公网 IP 校验，复用 Core 优选上游 IP 表并对 HTTPS 端口执行零 MITM ClientHello SNI 分片。
  - **CA 信任管理**：支持按需生成、轮换 Root CA，安装至操作系统与 Chromium NSS 信任库（Windows 非提权环境下自动回退至 `CurrentUser\Root`），自动维护合并系统根证书+本地 CA 的公共证书包（`GET /api/v1/ca/bundle`），并提供 Firefox 企业策略模板与一键原子写入/移除（`GET /api/v1/ca/firefox-policy`、`POST /api/v1/ca/firefox-policy/apply`、`/remove`）。

### 控制平面、诊断、遥测与自动化

- **多传输通道 Control API v1**：在以下传输通道上提供完全一致的 HTTP/1.1 JSON + SSE 协议：
  - **本地回环 HTTP+SSE**：常量时间 Bearer 令牌校验、一次性 30 秒 SSE 票据、回环 `Host` 头强制校验，以及 `Origin` / `Sec-Fetch-Site` 来源检查。
  - **Unix 域套接字（Linux/macOS）**：`0700` 父目录权限、`0600` 套接字权限，以及 `SO_PEERCRED` / `LOCAL_PEERCRED` 对端 UID 验证。
  - **Windows 命名管道**：显式 SDDL DACL（仅允许 `SYSTEM`、`BUILTIN\Administrators` 与 `OWNER RIGHTS (OW)`）、拒绝远程客户端接入，以及客户端侧的服务端所有者 SID 校验。
- **诊断、实时遥测与历史趋势**：
  - **单域名诊断（`POST /api/v1/diagnostics/domain`）**：端到端 DNS 解析（5 秒超时 + 缓存上游回退）、DNS `HTTPS`(65) ECH 检测（`echSupported`）、TCP 连通性以及 5 种 SNI 策略并发探测（`real`、`random`、`empty`、`fragment`、`passthrough`）。
  - **实时代理域名流量统计（`GET` / `DELETE /api/v1/proxy/stats`）**：有界按域名统计请求数、错误数、CA 信任错误、收发字节、平均延迟与 SNI 命中分布。
  - **持久化探测历史（`GET /api/v1/diagnostics/history`）**：持久化于 `state.json` 的 200 点探测/应用/测速/健康检查趋势环。
  - **Doctor 与 Prometheus 指标**：只读 `doctor` 内置 VPN/TUN/Clash/代理环境变量冲突检测（`vpn-conflict`）；`GET /api/v1/metrics` 导出代理流量字节、正向代理连接数、QUIC 丢弃计数、SNI 策略命中、DNS 缓存命中/未命中及本地 DNS 抑制等完整 OpenMetrics 指标。
- **多格式规则导入、订阅、无界面告警与配置迁移**：
  - **规则导入（`POST /api/v1/rules/import`）**：自动识别 CloudPack YAML/JSON、Clash/Mihomo（`payload:`、`DOMAIN,`、`DOMAIN-SUFFIX,`、`+.domain`）、Hosts、Geosite（`domain:`、`full:`）以及纯域名列表。
  - **无界面 Webhook / 推送告警（`alerts`、`POST /api/v1/alerts/test`）**：支持冷却去抖与 SSRF 防护的异步推送（`webhook`、`telegram`、`gotify`、`bark`），覆盖 `health_fail`、`ip_update_fail`、`subscription_fail` 与 `ca_expiring`（<30 天）。
  - **订阅、调度与配置迁移**：支持仅限 HTTPS 的云端订阅（ETag、SHA-256 与可选 Ed25519 签名验证）、定时 IP 列表更新与周期测速、`config.yaml` 自动 schema 迁移（`schemaVersion: 2`）以及敏感信息脱敏的结构化日志。

## 使用方法

### CLI 命令

```bash
# 启动 Control API 守护进程（省略子命令时默认执行 serve）
networkhelper-core serve --data-dir ./data --mode user --control-listen 127.0.0.1:35566

# 使用 IPC 套接字或 Windows 命名管道运行
networkhelper-core serve --data-dir ./data --control-ipc /run/networkhelper/core.sock
networkhelper-core serve --data-dir ./data --control-ipc '\\.\pipe\networkhelper-core'

# 执行只读系统诊断（纯文本或 JSON 格式）
networkhelper-core doctor --data-dir ./data --lang zh-CN
networkhelper-core doctor --data-dir ./data --json

# 在不启动守护进程的情况下校验 config.yaml
networkhelper-core config-check --data-dir ./data --lang zh-CN

# 输出版本号与构建元数据
networkhelper-core version
```

主要参数：

- `--data-dir`：运行时数据目录（默认读取 `NETWORKHELPER_DATA_DIR` 或当前操作系统的用户配置目录）。
- `--mode`：`serve` 子命令的运行模式，可选 `user`（默认）或 `service`。
- `--control-listen`：控制接口 HTTP 监听地址（例如 `127.0.0.1:35566`；仅使用 IPC 时可设为 `off`）。
- `--control-ipc`：Unix 域套接字路径（Linux/macOS）或命名管道路径（Windows）。
- `--lang`：`doctor` 与 `config-check` 的输出语言（`auto`、`en-US`、`zh-CN`、`zh-TW`、`ja-JP`）。

### 权限与运行时数据文件

- **权限要求**：`doctor` 和 `config-check` 严格保持只读，无需提权。修改系统 hosts 文件、安装/移除操作系统 Root CA 信任、绑定特权端口 `443` 或管理 Linux 本地回环端口重定向，需要管理员、root 或系统服务权限。
- **运行时数据文件**（存放于 `--data-dir` 下，并施加私有权限/ACL）：
  - `config.yaml`：持久化守护进程配置文件。
  - `rules.yaml`：自定义规则及内置规则的稀疏覆盖配置。
  - `state.json`：持久化运行状态与最近一次探测/应用元数据。
  - `core-endpoint.json`：`serve` 运行期间写入的临时连接发现描述文件，优雅退出时自动移除。
  - `logs/core.log`：按大小轮转的结构化守护进程日志文件。

### 规则更新、映射和重试

- 从 `GET /api/v1/snapshot` 读取 `rulesVersion`，编辑规则时通过 `expectedVersion` 提交。省略字段保持原值，`clearTlsCheck: true` 或 `tlsCheck: null` 恢复全局 TLS 设置。版本冲突返回 HTTP 409。
- 应用预设时向 `POST /api/v1/rules/selection` 提交 `expectedVersion` 和非空 `enabledRuleIds` 列表。Core 先验证全部 ID，再一次性保存。分组名区分大小写，`*` 保留给显式全选操作。
- 恢复自定义规则时向 `POST /api/v1/rules/restore` 提交 `expectedVersion` 和非空 `rules` 数组。整批只计一次写入，全部成功或保持原状，不能覆盖内置或订阅规则。
- `hosts.entryCount` 统计静态条目，`hosts.dynamicEntryCount` 统计已生效的动态模式。还原映射会清除两者，监听器和调度任务继续运行。测速重试时复用同一 `requestId` 和参数，指定规则时仅写回所选范围。
- `outboundInterface` 最长 64 个 UTF-8 字节。绑定网卡的探测跳过 ICMP 评分，系统解析器和私域 DNS 转发继续使用平台路由。`re:` 后的 RE2 表达式最长 128 个 UTF-8 字节，纯文本导入时每条正则独占一行。

## 从源码构建

### 环境要求

- **Go 1.27+**（纯 Go，`CGO_ENABLED=0`，无需 C 工具链）。

### Linux / macOS

```bash
make build   # 构建静态二进制文件至 bin/networkhelper-core
make check   # 运行 go vet 与完整测试套件
make dist    # 交叉编译 linux/windows/darwin（amd64 与 arm64）至 dist/
```

### Windows (PowerShell)

```powershell
.\build.ps1 -Target build   # 构建静态二进制文件至 bin/networkhelper-core.exe
.\build.ps1 -Target check   # 运行 go vet 与完整测试套件
.\build.ps1 -Target dist    # 交叉编译 linux/windows/darwin（amd64 与 arm64）至 dist/
```

## 文档与许可证

- [架构概览](ARCHITECTURE.md)
- [Control API v1 规范](PROTOCOL_V1.md)
- [OpenAPI v1 Schema](../../../api/openapi-v1.yaml)
- [安全策略](SECURITY.md)
- 基于 **MIT + NO CLAUDE License**（`MITNC-1.0` / `LicenseRef-MITNC-1.0`）许可协议发布。详见 [LICENSE](../../../LICENSE)。

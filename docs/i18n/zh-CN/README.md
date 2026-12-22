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

1. **分级加密 DNS 级联解析**：基于纯 Go 实现的 RFC 1035 协议编解码器解析候选 A/AAAA 记录，优先走加密解析层级（RFC 8484 DoH 与 RFC 7858 DoT，支持提前退出法定人数机制），按需回退至公共 UDP DNS 及可选的系统解析器，并配合 singleflight 去重与 TTL 缓存。
2. **多厂商 CDN 边缘 IP 池**：支持识别并扩展 6 家 CDN 提供商（`Cloudflare`、`Fastly`、`AWS CloudFront`、`Akamai`、`Gcore`、`Bunny CDN`）的边缘 IP 候选集，结合内置地址段、带磁盘缓存的 HTTPS 实时公开源拉取以及用户自定义 IP 覆盖。
3. **多轮并发探测**：并发执行 TCP 连接、可选 ICMP、TLS-SNI 证书与握手校验以及可选 HTTPS 下载吞吐量基准测试。可检测本地 TUN 虚拟网卡伪造的 TCP 握手（本地 TUN 在到达远端边缘节点前即终结 TCP），改以真实远端 TLS 握手 RTT 排序，而非失真的本地 TCP 延迟。

### 事务性 Hosts 管理与本地反 SNI 代理

- **事务性 Hosts 管理**：使用操作系统文件锁（`flock` / `LockFileEx`）串行化更新并执行原子文件替换，写入范围严格限定在 `#networkhelper-start` 与 `#networkhelper-end` 标记之间。交互式应用遵循“先预览后提交（Preview-then-Commit）”流程，一次性计划绑定配置版本、规则版本及 hosts 摘要；同时提供不可变初始基线备份、带时间戳的历史备份以及多操作系统 DNS 缓存刷新。
- **故障关闭本地 TLS 反向代理**：仅监听本地回环地址，将白名单域名通过上游 SNI 规避策略（`auto` / `real` / `random` / `empty` / `fragment`）路由至目标节点，同时严格按真实目标主机名校验上游 TLS 证书。未匹配 SNI 的连接将作为原始 TCP 隧道透传而不做 TLS 终结。支持按需生成、轮换 Root CA 并安装至操作系统及 Chromium NSS 信任库。

### 控制平面与自动化

- **多传输通道 Control API v1**：在以下传输通道上提供完全一致的 HTTP/1.1 JSON + SSE 协议：
  - **本地回环 HTTP+SSE**：常量时间 Bearer 令牌校验、一次性 30 秒 SSE 票据、回环 `Host` 头强制校验，以及 `Origin` / `Sec-Fetch-Site` 来源检查。
  - **Unix 域套接字（Linux/macOS）**：`0700` 父目录权限、`0600` 套接字权限，以及 `SO_PEERCRED` / `LOCAL_PEERCRED` 对端 UID 验证。
  - **Windows 命名管道**：显式 SDDL DACL（仅允许 `SYSTEM`、`BUILTIN\Administrators` 与 `OWNER RIGHTS (OW)`）、拒绝远程客户端接入，以及客户端侧的服务端所有者 SID 校验。
- **订阅、调度与可观测性**：支持仅限 HTTPS 的云端规则/IP 订阅（支持 ETag、SHA-256 及可选 Ed25519 签名验证）；支持定时 IP 列表自动更新与周期性吞吐量测速；提供敏感信息脱敏的结构化日志（内存环形缓冲区、按大小轮转的私有日志文件、操作审计日志、脱敏支持包以及 Prometheus 指标）。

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

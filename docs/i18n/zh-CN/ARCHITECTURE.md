# NetworkHelper-Core 架构概览

[English](../../ARCHITECTURE.md) | **简体中文** | [繁體中文](../zh-TW/ARCHITECTURE.md) | [日本語](../ja-JP/ARCHITECTURE.md)

`NetworkHelper-Core` 是 NetworkHelper 的无界面核心守护进程。它统一负责所有网络通信、探测、DNS 解析、hosts 事务管理、本地 TLS 反向代理、CA/信任库管理、任务调度以及状态持久化，并向解耦的客户端（`NetworkHelper-Desktop`、`NetworkHelper-TUI` 及自动化脚本）暴露严格版本化的控制平面 API（`v1`）。

## 运行模式

- **Hosts 优化（`hosts_optimize`）**：探测候选地址，并将验证通过且最快的 IP 直接写入受管 hosts 区块。
- **SNI 防护（`sni_guard`）**：仅通过本地回环 TLS 代理执行反 SNI 阻断，不进行延迟探测与上游 IP 优选。
- **组合模式（`combined`）**：通过支持 SNI 规避的 TLS 校验执行延迟优选以生成排序后的上游边缘 IP，随后由本地反 SNI 代理经由这些最优 IP 转发流量。

## 分层依赖图（严格无环）

```
cmd/networkhelper-core        组合根与无界面守护进程启动参数
        │
        ▼
internal/control              基于 Loopback/UDS/NamedPipe 的 HTTP/1.1 + SSE Control API v1
        │
        ▼
internal/runtime              守护进程门面、作业编排器、预览计划器、
        │                     流水线、调度器、EventBus、LogRing、Doctor
        ├──► internal/dns/{wire,resolver}   RFC 1035 编解码器 + DoH/DoT/UDP/系统解析器级联
        ├──► internal/netprobe              TCP/ICMP/TLS/SNI/吞吐量/评分器/多 CDN IP 池
        ├──► internal/hosts                 受管标记区块、备份、多操作系统 DNS 缓存刷新
        ├──► internal/proxy                 回环 MITM 代理、SNI 规避、CA 轮换、OS/NSS 信任管理
        ├──► internal/redirect              Linux 回环端口重定向（nftables/iptables）
        ├──► internal/catalog               内嵌声明式 builtin.yaml + 补丁/规则包/订阅存储
        ├──► internal/audit                 私有 JSONL 特权操作审计日志器
        ├──► internal/redact                面向日志/审计/支持包的递归敏感信息脱敏器
        ├──► internal/i18n                  内嵌 BCP-47 本地化语言资源目录
        ├──► internal/netguard              出站仅限 HTTPS 的 SSRF 防护与 RFC 1035 主机名校验器
        └──► internal/config                YAML 配置、校验与热重载快照
                │
                ▼
        internal/storage/{lock,atomic,state}  OS 文件锁、原子写入、版本化状态存储
        internal/platform                     跨平台 IPC、子进程窗口隐藏、单实例锁
        pkg/api/v1                            共享版本化 API DTO、错误类型、Go 客户端 SDK
```

## 关键设计不变量

1. **零 UI 依赖**：本仓库中不包含任何 GUI、系统托盘、TUI、浏览器启动器或 Web 前端资源。
2. **副作用前的安全闸门**：
   - 回环 hosts 模式要求本地代理监听处于活跃且最新状态。
   - 被 SNI 阻断的规则绝不会向 hosts 文件写入不可用的 IP。
   - 预览计划绑定 `configVersion`、`rulesVersion` 与 `hostsDigest`，并在持有操作系统 hosts 文件锁期间校验后再写入。
3. **纯 Go 跨平台编译**：在 `CGO_ENABLED=0` 条件下可直接编译面向 `linux`、`windows` 和 `darwin`（`amd64` / `arm64`）的二进制文件。
4. **并发与资源预算**：
   - 全局信号量约束探测并发度。
   - singleflight 对并发 DNS 查询进行去重。
   - 代理严格执行 `maxConnections`、空闲超时、HTTP/1.x 头部预算以及上限为 512 条的 LRU 叶子证书缓存。
   - 环形缓冲事件总线与日志队列不会因慢消费者而阻塞工作协程。

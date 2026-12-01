# Reality-ONE

跑在 VPS 上的 **Reality 伪装域名查询面板**：菜单驱动的终端界面（TUI），扫描网段找出候选域名，用硬门槛判定哪些真的能当 Reality 的 `serverNames`，再按推荐度排序、导出。

```text
现实问题：Reality 的 dest 填 IP:443 时，客户端握手用的 SNI 必须能从这台 IP 上
拿到匹配的证书，否则握手直接失败。所以"证书里出现过这个域名"远远不够——
必须回连验证。
```

## 判定口径

**硬门槛**（缺一即不可用，六条全过才算通过）

| 门槛 | 判定方式 |
|---|---|
| 可达 | 带 SNI 的 TLS 握手成功 |
| TLS 1.3 | 协商版本必须是 TLS 1.3 |
| ALPN h2 | ALPN 必须协商到 `h2` |
| 证书链可信 | 叶证书能用系统根（或注入的根）验到链，且主机名匹配 |
| 同站校验 | 用该域名作 SNI 回连该 IP，返回的证书必须覆盖该域名 |
| X25519 | 再握手一次，强制 `CurvePreferences=[X25519]` + 仅 TLS 1.3 |

**软信号**（只影响推荐度，不否决）

| 信号 | 来源 | 降分 |
|---|---|---|
| CDN | 证书签发者 / 响应头（`cf-ray`、`x-amz-cf-id` 等）/ 反向 DNS / 自写 IP 段 | 高 40、中 25、低 10 |
| 热门站 | 自写高知名度域名清单（约 280 条，按后缀命中父域） | 30 |
| 延迟 | 握手耗时：>800ms / >1500ms / >3000ms | 10 / 20 / 30 |
| 状态码 | 不是 200/301/302/404 | 15 |
| 重定向 | `Location` 指向别的域名 | 10 |

推荐度：分数 ≤20 为 A，≤50 为 B，≤90 为 C，其余 D；未通过硬门槛记为 `-`。

## 为什么和上游不一样

- **「被墙」「国内 IP」不是硬门槛**，因为面板跑在境外 VPS 上，被墙检测判的是别处的网络；这类线索只在推荐度层面参考。
- **保留并强化了同站校验**：`RealiTLScanner` v2 重写后去掉了回连验证，只按默认证书里的域名出结论，会混进大量"域名看着对、实际不托管在这台机器上"的假候选。
- **禁用了单 IP 的无限扩展**：上游给单个 IP 时会朝两侧无限扫（`utils.go:139`），面板里一律有界 + 上限保护。

决策记录见 [`docs/adr/`](docs/adr/)，术语表见 [`CONTEXT.md`](CONTEXT.md)。

## 安装

```bash
# 需要 Go 1.26+
go build -trimpath -ldflags "-s -w" -o reality-one ./cmd/reality-one

# 或者直接跑
go run ./cmd/reality-one
```

产物是静态单文件（跨平台交叉编译见 `.github/workflows/ci.yml`）。

## 用法

### 菜单面板

```bash
ssh you@vps
./reality-one
```

主菜单五项：**快速体检**（输域名直接判）、**网段扫描**（输 CIDR/IP 扫候选）、**候选池**（看结果/详情/导出）、**设置**、**关于**。

- `↑↓` 选择，`Enter` 确认，`Esc` 返回
- 结果页：`Enter` 看逐条详情，`e` 导出，`Esc` 回主菜单
- 任务执行中按 `Esc` 取消
- 认证由 SSH 承担，面板本身没有 HTTP 服务、没有登录态

### 非交互（脚本/自测）

```bash
# 体检两个域名，输出 JSON
reality-one scan -json www.cloudflare.com github.com

# 只导出通过硬门槛的域名，一行一个
reality-one scan -domains -out good.txt < targets.txt

# 扫一个 /28，关掉软信号（不发 HTTPS 请求、不做反向 DNS）
reality-one scan -no-signals -concurrency 16 192.0.2.0/28
```

`scan` 与 `check` 等价，区别只是语义（纯域名输入时报告里的 `kind` 记为 `check`）。

### 默认参数

端口 443 · 扫描并发 32 · 单次握手超时 8s · 单批上限 4096 个工作单元 · 软信号开。

上限是**硬保护**：预估超过就拒绝执行，不会静默截断。上限与并发可在设置页里改，也可用 flag 覆盖。

## 状态与配置

| 内容 | 路径 |
|---|---|
| 配置 | `os.UserConfigDir()/reality-one/config.json`（Linux 通常是 `~/.config/reality-one/`） |
| 上次结果快照 | 同目录 `last-run.json`，启动时询问是否载入 |

优先级：命令行 flag > 配置文件 > 内置默认。设置页改动会写回配置文件；快照是原子写（临时文件 + rename）。

## 这一版明确不做

- 不做 GEO / IP 归属库（省 10MB 数据，且上游数据文件无许可声明）
- 不做代理、不做 IPv6 扫描（v1 只扫 IPv4）
- 不生成 Xray 配置（只给判定与导出，密钥与 config 由你自己填）
- 不做应用层登录（见上：认证是 SSH 的事）

## 策略参考与许可

本项目以 [MIT](LICENSE) 发布，**代码全部自研**，只借鉴了两个上游的探测与判定思路：

- [XTLS/RealiTLScanner](https://github.com/XTLS/RealiTLScanner)（MPL-2.0）：无 SNI 取默认证书、`h2`/X25519 判据
- [V2RaySSR/RealityChecker](https://github.com/V2RaySSR/RealityChecker)（无 LICENSE 文件，视为保留所有权利）：判定项划分与批量流程

因此：不复制任何上游代码；不打包上游数据文件（`Country.mmdb`、`gfwlist.conf`、`hot_websites.txt`、`cdn_keywords.txt` 均不随本项目分发）；CDN 与热门站清单为自写内置。详见 [ADR-0004](docs/adr/0004-self-implemented-strategies-and-data.md)。

## 开发

```bash
gofmt -l ./cmd ./internal   # 应为空
go vet ./...
go test ./...               # 全部离线：本地 TLS 夹具 + tcell 模拟屏
```

测试用 `internal/tlstest` 起本地 TLS 服务器（自签 CA、可控 ALPN/曲线/协议版本），所以每条硬门槛的失败路径都能离线覆盖，不需要真实外网。

目录：

```text
cmd/reality-one        入口
internal/model         领域对象（Candidate / Verdict / Signal / Report）
internal/probe         TLS 握手、HTTP 软信号、目标解析与展开
internal/judge         硬门槛 + 同站校验 + 软信号 + 推荐度
internal/scan          并发编排与事件
internal/ui            tview 界面（菜单/表单/进度/表格/详情/设置/导出）
internal/cli           非交互入口
internal/config        配置
internal/store         快照
internal/report        导出 CSV / JSON / 域名列表
```

## 免责声明

只对你**有权限扫描**的地址使用。批量探测会对你扫的机器产生真实连接，请自控并发与范围。

---

## English (short)

Reality-ONE is a menu-driven terminal panel that runs on your VPS: it scans IP ranges for TLS default certificates, validates each candidate domain against six **hard gates** (reachable, TLS 1.3, ALPN h2, trusted chain, same-site certificate coverage via SNI re-dial, X25519), then ranks the survivors by soft signals (CDN, popularity, latency, status code, redirect) and exports CSV/JSON/domain lists.

MIT licensed, self-implemented. Strategy references: [RealiTLScanner](https://github.com/XTLS/RealiTLScanner) and [RealityChecker](https://github.com/V2RaySSR/RealityChecker); no upstream code or data files are vendored.

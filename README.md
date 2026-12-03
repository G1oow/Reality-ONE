# Reality-ONE

[![ci](https://github.com/G1oow/Reality-ONE/actions/workflows/ci.yml/badge.svg)](https://github.com/G1oow/Reality-ONE/actions/workflows/ci.yml)
[![Go 1.26+](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

跑在 VPS 上的 **Reality 伪装域名查询面板**：菜单驱动的终端界面（TUI），扫描网段找出候选域名，用硬门槛判定哪些真的能当 Reality 的 `serverNames`，再按推荐度排序、导出。

## 快速开始

一键安装（Linux `amd64` / `arm64`，VPS 上不需要 Go）：

```bash
curl -fsSL https://raw.githubusercontent.com/G1oow/Reality-ONE/main/install.sh | bash
```

脚本从 GitHub Releases 取对应架构的二进制，按 `checksums.txt` 校验 sha256，装到 `/usr/local/bin`（不可写时回落到 `~/.local/bin`），最后用 `reality-one version` 自检。

装完敲 `reality-one` 就是主菜单：

```text
╔═════════════════════════ Reality-ONE 主菜单 ═════════════════════════╗
║1) 快速体检                                                           ║
║   输入域名，直接判定能不能当伪装域名                                 ║
║2) 网段扫描                                                           ║
║   输入 CIDR / IP，扫出默认证书里的候选并逐个回连校验                 ║
║3) 候选池                                                             ║
║   查看本次结果、逐条详情与导出                                       ║
║4) 设置                                                               ║
║   端口 / 并发 / 超时 / 上限 / 软信号                                 ║
║5) 关于                                                               ║
║   版本、判定口径与许可                                               ║
║q) 退出                                                               ║
╚══════════════════════════════════════════════════════════════════════╝
 端口 443 · 并发 32 · 超时 8s · 上限 4096 · 软信号 开 · 当前 无结果
```

`↑` `↓` 选择、数字键 `1`–`5` 直达、`Enter` 确认、`q` 退出；不进面板只跑脚本时用 `reality-one check example.com`。脚本参数与源码构建见 [安装](#安装)。

> Reality 的 dest 填 `IP:443` 时，客户端握手用的 SNI 必须能从这台 IP 上拿到匹配的证书，否则握手直接失败。所以"证书里出现过这个域名"远远不够——必须回连验证。

## 它是怎么判的

```text
IP / CIDR / 域名
      │
      ├─ 无 SNI 握手 → 服务器默认证书 → 域名列表（剔除通配符，单 IP 最多取 5 个）
      │
      └─ 带 SNI 回连同一 IP → 六条硬门槛 → 全过？
                                          ├─ 是 → 软信号降分 → A / B / C / D
                                          └─ 否 → 记为不通过，并记下失败项
```

### 硬门槛

缺一即不可用，六条全过才算通过。

| 门槛 | 判定方式 |
|---|---|
| 可达 | 带 SNI 的 TLS 握手成功（同时取得握手延迟） |
| TLS 1.3 | 协商版本必须是 TLS 1.3 |
| ALPN h2 | ALPN 必须协商到 `h2` |
| 证书链可信 | 叶证书能用系统根（或注入的根）验到链，且主机名匹配 |
| 同站校验 | 用该域名作 SNI 回连该 IP，返回的证书必须覆盖该域名 |
| X25519 | 再握手一次，强制 `CurvePreferences=[X25519]` 且仅 TLS 1.3 |

### 软信号

只影响推荐度，不否决判定。

| 信号 | 来源 | 降分 |
|---|---|---|
| CDN | 证书签发者 / 响应头（`cf-ray`、`x-amz-cf-id` 等）/ 反向 DNS / 内置 IP 段 | 高 40、中 25、低 10 |
| 热门站 | 内置高知名度域名清单（280 条，按后缀命中父域） | 30 |
| 延迟 | 握手耗时：>800ms / >1500ms / >3000ms | 10 / 20 / 30 |
| 状态码 | 不是 200/301/302/404 | 15 |
| 重定向 | `Location` 指向别的域名 | 10 |

推荐度：分数 ≤20 为 A，≤50 为 B，≤90 为 C，其余 D；未通过硬门槛记为 `-`。

> [!NOTE]
> 关掉软信号（`-no-signals`，或在设置页取消勾选）时不发 HTTPS 请求、不做反向 DNS，分数恒为 0，通过者一律记 A。此时只需要看"通过 / 不通过"。

## 安装

### 一键部署（推荐）

命令见上方 [快速开始](#快速开始)。脚本参数：

| 参数 | 说明 |
|---|---|
| `-v, --version <tag>` | 指定版本，默认取最新 release |
| `-p, --prefix <目录>` | 安装目录，默认 `/usr/local/bin` |
| `--repo <owner/repo>` | 覆盖仓库地址（fork 场景） |
| `--no-verify` | 跳过 sha256 校验 |

```bash
# 指定版本与安装目录
curl -fsSL https://raw.githubusercontent.com/G1oow/Reality-ONE/main/install.sh | bash -s -- --version v0.1.0 --prefix "$HOME/bin"
```

### 从源码构建

需要 Go 1.26+。纯 Go 实现，不吃 CGO，也不带任何外部数据文件。

```bash
go build -trimpath -ldflags "-s -w" -o reality-one ./cmd/reality-one

# 或者直接跑
go run ./cmd/reality-one
```

产物是静态单文件。CI 会为 `linux/amd64` 与 `linux/arm64` 交叉编译，见 [`.github/workflows/ci.yml`](.github/workflows/ci.yml)；推 `v*` tag 会触发 [`.github/workflows/release.yml`](.github/workflows/release.yml) 发布这两个架构的二进制与 `checksums.txt`，一键部署命令依赖它。

## 使用

### 菜单面板

```bash
ssh you@vps
./reality-one
```

主菜单五项加退出：**快速体检**（输入域名直接判）、**网段扫描**（输入 CIDR / IP 扫候选）、**候选池**（看结果 / 详情 / 导出）、**设置**、**关于**。

| 位置 | 按键 |
|---|---|
| 主菜单 | `↑` `↓` 选择、数字键 `1`–`5` 快捷进入、`Enter` 确认、`q` 退出 |
| 运行表单 | `Tab` 切换字段、`开始` 前弹确认框报告预估单元数；焦点在目标输入区时 `Esc` 返回 |
| 进度页 | `Esc` 取消本次任务 |
| 结果表格 | `↑` `↓` 选择、`Enter` 详情、`e` 导出、`Esc` / `q` 返回 |
| 详情页 | `Esc` / `Enter` / `q` 返回 |
| 导出页 | 填路径前缀，选 `CSV` / `JSON` / `域名列表` |

启动时若发现上次结果快照，会先问要不要载入。

> [!IMPORTANT]
> 面板本身没有 HTTP 服务、没有登录态，也不做应用层认证——它的边界就是你的 SSH 会话。别把它挂成公网服务。

### 非交互（脚本 / 自测）

```bash
# 体检两个域名，输出人类可读表格
reality-one check www.cloudflare.com github.com

# 输出完整 JSON 报告
reality-one scan -json www.cloudflare.com > report.json

# 只导出通过硬门槛的域名，一行一个，可直接贴进 serverNames
reality-one scan -domains -out good.txt < targets.txt

# 扫一个 /28，关掉软信号（不发 HTTPS 请求、不做反向 DNS）
reality-one scan -no-signals -concurrency 16 192.0.2.0/28
```

| 参数 | 说明 |
|---|---|
| `-f <文件>` | 从文件读目标，每行一个 IP / CIDR / 域名，`#` 开头为注释 |
| `-port <n>` | 探测端口，默认 443 |
| `-concurrency <n>` | 并发数，默认 32，上限 256 |
| `-timeout <秒>` | 单次握手超时，默认 8 |
| `-limit <n>` | 单次任务的工作单元上限，默认 4096 |
| `-no-signals` | 不采集软信号 |
| `-json` / `-csv` / `-domains` | 输出格式，同时给出时按 `-json` > `-csv` > `-domains` 取其一 |
| `-out <文件>` | 写入文件而不是 stdout |
| `-quiet` | 不打印进度（进度走 stderr） |

目标也可以从 stdin 读入；`scan` 与 `check` 等价，区别只在语义：输入里没有 IP / CIDR 时，报告的 `kind` 记为 `check`，否则为 `scan`。

## 边界与上限

| 项 | 值 | 行为 |
|---|---|---|
| 工作单元上限 | 默认 4096，最大 65536 | 展开后超过就报错退出，不静默截断 |
| 并发上限 | 256 | 超出按 256 处理 |
| 单 CIDR 展开 | `1 << 20` | 硬保护，避免误输入巨型网段时吃光内存 |
| 单 IP 候选 | 5 | 只取默认证书里的前 5 个可用域名（通配符会被剔除） |
| 协议 | IPv4 | v1 只扫 IPv4，IPv6 目标直接报错 |

## 状态与配置

| 内容 | 路径 |
|---|---|
| 配置 | `os.UserConfigDir()/reality-one/config.json`（Linux 通常是 `~/.config/reality-one/`） |
| 上次结果快照 | 同目录 `last-run.json`，启动时询问是否载入 |

优先级：命令行 flag > 配置文件 > 内置默认。设置页改动会写回配置文件；配置与快照都是原子写（临时文件 + rename），设置页里也能清除快照。

## 和其他工具的做法差异

- **「被墙」「国内 IP」不是硬门槛**：面板跑在境外 VPS 上，被墙检测判的是别处的网络，这类线索只在推荐度层面参考。
- **保留并强化同站校验**：`RealiTLScanner` v2 重写后去掉了回连验证，只按默认证书里的域名出结论，会混进大量"域名看着对、实际不托管在这台机器上"的假候选。
- **禁用了单 IP 的无限扩展**：上游给单个 IP 时会朝两侧无限扫描（`utils.go:139`），面板里一律有界 + 上限保护。

决策记录见 [`docs/adr/`](docs/adr/)，术语表见 [`CONTEXT.md`](CONTEXT.md)。

## 这一版明确不做

- 不做 GEO / IP 归属库（省 10MB 数据，且上游数据文件无许可声明）
- 不做代理、不做 IPv6 扫描（v1 只扫 IPv4）
- 不生成 Xray 配置（只给判定与导出，密钥与 config 由你自己填）
- 不做应用层登录（认证是 SSH 的事）

## 开发

```bash
gofmt -l ./cmd ./internal   # 应为空
go vet ./...
go test ./...               # 全部离线：本地 TLS 夹具 + tcell 模拟屏
```

`internal/tlstest` 会起本地 TLS 服务器（自签 CA、可控 ALPN / 曲线 / 协议版本），所以每条硬门槛的失败路径都能离线覆盖，不需要真实外网。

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

## 策略参考与许可

本项目以 [MIT](LICENSE) 发布，**代码全部自研**，只借鉴了两个上游的探测与判定思路：

- [XTLS/RealiTLScanner](https://github.com/XTLS/RealiTLScanner)（MPL-2.0）：无 SNI 取默认证书、`h2` / X25519 判据
- [V2RaySSR/RealityChecker](https://github.com/V2RaySSR/RealityChecker)（无 LICENSE 文件，视为保留所有权利）：判定项划分与批量流程

因此：不复制任何上游代码；不打包上游数据文件（`Country.mmdb`、`gfwlist.conf`、`hot_websites.txt`、`cdn_keywords.txt` 均不随本项目分发）；CDN 与热门站清单为自写内置。详见 [ADR-0004](docs/adr/0004-self-implemented-strategies-and-data.md)。

> [!WARNING]
> 只对你**有权限扫描**的地址使用。批量探测会对你扫的机器产生真实连接，请自控并发与范围。

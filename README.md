# Reality-ONE

[![ci](https://github.com/G1oow/Reality-ONE/actions/workflows/ci.yml/badge.svg)](https://github.com/G1oow/Reality-ONE/actions/workflows/ci.yml)
[![Go 1.26+](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

跑在 VPS 上的 **Reality 伪装域名查询面板**：行式数字菜单的终端界面，扫描网段找出候选域名，用硬门槛判定哪些真的能当 Reality 的 `serverNames`，再按推荐度排序、导出。

## 快速开始

一键安装（Linux `amd64` / `arm64`，VPS 上不需要 Go）：

```bash
curl -fsSL https://raw.githubusercontent.com/G1oow/Reality-ONE/main/install.sh | bash
```

脚本从 GitHub Releases 取对应架构的二进制，按 `checksums.txt` 校验 sha256，装到 `/usr/local/bin`（不可写时回落到 `~/.local/bin`），最后用 `reality-one version` 自检。装完还会在同一目录创建 `RO` 快捷命令（指向同一二进制的符号链接），**大小写都能用**：

```bash
RO                    # 进面板
ro                    # 一样，小写也认
Ro check example.com  # 直接跑脚本场景，参数原样透传
rO --version          # 四种写法等价
```

Linux 文件名区分大小写，所以脚本会逐个创建 `RO` / `ro` / `Ro` / `rO` 四个链接；如果目标位置已有同名的普通文件（不是符号链接），那个名字会被跳过并提示，不会被覆盖。

装完敲 `reality-one` 就是主菜单。它是行式的：打印编号、读一行输入，不占全屏、不依赖方向键：

```text
============================================================
 Reality-ONE 0.4.2 · Reality 伪装域名查询面板
============================================================
 1) 快速体检    输入一个域名，直接判定能不能当伪装域名
 2) 一键测试    识别出口 IP / ASN / 地区 → 生成候选池 → 批量扫描 → 给出最佳域名
 3) 候选池      查看本次结果、逐条详情与导出
 4) 更新        检查并安装新版本
 5) 设置        端口 / 并发 / 超时 / 上限 / 软信号
 6) 关于        版本、判定口径与许可
 q) 退出
------------------------------------------------------------
 端口 443 · 并发 32 · 超时 8s · 上限 4096 · 软信号 开 · 当前 无结果
选择 [1-6/q]:
```

输编号回车就行：`TERM=dumb`、tmux / mosh、手机 SSH 客户端都能用，退出后菜单与结果还留在滚动缓冲里，也能用管道喂输入（`printf '1\nexample.com\n\nq\n' | reality-one`）。不进面板只跑脚本时用 `reality-one check example.com`。脚本参数与源码构建见 [安装](#安装)。

> Reality 的 dest 填 `IP:443` 时，客户端握手用的 SNI 必须能从这台 IP 上拿到匹配的证书，否则握手直接失败。所以"证书里出现过这个域名"远远不够——必须回连验证。

## 它是怎么判的

```text
候选来源（三种入口）
      ├─ 快速体检：一个域名 → 解析成 IP
      ├─ 一键测试：出口 ASN 前缀（无通过候选时回退同地区）→ 采样一批 IP
      └─ 脚本：reality-one scan 接受 IP / CIDR / 域名
      │
      ├─ 无 SNI 握手 → 服务器默认证书 → 域名列表（剔除通配符，单 IP 最多取 5 个）
      │
      └─ 带 SNI 回连同一 IP → 六条硬门槛 → 全过？
                                          ├─ 是 → 软信号降分 → A / B / C / D
                                          └─ 否 → 记为不通过，并记下失败项
```

### 一键测试怎么选候选池

面板的 `2) 一键测试` 不用你填目标，它自己找候选：

```text
出口 IP / ASN / 地区          候选池                              扫描
  cdn-cgi/trace   ─┐
  RIPE stat       ─┴─→  ASN 前缀（主池，最多用掉一半上限预算）  ─┬─→ 有通过候选？→ 停
  失败回退 ipinfo     同地区前缀（ASN 池无通过候选时才扫）      ─┘               └→ 否 → 回退地区
```

| 环节 | 做法 |
|---|---|
| 出口 IP | Cloudflare `cdn-cgi/trace` 的 `ip=`；失败回退 `api.ipify.org` |
| ASN / 地区 | RIPE stat 的 `prefix-overview`（ASN + holder）与 `maxmind-geo-lite`（国家 / 城市）；RIPE 不可用时回退 `ipinfo.io` |
| 主候选池 | 出口 ASN 的 announced IPv4 前缀，按前缀长度优先（`/24` 先于 `/16`），去重后最多 512 条 |
| 回退候选池 | ASN 池里没有任何通过硬门槛的域名时，改用同地区前缀；地区未知或预算用尽则跳过并说明原因 |
| 采样 | 每条前缀取 1 个地址，偏移由 ASN / 地区代码决定，因此同一网络每次结果一致、可复现 |
| 预算 | 全程按设置里的「上限」规划：ASN 阶段最多一半，其余留给地区回退，不会静默超限 |
| 结论 | 合并两个阶段的判定并排序，末尾给出「最高推荐」域名与星级 |

> [!NOTE]
> 星级只是展示：`A ★★★★★`、`B ★★★★`、`C ★★★`、`D ★★`。星数由推荐度映射而来，不改变判定口径，也不参与排序之外的任何计算。

### 结果表与筛选

候选池把每条候选按六个维度成列，**表格排版直接照 [`V2RaySSR/RealityChecker`](https://github.com/V2RaySSR/RealityChecker) 的输出**（同一套 `+---+` 边框、单元格左右各留一空格、每行一条分隔线），两个工具的结果可以直接对照：

```text
+------+------+----------------------+----------------+----------+----------+-----+------+-------+----------+
| 序号 | 判定 | 域名                 | IP             | 握手时间 | 证书时间 | CDN | 热门 | 推荐  | 页面状态 |
+------+------+----------------------+----------------+----------+----------+-----+------+-------+----------+
|   1  | 通过 | cdnjs.cloudflare.com | 154.49.152.9   |   42ms   |   89天   |  无 |   -  | ***** |    200   |
+------+------+----------------------+----------------+----------+----------+-----+------+-------+----------+
|   2  | 通过 | www.apple.com        | 154.49.152.10  |   620ms  |   44天   |  高 |   ✓  | **    |    301   |
+------+------+----------------------+----------------+----------+----------+-----+------+-------+----------+
```

列宽按显示宽度计算（CJK 占 2 列），中英混排不会错位；不输出颜色控制序列，重定向到文件或走管道都能直接读。

| 列 | 取值 | 来源 |
|---|---|---|
| 握手时间 | `42ms`，握手失败为 `-` | 带 SNI 握手的耗时 |
| 证书时间 | 剩余天数 `89天`，过期 `已过期`，取不到证书 `无效` | 叶证书 `NotAfter` |
| CDN | `高` / `中` / `低` / `无` / `未测` | 软信号 `CDN` 的等级 |
| 热门 | `✓`（命中热门站清单）/ `-` / `未测` | 软信号 `热门站` |
| 推荐 | 星数 `*`（A=5 … D=2），未通过硬门槛为 `-` | `judge.Stars`，仅展示 |
| 页面状态 | HTTP 状态码、`不可访问`、`未测` | 软信号阶段的一次 HTTPS 请求 |

> [!IMPORTANT]
> `未测` 与 `无` 不是一回事：关掉软信号（`-no-signals`，或菜单 `5` 里关掉软信号）时不发 HTTPS 请求，CDN / 热门 / 页面状态都没有事实依据，一律记 `未测`，不能当成「没检出」。

在候选池里按 `f` 可以叠加筛选，条件对全部六个维度生效：

| 条件 | 取值 |
|---|---|
| 推荐 | 最低星数 0–5，0 不限 |
| CDN | `0` 不限 / `1` 仅检出 / `2` 仅未检出 |
| 热门 | `0` 不限 / `1` 仅热门 / `2` 排除热门 |
| 证书时间 | 剩余天数下限，0 不限 |
| 页面状态 | `0` 不限 / `1` 可访问 / `2` 仅 200 |

筛选只影响列表显示，头部会显示当前条件与「命中 N / M 条」；**导出始终写完整报告**。序号按筛选结果连续编号，所以 `d <序号>` 指的是筛选后列表里的那一条。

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
> 关掉软信号（`-no-signals`，或在菜单 `5` 里关掉软信号）时不发 HTTPS 请求、不做反向 DNS，分数恒为 0，通过者一律记 A。此时只需要看"通过 / 不通过"。

## 安装

### 一键部署（推荐）

命令见上方 [快速开始](#快速开始)。脚本参数：

| 参数 | 说明 |
|---|---|
| `-v, --version <tag>` | 指定版本，默认取最新 release |
| `-p, --prefix <目录>` | 安装目录，默认 `/usr/local/bin` |
| `--repo <owner/repo>` | 覆盖仓库地址（fork 场景） |
| `--no-verify` | 跳过 sha256 校验 |
| `--no-alias` | 不创建 `RO` / `ro` 快捷命令 |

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

主菜单六项加退出：**快速体检**（输入一个域名直接判）、**一键测试**（按出口 ASN 生成候选池批量扫，给出最高推荐）、**候选池**（看结果 / 详情 / 导出）、**更新**（检查并安装新版本）、**设置**、**关于**。

面板只往 stdout 打菜单与结果、往 stderr 打进度与提示，不进 alt-screen、不发光标控制序列，所以退出后历史输出仍在滚动缓冲里，重定向、`tee`、`script` 都能用。

| 位置 | 输入 |
|---|---|
| 主菜单 | `1`–`6` 进对应页、`q` 退出、直接回车重画菜单 |
| 快速体检 | 一行填**一个域名**；多域名、IP、CIDR 都会被拒并提示改用一键测试或 `scan` 子命令 |
| 一键测试 | 只问「开始？」，候选池与预算由面板规划；出口画像、阶段说明与进度打在 stderr |
| 扫描中 | `Ctrl-C` 取消本次任务，回到菜单（不退出进程） |
| 候选池 | 回车 / `n` 下一页、`p` 上一页、`g <页>` 跳页、`f` 筛选、`d <序号>` 详情、`e` 导出、`q` 返回 |
| 详情 | 回车返回候选池 |
| 导出 | 填路径前缀 → 选 `1` CSV / `2` JSON / `3` 域名列表 |
| 更新 | 自动查询最新 release；有新版时问「现在安装？」（默认否），装完提示重启面板 |
| 设置 | 逐项输入，回车保留当前值，最后确认保存；`c` 清除上次快照 |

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

# 面板也能用管道喂输入（自测 / 无交互场景）
printf '1\nexample.com\n\nq\n' | reality-one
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

> [!NOTE]
> 面板里**不再提供网段扫描**（`2) 一键测试` 取代了它）。批量 / CIDR / IP 目标仍然走 `reality-one scan`，行为与参数没变。

装好之后 `reality-one` 与 `RO` 是同一个程序的两个入口，参数完全等价：`RO` 只是更短，适合高频敲。`RO` 是符号链接，删掉它不影响 `reality-one`。大小写四种写法（`RO` / `ro` / `Ro` / `rO`）都指向同一个二进制。

## 边界与上限

| 项 | 值 | 行为 |
|---|---|---|
| 工作单元上限 | 默认 4096，最大 65536 | 展开后超过就报错退出，不静默截断 |
| 并发上限 | 256 | 超出按 256 处理 |
| 单 CIDR 展开 | `1 << 20` | 硬保护，避免误输入巨型网段时吃光内存 |
| 单 IP 候选 | 5 | 只取默认证书里的前 5 个可用域名（通配符会被剔除） |
| 协议 | IPv4 | v1 只扫 IPv4，IPv6 目标直接报错 |
| 一键测试前缀池 | 512 条 | ASN 与国家前缀列表都按前缀长度优先截断，避免大厂 ASN（实测 5938 条）失控 |
| 一键测试预算 | 按「上限」规划 | ASN 阶段最多一半，其余留给地区回退；规划结果会先打印 |

## 更新

面板 `4) 更新` 会查 GitHub Releases 的最新 tag：已是最新就直说；有新版则显示 tag、发布日期与发布页，问「现在安装？」（默认否）。

确认后走与 `install.sh` 相同的校验链路：

1. 下载 `reality-one-linux-<arch>` 与 `checksums.txt`；
2. 比对 sha256，不一致直接放弃，**不动现有二进制**；
3. 写到当前可执行文件同目录的临时文件，沿用原权限，再 `rename` 覆盖；
4. 提示「重启面板后生效」。

> [!IMPORTANT]
> 自更新只支持 Linux（release 只发 linux/amd64 与 linux/arm64）。目录不可写、GitHub API 限流或任何一步失败时，面板会打印错误并给出手动命令：
>
> ```bash
> curl -fsSL https://raw.githubusercontent.com/G1oow/Reality-ONE/main/install.sh | bash
> ```

## 状态与配置

| 内容 | 路径 |
|---|---|
| 配置 | `os.UserConfigDir()/reality-one/config.json`（Linux 通常是 `~/.config/reality-one/`） |
| 上次结果快照 | 同目录 `last-run.json`，启动时询问是否载入 |

优先级：命令行 flag > 配置文件 > 内置默认。菜单 `5` 设置的改动会写回配置文件；配置与快照都是原子写（临时文件 + rename），设置里也能清除快照。

## 和其他工具的做法差异

- **「被墙」「国内 IP」不是硬门槛**：面板跑在境外 VPS 上，被墙检测判的是别处的网络，这类线索只在推荐度层面参考。
- **保留并强化同站校验**：`RealiTLScanner` v2 重写后去掉了回连验证，只按默认证书里的域名出结论，会混进大量"域名看着对、实际不托管在这台机器上"的假候选。
- **禁用了单 IP 的无限扩展**：上游给单个 IP 时会朝两侧无限扫描（`utils.go:139`），面板里一律有界 + 上限保护。

决策记录见 [`docs/adr/`](docs/adr/)，术语表见 [`CONTEXT.md`](CONTEXT.md)。

## 这一版明确不做

- 不做 GEO / IP 归属库（省 10MB 数据，且上游数据文件无许可声明）；一键测试的 ASN / 地区是在线查询，不打包任何数据文件
- 不做代理、不做 IPv6 扫描（v1 只扫 IPv4）
- 不生成 Xray 配置（只给判定与导出，密钥与 config 由你自己填）
- 不做应用层登录（认证是 SSH 的事）

## 开发

```bash
gofmt -l ./cmd ./internal   # 应为空
go vet ./...
go test ./...               # 全部离线：本地 TLS 夹具 + 面板输出断言
```

`internal/tlstest` 会起本地 TLS 服务器（自签 CA、可控 ALPN / 曲线 / 协议版本），所以每条硬门槛的失败路径都能离线覆盖，不需要真实外网。

```text
cmd/reality-one        入口
internal/model         领域对象（Candidate / Verdict / Signal / Report）
internal/model         领域对象（Candidate / Verdict / Signal / Report）
internal/probe         TLS 握手、HTTP 软信号、目标解析与展开
internal/judge         硬门槛 + 同站校验 + 软信号 + 推荐度（含星级映射）
internal/egress        出口 IP / ASN / 地区查询与前缀池采样
internal/onetest       一键测试编排（ASN 主池 + 地区回退）
internal/update        检查最新 release 与自更新（sha256 校验）
internal/scan          并发编排与事件、最高推荐
internal/view          结果表的六个展示维度与筛选口径
internal/ui            行式菜单面板（菜单/单域名体检/一键测试/进度/候选池/筛选/详情/更新/设置/导出）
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

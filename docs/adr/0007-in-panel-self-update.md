# 自更新放在二进制里，不再加第二个脚本

之前升级只有一条路：重新跑一遍 `install.sh`。要把它做成面板里能点的功能，有两个选择——再写一个 `update.sh`，或者把检查与安装放进 Go 二进制。

## Decision

在面板里加 `4) 更新`，由 `internal/update` 实现：

- `GET https://api.github.com/repos/G1oow/Reality-ONE/releases/latest` 取最新 tag（必须带 `User-Agent`；403 / 429 提示限流）。
- `CompareVersion` 按 `.` 拆段做数字比较，去 `v` 前缀，`dev` 视为最旧；不引入语义化版本库。
- 安装链路与 `install.sh` 完全一致：下载 `reality-one-linux-<arch>` 与 `checksums.txt` → 比对 sha256 → 写当前可执行文件同目录的临时文件 → 沿用原文件权限 → `rename` 覆盖。
- 任何一步失败都不动现有二进制：sha256 不匹配直接放弃，临时文件清理干净。
- 失败时打印手动兜底命令 `curl -fsSL .../install.sh | bash`。

## Considered Options

- **新增 `update.sh`**：下载 / 校验 / 替换逻辑要在 shell 与 Go 里各维护一份，两边的 checksums 解析、sudo 处理、原子替换容易漂移，否决。
- **只提示「有新版本」不自动装**：用户还得回终端敲命令，等于没做，否决。
- **用第三方自更新库**（如 `minio/selfupdate`）：为一件事引入依赖，且它自带一套校验语义，与本项目的 `checksums.txt` 不完全对齐，否决。

## Consequences

- 只支持 Linux：release 只发 `linux/amd64` 与 `linux/arm64`，其他平台明确报错并提示从源码构建。
- 二进制装在不可写目录（如 `/usr/local/bin` 且非 root）时无法自更新，错误信息直接引导用 `sudo` 运行或改用 `install.sh`。
- 更新后需要重启面板才生效——运行中的进程不会替换自己已加载的镜像。（后续由 ADR 0012 改为 `syscall.Exec` 原地重启。）
- 与 `install.sh` 共享同一条信任链（GitHub Releases + sha256），没有引入新的信任来源。
- 测试全部离线：用 `httptest` 伪造 GitHub API 与资产，覆盖版本比较、限流、校验成功 / 失败、非 Linux 拒绝与临时文件清理。

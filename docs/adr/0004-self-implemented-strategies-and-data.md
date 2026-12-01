# 策略重写而非复用上游代码；软信号清单自写内置

上游的法律状态决定了这个项目的代码来源：RealiTLScanner 是 MPL-2.0（文件级 copyleft，复制过的文件必须保留 MPL 声明），RealityChecker 没有任何 LICENSE 文件（视为保留所有权利），两者依赖的数据文件（`Country.mmdb`、`gfwlist.conf`、`hot_websites.txt`、`cdn_keywords.txt`）许可均未声明。因此：不复制任何上游代码，探测与判定按策略重写；不打包上游数据文件；CDN 与热门站判定用自写清单 + 响应头特征 + 反向 DNS；项目以 MIT 发布，README 只声明"策略参考"与出处。

## Considered Options

- **复制 RealiTLScanner 的 `scanner.go` 并保留 MPL 声明**：合规但会把一个 MPL 文件混进 MIT 项目，许可边界变复杂；我们只需要它那几十行握手判据，重写更省事。
- **首次运行下载上游数据文件**：否决，依赖上游存活且许可依旧不明。

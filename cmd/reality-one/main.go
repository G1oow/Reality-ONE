// Command reality-one 是一个跑在 VPS 上的 Reality 伪装域名查询面板。
package main

import (
	"os"

	"github.com/G1oow/Reality-ONE/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}

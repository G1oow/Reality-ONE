//go:build !unix

package ui

import "fmt"

// restartProcess 在非 Unix 平台无法原地替换进程镜像，交给调用方提示手动启动。
func restartProcess(path string) error {
	return fmt.Errorf("当前平台不支持自动重启，请手动运行 %s", path)
}

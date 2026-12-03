//go:build unix

package ui

import (
	"os"
	"syscall"
)

// restartProcess 用刚安装的二进制替换当前进程镜像，参数与环境保持不变。
func restartProcess(path string) error {
	argv := make([]string, 0, len(os.Args))
	argv = append(argv, path)
	argv = append(argv, os.Args[1:]...)
	return syscall.Exec(path, argv, os.Environ())
}

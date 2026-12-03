package ui

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"github.com/G1oow/Reality-ONE/internal/update"
)

// installRelease 把 release 装到当前可执行文件。
func installRelease(ctx context.Context, c *update.Client, rel update.Release) (string, error) {
	dest, err := update.Executable()
	if err != nil {
		return "", err
	}
	return c.Install(ctx, rel, dest)
}

// showUpdate 检查最新版本并在确认后自更新。
func (a *App) showUpdate() error {
	a.screen.Clear()
	fmt.Fprint(a.out, a.headingLine("更新"))
	fmt.Fprintf(a.out, " 当前版本 %s\n", Version)
	fmt.Fprint(a.out, a.dim(" 正在查询最新 release ...\n"))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	rel, err := a.checkUpdateFn(ctx)
	if err != nil {
		a.warn("检查更新失败：%v", err)
		a.printUpdateFallback()
		_, lineErr := a.line("\n回车返回菜单: ")
		return lineErr
	}

	latest := strings.TrimSpace(rel.Tag)
	cmp, cmpErr := update.CompareVersion(Version, latest)
	if cmpErr != nil {
		a.warn("版本号无法比较（本地 %q / 远端 %q）：%v", Version, latest, cmpErr)
		a.printUpdateFallback()
		_, lineErr := a.line("\n回车返回菜单: ")
		return lineErr
	}
	if cmp >= 0 {
		fmt.Fprintf(a.out, " 已是最新（最新 %s）。\n", latest)
		_, lineErr := a.line("\n回车返回菜单: ")
		return lineErr
	}

	fmt.Fprintf(a.out, " 发现新版本 %s", latest)
	if !rel.Published.IsZero() {
		fmt.Fprintf(a.out, "（%s 发布）", rel.Published.Format("2006-01-02"))
	}
	fmt.Fprintln(a.out)
	if rel.URL != "" {
		fmt.Fprintf(a.out, " 发布页 %s\n", rel.URL)
	}

	ok, err := a.confirm(" 现在安装？", false)
	if err != nil {
		return err
	}
	if !ok {
		fmt.Fprint(a.out, " 已取消，未做任何改动。\n")
		_, lineErr := a.line("\n回车返回菜单: ")
		return lineErr
	}

	fmt.Fprint(a.out, " 下载并校验 sha256 ...\n")
	dest, installErr := a.installUpdateFn(ctx, rel)
	if installErr != nil {
		a.warn("安装失败：%v", installErr)
		a.printUpdateFallback()
		_, lineErr := a.line("\n回车返回菜单: ")
		return lineErr
	}
	fmt.Fprintf(a.out, " 已更新到 %s：%s\n", latest, dest)
	if removed, cleanupErr := a.cleanupUpdateFn(dest); cleanupErr != nil {
		a.warn("旧版残留清理失败：%v", cleanupErr)
	} else if removed > 0 {
		fmt.Fprintf(a.out, " 已清理旧版残留 %d 个文件。\n", removed)
	}
	fmt.Fprint(a.out, " 正在启动新版面板 ...\n")

	// syscall.Exec 不会执行 defer，先恢复终端再替换进程镜像。
	a.screen.Leave()
	if restartErr := a.restartFn(dest); restartErr != nil {
		a.screen.Enter()
		a.screen.Clear()
		fmt.Fprint(a.out, a.headingLine("更新"))
		fmt.Fprintf(a.out, " 已更新到 %s：%s\n", latest, dest)
		a.warn("自动启动失败：%v", restartErr)
		fmt.Fprintf(a.out, " 请手动运行 %s。\n", dest)
		_, lineErr := a.line("\n回车返回菜单: ")
		return lineErr
	}
	return io.EOF
}

// printUpdateFallback 在失败时给出可复制的手动命令。
func (a *App) printUpdateFallback() {
	fmt.Fprintf(a.out, " 手动更新：curl -fsSL %s | bash\n", update.InstallScriptURL)
}

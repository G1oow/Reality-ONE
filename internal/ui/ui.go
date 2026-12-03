// Package ui 是面板本体：行式数字菜单，不占全屏、不依赖方向键与 terminfo。
package ui

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/G1oow/Reality-ONE/internal/config"
	"github.com/G1oow/Reality-ONE/internal/model"
	"github.com/G1oow/Reality-ONE/internal/onetest"
	"github.com/G1oow/Reality-ONE/internal/scan"
	"github.com/G1oow/Reality-ONE/internal/store"
	"github.com/G1oow/Reality-ONE/internal/update"
)

// Version 是面板版本号。
const Version = "0.6.0"

// scanFn 与 scan.Run 同签名，抽成字段便于离线测试注入。
type scanFn func(ctx context.Context, input string, opt scan.Options, emit func(scan.Event)) (*model.Report, error)

// onetestFn 与 onetest.Run 同签名，抽成字段便于离线测试注入。
type onetestFn func(ctx context.Context, opt scan.Options, deps onetest.Deps, emit func(scan.Event)) (onetest.Result, error)

// App 持有整个面板的状态。
type App struct {
	cfg    config.Config
	report *model.Report

	in     *bufio.Reader
	out    io.Writer
	errOut io.Writer
	screen *screen

	scanFn      scanFn
	onetestFn   onetestFn
	onetestDeps onetest.Deps
	saveCfg     func(config.Config) error
	cfgPath     func() (string, error)
	saveSnap    func(*model.Report) error
	loadSnap    func() (*model.Report, error)
	peekSnap    func() (store.Summary, error)
	dropSnap    func() error

	checkUpdateFn   func(context.Context) (update.Release, error)
	installUpdateFn func(context.Context, update.Release) (string, error)
	cleanupUpdateFn func(string) (int, error)
	restartFn       func(string) error
	execPath        func() (string, error)
}

// New 构造面板；屏幕与输入流由调用方决定，便于管道与测试。
func New(cfg config.Config, in io.Reader, out, errOut io.Writer) *App {
	upd := update.New()
	return &App{
		cfg:             cfg,
		in:              bufio.NewReader(in),
		out:             out,
		errOut:          errOut,
		screen:          newScreen(out),
		scanFn:          scan.Run,
		onetestFn:       onetest.Run,
		onetestDeps:     onetest.Default(),
		saveCfg:         func(c config.Config) error { return c.Save() },
		cfgPath:         config.Path,
		saveSnap:        store.Save,
		loadSnap:        store.Load,
		peekSnap:        store.Peek,
		dropSnap:        store.Remove,
		checkUpdateFn:   upd.Latest,
		installUpdateFn: func(ctx context.Context, rel update.Release) (string, error) { return installRelease(ctx, upd, rel) },
		cleanupUpdateFn: update.Cleanup,
		restartFn:       restartProcess,
		execPath:        update.Executable,
	}
}

// Run 进入菜单主循环。输入流结束（EOF）视为正常退出。
func (a *App) Run() error {
	a.screen.Enter()
	defer a.screen.Leave()
	a.maybeLoadSnapshot()
	for {
		if err := a.menuOnce(); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// menuOnce 画一次菜单并处理一个选择。
func (a *App) menuOnce() error {
	a.screen.Clear()
	a.printMenu()
	choice, err := a.line("选择 [1-5/q]: ")
	if err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(choice)) {
	case "", "m", "menu":
		return nil
	case "1":
		return a.runOneTest()
	case "2":
		return a.runCheck()
	case "3":
		return a.showPool()
	case "4":
		return a.showUpdate()
	case "5":
		return a.showSettings()
	case "q", "quit", "exit", "0":
		return io.EOF
	}
	a.warn("无法识别的选择 %q，请从菜单里挑一项。", choice)
	return nil
}

const (
	rule = "============================================================"
	thin = "------------------------------------------------------------"
)

func (a *App) printMenu() {
	fmt.Fprintf(a.out, "\n%s\n%s\n%s\n", a.dim(rule), a.title(fmt.Sprintf(" Reality-ONE %s · Reality 伪装域名查询面板", Version)), a.dim(rule))
	fmt.Fprintf(a.out, " %s    自动找可用域名\n", a.accent("1) 一键测试"))
	fmt.Fprintf(a.out, " %s    单域名可用性检查\n", a.accent("2) 快速体检"))
	fmt.Fprintf(a.out, " %s      查看全部结果与导出\n", a.accent("3) 候选池"))
	fmt.Fprintf(a.out, " %s        安装新版本\n", a.accent("4) 更新"))
	fmt.Fprintf(a.out, " %s        扫描参数（端口 / 并发 / 超时）\n", a.accent("5) 设置"))
	fmt.Fprintf(a.out, " %s\n", a.dim("q) 退出"))
	fmt.Fprintf(a.out, "%s\n %s\n", a.dim(thin), a.dim(a.statusLine()))
}

func (a *App) paramsLine() string {
	return fmt.Sprintf("端口 %d · 并发 %d · 超时 %ds · 上限 %d · 软信号 %s",
		a.cfg.Port, a.cfg.Concurrency, a.cfg.TimeoutSec, a.cfg.Limit, onOff(a.cfg.Signals))
}

func (a *App) statusLine() string {
	loaded := "无结果"
	if a.report != nil {
		loaded = fmt.Sprintf("%d 条结果（%s）", len(a.report.Verdicts), kindText(a.report.Kind))
	}
	return a.paramsLine() + " · 当前 " + loaded
}

func kindText(kind string) string {
	switch kind {
	case "scan":
		return "批量扫描"
	case "check":
		return "快速体检"
	case onetest.Kind:
		return "一键测试"
	case "":
		return "未知"
	}
	return kind
}

func onOff(b bool) string {
	if b {
		return "开"
	}
	return "关"
}

// line 打印提示并读一行；输入流结束返回 io.EOF。
func (a *App) line(prompt string) (string, error) {
	fmt.Fprint(a.out, prompt)
	raw, err := a.in.ReadString('\n')
	if err != nil && raw == "" {
		if errors.Is(err, io.EOF) {
			fmt.Fprintln(a.out)
			return "", io.EOF
		}
		return "", err
	}
	return strings.TrimRight(raw, "\r\n"), nil
}

// confirm 读一次 y/n，空输入取默认值。
func (a *App) confirm(prompt string, def bool) (bool, error) {
	hint := "y/N"
	if def {
		hint = "Y/n"
	}
	ans, err := a.line(fmt.Sprintf("%s (%s): ", prompt, hint))
	if err != nil {
		return def, err
	}
	switch strings.ToLower(strings.TrimSpace(ans)) {
	case "":
		return def, nil
	case "y", "yes", "是":
		return true, nil
	case "n", "no", "否":
		return false, nil
	}
	return def, nil
}

// askInt 读一个整数，空输入或越界时保留当前值。
func (a *App) askInt(prompt string, cur, min, max int) (int, error) {
	ans, err := a.line(fmt.Sprintf("%s [%d]: ", prompt, cur))
	if err != nil {
		return cur, err
	}
	ans = strings.TrimSpace(ans)
	if ans == "" {
		return cur, nil
	}
	n, convErr := strconv.Atoi(ans)
	if convErr != nil || n < min || n > max {
		a.warn("%q 不是 %d..%d 之间的整数，保留 %d。", ans, min, max, cur)
		return cur, nil
	}
	return n, nil
}

// warn 把提示写到 stderr，不污染重定向到文件的菜单与结果。
func (a *App) warn(format string, args ...any) {
	fmt.Fprintf(a.errOut, " "+format+"\n", args...)
}

// maybeLoadSnapshot 启动时发现上次结果就问一句要不要载入。
func (a *App) maybeLoadSnapshot() {
	a.screen.Clear()
	if a.peekSnap == nil {
		return
	}
	sum, err := a.peekSnap()
	if err != nil {
		return
	}
	fmt.Fprintf(a.out, "\n发现上次结果：%s，共 %d 条，通过 %d 条。\n  快照 %s\n",
		shortTime(sum.Started), sum.Count, sum.Passed, sum.Path)
	ok, err := a.confirm("载入这份结果？", true)
	if err != nil || !ok {
		return
	}
	r, err := a.loadSnap()
	if err != nil {
		a.warn("载入失败：%v", err)
		return
	}
	a.report = r
	fmt.Fprintf(a.out, " 已载入 %d 条结果。\n", len(r.Verdicts))
}

func shortTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format("2006-01-02 15:04")
}

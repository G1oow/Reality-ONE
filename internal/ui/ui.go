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
const Version = "0.4.2"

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
		execPath:        update.Executable,
	}
}

// Run 进入菜单主循环。输入流结束（EOF）视为正常退出。
func (a *App) Run() error {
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
	a.printMenu()
	choice, err := a.line("选择 [1-6/q]: ")
	if err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(choice)) {
	case "", "m", "menu":
		return nil
	case "1":
		return a.runCheck()
	case "2":
		return a.runOneTest()
	case "3":
		return a.showPool()
	case "4":
		return a.showUpdate()
	case "5":
		return a.showSettings()
	case "6":
		return a.showAbout()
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
	fmt.Fprintf(a.out, "\n%s\n Reality-ONE %s · Reality 伪装域名查询面板\n%s\n", rule, Version, rule)
	fmt.Fprint(a.out, " 1) 快速体检    输入一个域名，直接判定能不能当伪装域名\n")
	fmt.Fprint(a.out, " 2) 一键测试    识别出口 IP / ASN / 地区 → 生成候选池 → 批量扫描 → 给出最佳域名\n")
	fmt.Fprint(a.out, " 3) 候选池      查看本次结果、逐条详情与导出\n")
	fmt.Fprint(a.out, " 4) 更新        检查并安装新版本\n")
	fmt.Fprint(a.out, " 5) 设置        端口 / 并发 / 超时 / 上限 / 软信号\n")
	fmt.Fprint(a.out, " 6) 关于        版本、判定口径与许可\n")
	fmt.Fprint(a.out, " q) 退出\n")
	fmt.Fprintf(a.out, "%s\n %s\n", thin, a.statusLine())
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

func (a *App) showAbout() error {
	fmt.Fprintf(a.out, "\n%s\n Reality-ONE %s\n%s\n\n", rule, Version, rule)
	fmt.Fprint(a.out, `一个跑在 VPS 上的行式菜单面板：单域名体检、按出口 ASN 一键批量测试，
再给出可用的 Reality 伪装域名与最高推荐。

硬门槛（缺一即不可用）
  可达 · TLS 1.3 · ALPN h2 · 证书链可信 · 同站校验 · X25519

软信号（只影响推荐度，不否决）
  CDN · 热门站 · 握手延迟 · 页面状态码 · 重定向

推荐度与星级
  A ★★★★★ · B ★★★★ · C ★★★ · D ★★（星级只是展示，不改变判定口径）

策略参考
  XTLS/RealiTLScanner（MPL-2.0）与 V2RaySSR/RealityChecker 的探测/判定思路；
  代码全部自研，不复制上游实现，也不打包其数据文件。

许可 MIT
`)
	_, err := a.line("\n回车返回菜单: ")
	return err
}

// maybeLoadSnapshot 启动时发现上次结果就问一句要不要载入。
func (a *App) maybeLoadSnapshot() {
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

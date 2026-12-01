// Package ui 是面板本体：菜单驱动的终端界面。
package ui

import (
	"fmt"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/G1oow/Reality-ONE/internal/config"
	"github.com/G1oow/Reality-ONE/internal/model"
)

// Version 是面板版本号。
const Version = "0.1.0"

// runMode 决定运行表单默认落在哪一页语义上。
type runMode int

const (
	modeScan  runMode = iota // 网段扫描
	modeCheck                // 快速体检
)

// App 持有整个面板的状态。
type App struct {
	app    *tview.Application
	pages  *tview.Pages
	cfg    config.Config
	report *model.Report
	status *tview.TextView
	cancel func()
}

// New 构造面板；屏幕由调用方决定，便于测试注入 SimulationScreen。
func New(app *tview.Application, cfg config.Config) *App {
	a := &App{app: app, cfg: cfg}
	a.pages = tview.NewPages()
	a.status = tview.NewTextView().SetDynamicColors(true)
	a.pages.AddPage("menu", a.buildMenu(), true, true)
	a.app.SetRoot(a.pages, true).SetFocus(a.pages)
	return a
}

// Run 进入事件循环。
func (a *App) Run() error {
	return a.app.Run()
}

// Stop 退出事件循环。
func (a *App) Stop() { a.app.Stop() }

// RefreshMenu 在配置或结果变化后重建主菜单。
func (a *App) RefreshMenu() {
	a.pages.AddPage("menu", a.buildMenu(), true, a.currentPage() == "menu")
}

func (a *App) currentPage() string {
	name, _ := a.pages.GetFrontPage()
	return name
}

func (a *App) buildMenu() tview.Primitive {
	list := tview.NewList().
		AddItem("快速体检", "输入域名，直接判定能不能当伪装域名", '1', func() { a.showRunForm(modeCheck) }).
		AddItem("网段扫描", "输入 CIDR / IP，扫出默认证书里的候选并逐个回连校验", '2', func() { a.showRunForm(modeScan) }).
		AddItem("候选池", "查看本次结果、逐条详情与导出", '3', func() { a.showResults() }).
		AddItem("设置", "端口 / 并发 / 超时 / 上限 / 软信号", '4', func() { a.showSettings() }).
		AddItem("关于", "版本、判定口径与许可", '5', func() { a.showAbout() }).
		AddItem("退出", "", 'q', func() { a.app.Stop() })

	list.SetBorder(true).SetTitle(" Reality-ONE 主菜单 ")

	title := tview.NewTextView().SetDynamicColors(true).SetTextAlign(tview.AlignCenter).
		SetText("[::b]Reality-ONE[-:-:-]  Reality 伪装域名查询面板\n[gray]扫描发现 → 候选池 → 硬门槛判定 → 推荐度排序[-]")

	flex := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(title, 4, 0, false).
		AddItem(list, 0, 1, true).
		AddItem(a.status, 1, 0, false)

	a.updateStatus()
	return flex
}

func (a *App) updateStatus() {
	loaded := "无结果"
	if a.report != nil {
		loaded = fmt.Sprintf("%d 条结果（%s）", len(a.report.Verdicts), a.report.Kind)
	}
	a.status.SetText(fmt.Sprintf(
		" [gray]端口 %d · 并发 %d · 超时 %ds · 上限 %d · 软信号 %s · 当前 %s[-]",
		a.cfg.Port, a.cfg.Concurrency, a.cfg.TimeoutSec, a.cfg.Limit, onOff(a.cfg.Signals), loaded))
}

func onOff(b bool) string {
	if b {
		return "开"
	}
	return "关"
}

func (a *App) showAbout() {
	text := fmt.Sprintf(`[::b]Reality-ONE %s[-:-:-]

一个跑在 VPS 上的菜单驱动终端面板：扫描网段找出候选域名，
判定哪些能当 Reality 的伪装域名。

[yellow]硬门槛[-]（缺一即不可用）
  可达 · TLS 1.3 · ALPN h2 · 证书链可信 · 同站校验 · X25519

[gray]软信号[-]（只影响推荐度，不否决）
  CDN · 热门站 · 握手延迟 · 页面状态码 · 重定向

[gray]策略参考[-]
  XTLS/RealiTLScanner（MPL-2.0）与 V2RaySSR/RealityChecker 的探测/判定思路；
  代码全部自研，不复制上游实现，也不打包其数据文件。

[gray]许可[-] MIT
`, Version)

	view := tview.NewTextView().SetDynamicColors(true).SetScrollable(true).SetText(text)
	view.SetBorder(true).SetTitle(" 关于 ")
	hint := tview.NewTextView().SetDynamicColors(true).SetText("[gray]Esc 返回主菜单[-]")

	root := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(view, 0, 1, true).
		AddItem(hint, 1, 0, false)

	view.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		if ev.Key() == tcell.KeyEscape {
			a.pages.SwitchToPage("menu")
			return nil
		}
		return ev
	})

	a.setPage("about", root)
}

// setPage 注册并切换一个整页。
func (a *App) setPage(name string, p tview.Primitive) {
	a.pages.RemovePage(name)
	a.pages.AddPage(name, p, true, true)
	a.pages.SwitchToPage(name)
}

// alert 在页面之上弹一个单按钮提示。
func (a *App) alert(title, text string, done func()) {
	m := tview.NewModal().
		SetText(text).
		AddButtons([]string{"好"}).
		SetDoneFunc(func(int, string) {
			a.pages.RemovePage("modal")
			a.pages.SwitchToPage(a.fallbackPage())
			if done != nil {
				done()
			}
		})
	m.SetTitle(" " + title + " ").SetBorder(true)
	a.pages.RemovePage("modal")
	a.pages.AddPage("modal", centered(m, 72, 14), true, true)
	a.app.SetFocus(m)
}

func (a *App) fallbackPage() string {
	if a.currentPage() == "modal" {
		return "menu"
	}
	return a.currentPage()
}

// centered 把一个控件放进屏幕中央的固定尺寸框里。
func centered(p tview.Primitive, width, height int) tview.Primitive {
	row := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(nil, 0, 1, false).
		AddItem(p, height, 0, true).
		AddItem(nil, 0, 1, false)
	return tview.NewFlex().
		AddItem(nil, 0, 1, false).
		AddItem(row, width, 0, true).
		AddItem(nil, 0, 1, false)
}

func shortTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format("2006-01-02 15:04")
}

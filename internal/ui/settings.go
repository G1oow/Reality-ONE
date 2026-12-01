package ui

import (
	"fmt"
	"strconv"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/G1oow/Reality-ONE/internal/config"
	"github.com/G1oow/Reality-ONE/internal/store"
)

// showSettings 展示可调参数，保存后写回配置文件。
func (a *App) showSettings() {
	cfg := a.cfg

	port := tview.NewInputField().SetLabel("端口          ").SetText(strconv.Itoa(cfg.Port)).SetFieldWidth(10)
	conc := tview.NewInputField().SetLabel("并发          ").SetText(strconv.Itoa(cfg.Concurrency)).SetFieldWidth(10)
	tmo := tview.NewInputField().SetLabel("超时(秒)      ").SetText(strconv.Itoa(cfg.TimeoutSec)).SetFieldWidth(10)
	limit := tview.NewInputField().SetLabel("上限(单元)    ").SetText(strconv.Itoa(cfg.Limit)).SetFieldWidth(10)
	signals := tview.NewCheckbox().SetLabel("采集软信号    ").SetChecked(cfg.Signals)

	path, _ := config.Path()

	form := tview.NewForm().
		AddFormItem(port).
		AddFormItem(conc).
		AddFormItem(tmo).
		AddFormItem(limit).
		AddFormItem(signals).
		AddButton("保存", func() {
			next := a.cfg
			next.Port = atoiOr(port.GetText(), next.Port)
			next.Concurrency = atoiOr(conc.GetText(), next.Concurrency)
			next.TimeoutSec = atoiOr(tmo.GetText(), next.TimeoutSec)
			next.Limit = atoiOr(limit.GetText(), next.Limit)
			next.Signals = signals.IsChecked()
			if err := next.Save(); err != nil {
				a.alert("保存失败", err.Error(), nil)
				return
			}
			a.cfg = next
			a.RefreshMenu()
			a.updateStatus()
			a.pages.SwitchToPage("menu")
			a.app.SetFocus(a.pages)
		}).
		AddButton("清除快照", func() {
			if err := store.Remove(); err != nil {
				a.alert("清除失败", err.Error(), nil)
				return
			}
			a.alert("已清除", "上次结果快照已删除。", nil)
		}).
		AddButton("返回", func() {
			a.pages.SwitchToPage("menu")
			a.app.SetFocus(a.pages)
		})
	form.SetBorder(true).SetTitle(" 设置 ")

	note := tview.NewTextView().SetDynamicColors(true).SetText(fmt.Sprintf(
		"[gray]配置文件：%s\n上限同时是单次任务的硬保护：超过就拒绝执行，不会静默截断。[-]",
		tview.Escape(path)))

	root := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(form, 11, 0, true).
		AddItem(note, 3, 0, false)

	form.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		if ev.Key() == tcell.KeyEscape {
			a.pages.SwitchToPage("menu")
			a.app.SetFocus(a.pages)
			return nil
		}
		return ev
	})

	a.setPage("settings", root)
	a.app.SetFocus(port)
}

// PromptSnapshot 在启动时询问是否载入上次结果；没有快照则什么都不做。
func (a *App) PromptSnapshot() {
	sum, err := store.Peek()
	if err != nil {
		return
	}
	text := fmt.Sprintf("发现上次结果：%s\n共 %d 条，通过 %d 条。\n\n%s",
		shortTime(sum.Started), sum.Count, sum.Passed, sum.Path)

	m := tview.NewModal().SetText(text).
		AddButtons([]string{"载入", "忽略"}).
		SetDoneFunc(func(idx int, _ string) {
			a.pages.RemovePage("snapshot")
			a.pages.SwitchToPage("menu")
			a.app.SetFocus(a.pages)
			if idx != 0 {
				return
			}
			r, err := store.Load()
			if err != nil {
				a.alert("载入失败", err.Error(), nil)
				return
			}
			a.report = r
			a.updateStatus()
			a.RefreshMenu()
			a.showResults()
		})
	m.SetTitle(" 上次结果 ").SetBorder(true)

	a.pages.AddPage("snapshot", centered(m, 76, 14), true, true)
	a.app.SetFocus(m)
}

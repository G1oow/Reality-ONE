package ui

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/G1oow/Reality-ONE/internal/model"
	"github.com/G1oow/Reality-ONE/internal/probe"
	"github.com/G1oow/Reality-ONE/internal/scan"
	"github.com/G1oow/Reality-ONE/internal/store"
)

// showRunForm 展示扫描/体检表单。
func (a *App) showRunForm(mode runMode) {
	targets := tview.NewTextArea().SetText("", false)
	targets.SetBorder(true)
	hint := "每行一个 IP / CIDR / 域名，支持 # 注释"
	if mode == modeCheck {
		targets.SetTitle(" 域名（每行一个） ")
		hint = "每行一个域名，也可直接粘贴多个"
	} else {
		targets.SetTitle(" 目标网段 / IP ")
	}

	port := tview.NewInputField().SetLabel("端口        ").SetText(strconv.Itoa(a.cfg.Port)).SetFieldWidth(8)
	conc := tview.NewInputField().SetLabel("并发        ").SetText(strconv.Itoa(a.cfg.Concurrency)).SetFieldWidth(8)
	tmo := tview.NewInputField().SetLabel("超时(秒)    ").SetText(strconv.Itoa(a.cfg.TimeoutSec)).SetFieldWidth(8)
	limit := tview.NewInputField().SetLabel("上限(单元)  ").SetText(strconv.Itoa(a.cfg.Limit)).SetFieldWidth(8)
	signals := tview.NewCheckbox().SetLabel("采集软信号  ").SetChecked(a.cfg.Signals)

	form := tview.NewForm().
		AddFormItem(port).
		AddFormItem(conc).
		AddFormItem(tmo).
		AddFormItem(limit).
		AddFormItem(signals).
		AddButton("开始", func() {
			a.confirmRun(mode, targets.GetText(), port.GetText(), conc.GetText(), tmo.GetText(), limit.GetText(), signals.IsChecked())
		}).
		AddButton("返回", func() {
			a.pages.SwitchToPage("menu")
			a.app.SetFocus(a.pages)
		})
	form.SetBorder(true).SetTitle(" 参数 ")

	help := tview.NewTextView().SetDynamicColors(true).
		SetText("[gray]Tab 切换字段 · 方向键移动光标 · 开始后可按 Esc 取消[-]")

	root := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(tview.NewTextView().SetDynamicColors(true).SetText(" "+hint), 1, 0, false).
		AddItem(targets, 0, 1, true).
		AddItem(form, 9, 0, false).
		AddItem(help, 1, 0, false)

	targets.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		if ev.Key() == tcell.KeyEscape {
			a.pages.SwitchToPage("menu")
			a.app.SetFocus(a.pages)
			return nil
		}
		return ev
	})

	a.setPage("run", root)
	a.app.SetFocus(targets)
}

// confirmRun 先算出预估规模，让用户确认再开跑。
func (a *App) confirmRun(mode runMode, text, port, conc, tmo, limit string, signals bool) {
	text = strings.TrimSpace(text)
	if text == "" {
		a.alert("没有目标", "请先填入至少一个 IP / CIDR / 域名。", nil)
		return
	}
	specs, err := probe.ParseSpecs(text)
	if err != nil && len(specs) == 0 {
		a.alert("输入无法识别", err.Error(), nil)
		return
	}
	size := probe.TotalSize(specs)
	domains := len(probe.Domains(specs))
	msg := fmt.Sprintf("目标 %d 项，预估 %d 个扫描单元（域名 %d 个）。\n\n开始？", len(specs), size, domains)
	if size > uint64(a.cfg.Limit) {
		msg = fmt.Sprintf("预估 %d 个单元，超过上限 %d。\n\n建议缩小范围，或先在设置里调大上限。\n仍要继续？", size, a.cfg.Limit)
	}

	m := tview.NewModal().SetText(msg).
		AddButtons([]string{"开始", "取消"}).
		SetDoneFunc(func(idx int, _ string) {
			a.pages.RemovePage("modal")
			if idx != 0 {
				a.pages.SwitchToPage("run")
				return
			}
			a.startRun(mode, text, port, conc, tmo, limit, signals)
		})
	m.SetTitle(" 确认 ").SetBorder(true)
	a.pages.RemovePage("modal")
	a.pages.AddPage("modal", centered(m, 72, 14), true, true)
	a.app.SetFocus(m)
}

// startRun 在后台跑扫描，并把事件回流到界面。
func (a *App) startRun(mode runMode, text, port, conc, tmo, limit string, signals bool) {
	cfg := a.cfg
	cfg.Port = atoiOr(port, cfg.Port)
	cfg.Concurrency = atoiOr(conc, cfg.Concurrency)
	cfg.TimeoutSec = atoiOr(tmo, cfg.TimeoutSec)
	cfg.Limit = atoiOr(limit, cfg.Limit)
	cfg.Signals = signals
	a.cfg = cfg

	view := tview.NewTextView().SetDynamicColors(true).SetScrollable(true)
	view.SetBorder(true).SetTitle(" 进度 ")
	view.SetText("[gray]正在准备…[-]")
	view.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		if ev.Key() == tcell.KeyEscape {
			if a.cancel != nil {
				a.cancel()
			}
			return nil
		}
		return ev
	})
	help := tview.NewTextView().SetDynamicColors(true).SetText("[gray]Esc 取消本次任务[-]")
	root := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(view, 0, 1, true).
		AddItem(help, 1, 0, false)
	a.setPage("progress", root)
	a.app.SetFocus(view)

	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel

	var (
		mu    sync.Mutex
		lines []string
		done  int
		total int
		pass  int
		fail  int
	)

	render := func() {
		var sb strings.Builder
		bar := progressBar(done, total, 40)
		fmt.Fprintf(&sb, "%s  %d/%d\n\n", bar, done, total)
		fmt.Fprintf(&sb, "[green]通过 %d[-]   [red]不通过 %d[-]\n\n", pass, fail)
		sb.WriteString("[gray]最近动态[-]\n")
		start := 0
		if len(lines) > 12 {
			start = len(lines) - 12
		}
		for _, l := range lines[start:] {
			sb.WriteString(l)
			sb.WriteByte('\n')
		}
		view.SetText(sb.String())
	}

	opts := cfg.ScanOptions()
	go func() {
		report, err := scan.Run(ctx, text, opts, func(ev scan.Event) {
			mu.Lock()
			switch ev.Kind {
			case scan.EventPlan:
				total = ev.Total
			case scan.EventProgress:
				done = ev.Done
				if ev.Note != "" {
					lines = append(lines, "[gray]"+tview.Escape(ev.Note)+"[-]")
				}
			case scan.EventNote:
				lines = append(lines, "[yellow]"+tview.Escape(ev.Note)+"[-]")
			case scan.EventVerdict:
				if ev.Verdict != nil {
					if ev.Verdict.Pass {
						pass++
					} else {
						fail++
					}
					lines = append(lines, verdictLine(ev.Verdict))
				}
			}
			mu.Unlock()
			a.app.QueueUpdateDraw(render)
		})
		a.app.QueueUpdateDraw(func() {
			a.finishRun(report, err)
		})
	}()
}

func (a *App) finishRun(report *model.Report, err error) {
	a.cancel = nil
	if err != nil {
		if ctxErr := err; ctxErr != nil && report != nil {
			a.report = report
			a.updateStatus()
		}
		a.alert("任务未完成", err.Error(), nil)
		if report != nil && len(report.Verdicts) > 0 {
			a.showResults()
		}
		return
	}
	a.report = report
	if serr := store.Save(report); serr != nil {
		a.alert("快照未保存", serr.Error(), nil)
	} else {
		a.updateStatus()
		a.showResults()
	}
}

func verdictLine(v *model.Verdict) string {
	if v.Pass {
		return fmt.Sprintf("[green]✔ %s[-] (%s / %s)", tview.Escape(v.Candidate.Domain), v.Candidate.IP, v.Grade)
	}
	return fmt.Sprintf("[red]✘ %s[-] (%s) %s", tview.Escape(v.Candidate.Domain), v.Candidate.IP,
		tview.Escape(strings.Join(v.FailedGates(), "/")))
}

func progressBar(done, total, width int) string {
	if total <= 0 {
		return "[gray]" + strings.Repeat("░", width) + "[-]"
	}
	if done > total {
		done = total
	}
	fill := done * width / total
	return "[green]" + strings.Repeat("█", fill) + "[-][gray]" + strings.Repeat("░", width-fill) + "[-]"
}

func atoiOr(s string, fallback int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

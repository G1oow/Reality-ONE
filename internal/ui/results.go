package ui

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/G1oow/Reality-ONE/internal/model"
	"github.com/G1oow/Reality-ONE/internal/report"
	"github.com/G1oow/Reality-ONE/internal/scan"
)

var tableHeaders = []string{"推荐度", "判定", "域名", "IP", "TLS", "ALPN", "延迟", "CDN", "热门", "失败门槛"}

// showResults 展示候选池表格。
func (a *App) showResults() {
	if a.report == nil || len(a.report.Verdicts) == 0 {
		a.alert("候选池为空", "先跑一次扫描或体检，结果会出现在这里。", nil)
		return
	}

	table := tview.NewTable().SetSelectable(true, false).SetFixed(1, 0)
	for col, h := range tableHeaders {
		cell := tview.NewTableCell("[::b]" + h).SetSelectable(false).SetExpansion(1)
		table.SetCell(0, col, cell)
	}

	for row, v := range a.report.Verdicts {
		cells := []string{
			gradeText(v.Grade),
			passText(v.Pass),
			tview.Escape(v.Candidate.Domain),
			v.Candidate.IP,
			fieldOfHandshake(v.Candidate.SameSite, func(h *model.Handshake) string { return h.Version }),
			fieldOfHandshake(v.Candidate.SameSite, func(h *model.Handshake) string { return h.ALPN }),
			latencyText(v.Candidate.SameSite),
			signalLevel(&v, "CDN"),
			signalLevel(&v, "热门站"),
			tview.Escape(strings.Join(v.FailedGates(), "/")),
		}
		for col, text := range cells {
			cell := tview.NewTableCell(text).SetExpansion(1)
			if col <= 1 {
				cell.SetAlign(tview.AlignCenter)
			}
			table.SetCell(row+1, col, cell)
		}
	}

	table.Select(1, 0)
	table.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		switch ev.Key() {
		case tcell.KeyEnter:
			row, _ := table.GetSelection()
			if row >= 1 && row <= len(a.report.Verdicts) {
				a.showDetail(&a.report.Verdicts[row-1])
			}
			return nil
		case tcell.KeyEscape:
			a.pages.SwitchToPage("menu")
			a.app.SetFocus(a.pages)
			return nil
		case tcell.KeyRune:
			switch ev.Rune() {
			case 'e':
				a.showExport()
				return nil
			case 'q':
				a.pages.SwitchToPage("menu")
				a.app.SetFocus(a.pages)
				return nil
			}
		}
		return ev
	})
	table.SetBorder(true)

	stats := scan.StatsOf(a.report)
	head := tview.NewTextView().SetDynamicColors(true).SetText(fmt.Sprintf(
		" [::b]%d 条[-]   [green]通过 %d[-]   [red]不通过 %d[-]   A %d / B %d / C %d / D %d   耗时 %s   [gray]%s[-]",
		stats.Total, stats.Passed, stats.Failed, stats.GradeA, stats.GradeB, stats.GradeC, stats.GradeD,
		a.report.Finished.Sub(a.report.Started).Round(1e6), shortTime(a.report.Started)))
	help := tview.NewTextView().SetDynamicColors(true).
		SetText("[gray]↑↓ 选择 · Enter 详情 · e 导出 · Esc 返回[-]")

	root := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(head, 1, 0, false).
		AddItem(table, 0, 1, true).
		AddItem(help, 1, 0, false)

	a.setPage("results", root)
	a.app.SetFocus(table)
}

func (a *App) showDetail(arg *model.Verdict) {
	v := *arg
	c := v.Candidate
	var sb strings.Builder

	fmt.Fprintf(&sb, "[::b]%s[-:-:-]\n", tview.Escape(c.Domain))
	fmt.Fprintf(&sb, "目标地址   %s:%d\n", c.IP, c.Port)
	fmt.Fprintf(&sb, "判定       %s   推荐度 [::b]%s[-:-:-]   分数 %d   耗时 %s\n\n",
		passText(v.Pass), v.Grade, v.Score, v.Duration.Round(1e6))

	sb.WriteString("[::b]硬门槛[-:-:-]\n")
	for _, g := range v.Gates {
		mark := "[green]✔[-]"
		if !g.Pass {
			mark = "[red]✘[-]"
		}
		fmt.Fprintf(&sb, "%s %-12s %s\n", mark, g.Name, tview.Escape(g.Detail))
	}

	if len(v.Signals) > 0 {
		sb.WriteString("\n[::b]软信号[-:-:-]（只影响推荐度）\n")
		for _, s := range v.Signals {
			fmt.Fprintf(&sb, "  %-8s %-3s %+d  %s\n", s.Name, s.Level, s.Penalty, tview.Escape(s.Detail))
		}
	}

	if h := c.SameSite; h != nil && h.Cert != nil {
		cert := h.Cert
		sb.WriteString("\n[::b]证书[-:-:-]\n")
		fmt.Fprintf(&sb, "  CN         %s\n", tview.Escape(cert.CN))
		fmt.Fprintf(&sb, "  签发者     %s\n", tview.Escape(cert.Issuer))
		fmt.Fprintf(&sb, "  有效期     %s → %s\n",
			cert.NotBefore.Format("2006-01-02"), cert.NotAfter.Format("2006-01-02"))
		fmt.Fprintf(&sb, "  指纹       %s\n", cert.SHA256)
		fmt.Fprintf(&sb, "  SAN        %s\n", tview.Escape(strings.Join(cert.SANs, ", ")))
	}

	if c.Default != nil && c.Default.Cert != nil {
		sb.WriteString("\n[::b]默认证书（不带 SNI）[-:-:-]\n")
		fmt.Fprintf(&sb, "  CN         %s\n", tview.Escape(c.Default.Cert.CN))
		fmt.Fprintf(&sb, "  指纹       %s\n", c.Default.Cert.SHA256)
		same := c.SameSite != nil && c.SameSite.Cert != nil && c.SameSite.Cert.SHA256 == c.Default.Cert.SHA256
		fmt.Fprintf(&sb, "  与 SNI 证书一致  %s\n", boolText(same))
	}

	if h := c.HTTP; h != nil {
		sb.WriteString("\n[::b]HTTP[-:-:-]\n")
		if h.OK {
			fmt.Fprintf(&sb, "  状态码     %d\n", h.StatusCode)
			fmt.Fprintf(&sb, "  Server     %s\n", tview.Escape(h.Server))
			fmt.Fprintf(&sb, "  重定向     %s\n", tview.Escape(h.Location))
			fmt.Fprintf(&sb, "  首字节     %s\n", h.TTFB.Round(1e6))
		} else {
			fmt.Fprintf(&sb, "  未取到响应  %s\n", tview.Escape(h.Err))
		}
	}

	view := tview.NewTextView().SetDynamicColors(true).SetScrollable(true).SetText(sb.String())
	view.SetBorder(true).SetTitle(" 详情 ")
	view.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		if ev.Key() == tcell.KeyEscape || ev.Key() == tcell.KeyEnter || (ev.Key() == tcell.KeyRune && ev.Rune() == 'q') {
			a.pages.RemovePage("detail")
			a.app.SetFocus(a.pages)
			return nil
		}
		return ev
	})

	a.pages.RemovePage("detail")
	a.pages.AddPage("detail", centered(view, 0, 0), true, true)
	a.app.SetFocus(view)
}

// showExport 让用户选格式与路径导出当前报告。
func (a *App) showExport() {
	if a.report == nil {
		a.alert("没有可导出的结果", "先跑一次扫描或体检。", nil)
		return
	}
	base := fmt.Sprintf("./reality-one-%s", a.report.Started.Format("20060102-1504"))
	path := tview.NewInputField().SetLabel("路径前缀 ").SetText(base).SetFieldWidth(52)

	form := tview.NewForm().
		AddFormItem(path).
		AddButton("CSV", func() { a.doExport(path.GetText(), report.FormatCSV) }).
		AddButton("JSON", func() { a.doExport(path.GetText(), report.FormatJSON) }).
		AddButton("域名列表", func() { a.doExport(path.GetText(), report.FormatDomains) }).
		AddButton("返回", func() {
			a.pages.RemovePage("export")
			a.pages.SwitchToPage("results")
			a.app.SetFocus(a.pages)
		})
	form.SetBorder(true).SetTitle(" 导出 ")

	help := tview.NewTextView().SetDynamicColors(true).
		SetText("[gray]只有通过硬门槛的域名会进「域名列表」；CSV/JSON 含全部结果[-]")

	root := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(form, 7, 0, true).
		AddItem(help, 1, 0, false)

	form.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		if ev.Key() == tcell.KeyEscape {
			a.pages.RemovePage("export")
			a.pages.SwitchToPage("results")
			return nil
		}
		return ev
	})

	a.pages.RemovePage("export")
	a.pages.AddPage("export", root, true, true)
	a.pages.SwitchToPage("export")
	a.app.SetFocus(path)
}

func (a *App) doExport(base, format string) {
	base = strings.TrimSpace(base)
	if base == "" {
		a.alert("路径为空", "请填写导出路径前缀。", nil)
		return
	}
	ext := map[string]string{
		report.FormatCSV:     ".csv",
		report.FormatJSON:    ".json",
		report.FormatDomains: ".txt",
	}[format]
	path := strings.TrimSuffix(base, filepath.Ext(base)) + ext
	if err := report.Write(path, a.report, format); err != nil {
		a.alert("导出失败", err.Error(), nil)
		return
	}
	a.alert("已导出", path, func() {
		a.pages.RemovePage("export")
		a.pages.SwitchToPage("results")
	})
}

func gradeText(g string) string {
	switch g {
	case "A":
		return "[green]A[-]"
	case "B":
		return "[yellow]B[-]"
	case "C":
		return "[orange]C[-]"
	case "D":
		return "[red]D[-]"
	default:
		return "[gray]-[-]"
	}
}

func passText(pass bool) string {
	if pass {
		return "[green]通过[-]"
	}
	return "[red]不通过[-]"
}

func boolText(b bool) string {
	if b {
		return "是"
	}
	return "否"
}

func fieldOfHandshake(h *model.Handshake, pick func(*model.Handshake) string) string {
	if h == nil {
		return ""
	}
	return pick(h)
}

func latencyText(h *model.Handshake) string {
	if h == nil {
		return ""
	}
	return strconv.FormatInt(h.Latency.Milliseconds(), 10) + "ms"
}

func signalLevel(v *model.Verdict, name string) string {
	for _, s := range v.Signals {
		if s.Name == name {
			return s.Level
		}
	}
	return "-"
}

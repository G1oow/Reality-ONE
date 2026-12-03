package ui

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/G1oow/Reality-ONE/internal/model"
	"github.com/G1oow/Reality-ONE/internal/onetest"
	"github.com/G1oow/Reality-ONE/internal/report"
	"github.com/G1oow/Reality-ONE/internal/view"
)

// pageSize 是候选池每页的条数。
const pageSize = 20

// poolHeaders 是结果表的列：判定与失败原因之外，其余六列与 RealityChecker 的输出对齐，
// 取值口径统一由 internal/view 提供。
var poolHeaders = []string{"序号", "判定", "域名", "IP", "握手时间", "证书时间", "CDN", "热门", "推荐", "页面状态"}

// showPool 分页浏览候选池，并在这里分派详情、筛选与导出。
func (a *App) showPool() error {
	a.screen.Clear()
	if a.report == nil || len(a.report.Verdicts) == 0 {
		a.warn("候选池为空：先跑一次快速体检或一键测试。")
		return nil
	}
	filter := view.Filter{}
	page := 1

	for {
		a.screen.Clear()
		matched := a.filteredVerdicts(filter)
		pages := (len(matched) + pageSize - 1) / pageSize
		if pages == 0 {
			pages = 1
		}
		if page > pages {
			page = pages
		}

		a.printPoolHead(filter, len(matched))
		if len(matched) == 0 {
			fmt.Fprintf(a.out, " 当前筛选下没有结果（共 %d 条候选）。\n", len(a.report.Verdicts))
		} else {
			renderTable(a.out, poolHeaders, poolRows(matched, page))
		}

		cmd, err := a.line(fmt.Sprintf(
			"第 %d/%d 页  [回车]n 下一页  p 上一页  g <页> 跳页  f 筛选  d <序号> 详情  e 导出  q 返回: ",
			page, pages))
		if err != nil {
			return err
		}
		cmd = strings.TrimSpace(cmd)
		switch {
		case cmd == "", cmd == "n":
			if page < pages {
				page++
			} else {
				a.warn("已经是最后一页。")
			}
		case cmd == "p":
			if page > 1 {
				page--
			} else {
				a.warn("已经是第一页。")
			}
		case strings.HasPrefix(cmd, "g"):
			if n, ok := parseArg(cmd); ok && n >= 1 && n <= pages {
				page = n
			} else {
				a.warn("跳页需要 1..%d 之间的页码，例如 g 2。", pages)
			}
		case cmd == "f":
			if err := a.editFilter(&filter); err != nil {
				return err
			}
			page = 1
		case strings.HasPrefix(cmd, "d"):
			if n, ok := parseArg(cmd); ok {
				if n < 1 || n > len(matched) {
					a.warn("序号 %d 超出当前筛选范围（1..%d）。", n, len(matched))
					continue
				}
				if err := a.showDetail(matched[n-1]); err != nil {
					return err
				}
			} else {
				a.warn("看详情需要序号，例如 d 3。")
			}
		case cmd == "e":
			if err := a.export(); err != nil {
				return err
			}
		case cmd == "q":
			return nil
		default:
			a.warn("无法识别的命令 %q。", cmd)
		}
	}
}

// filteredVerdicts 按当前筛选条件过滤候选，保持报告里的原始次序。
func (a *App) filteredVerdicts(filter view.Filter) []model.Verdict {
	out := make([]model.Verdict, 0, len(a.report.Verdicts))
	now := time.Now()
	for _, v := range a.report.Verdicts {
		if filter.Match(view.Measure(v, a.viewOptions(), now)) {
			out = append(out, v)
		}
	}
	return out
}

// viewOptions 说明当前结果是否采集过软信号，决定 CDN / 热门 / 页面状态记「未测」还是「无」。
func (a *App) viewOptions() view.Options {
	return view.Options{Signals: !a.report.Params.NoSignal}
}

func (a *App) printPoolHead(filter view.Filter, matched int) {
	fmt.Fprintf(a.out, "\n%s\n", a.title(fmt.Sprintf("== 候选池 · %s · %s ==", shortTime(a.report.Started), summaryLine(a.report))))
	if a.report.Kind == onetest.Kind {
		fmt.Fprintf(a.out, " %s\n", topPickLine(a.report))
	}
	head := " 筛选：" + filter.Describe()
	if filter.Active() {
		head += fmt.Sprintf("（命中 %d / %d 条）", matched, len(a.report.Verdicts))
	}
	fmt.Fprintf(a.out, "%s\n", head)
}

// parseArg 解析 "d 3" / "g 2" 这类命令后面的序号。
func parseArg(cmd string) (int, bool) {
	fields := strings.Fields(cmd)
	if len(fields) < 2 {
		return 0, false
	}
	n, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, false
	}
	return n, true
}

// poolRows 取第 page 页的行，序号是筛选结果里的全局序号，翻页后连续。
func poolRows(vs []model.Verdict, page int) [][]string {
	return poolRowsAt(vs, page, view.Options{Signals: true}, time.Now())
}

// poolRowsAt 是 poolRows 的可注入版本：now 决定证书剩余天数，opt 决定未测列的显示。
func poolRowsAt(vs []model.Verdict, page int, opt view.Options, now time.Time) [][]string {
	start := (page - 1) * pageSize
	if start >= len(vs) {
		return nil
	}
	end := start + pageSize
	if end > len(vs) {
		end = len(vs)
	}
	rows := make([][]string, 0, end-start)
	for i := start; i < end; i++ {
		v := vs[i]
		m := view.Measure(v, opt, now)
		rows = append(rows, []string{
			strconv.Itoa(i + 1),
			passText(v.Pass),
			v.Candidate.Domain,
			v.Candidate.IP,
			m.HandshakeText(),
			m.CertText(),
			m.CDNText(),
			m.HotText(),
			m.StarText(),
			m.PageText(),
		})
	}
	return rows
}

// showDetail 打印一条候选的完整判定过程。
func (a *App) showDetail(v model.Verdict) error {
	a.screen.Clear()
	c := v.Candidate
	m := view.Measure(v, a.viewOptions(), time.Now())

	fmt.Fprintf(a.out, "\n%s\n 详情 · %s\n%s\n", thin, c.Domain, thin)
	fmt.Fprintf(a.out, " 目标地址   %s:%d\n", c.IP, c.Port)
	fmt.Fprintf(a.out, " 判定       %s   推荐度 %s   分数 %d   耗时 %s\n",
		passText(v.Pass), v.Grade, v.Score, v.Duration.Round(time.Millisecond))
	fmt.Fprintf(a.out, " 展示口径   握手 %s · 证书 %s · CDN %s · 热门 %s · 推荐 %s · 页面 %s\n",
		m.HandshakeText(), m.CertText(), m.CDNText(), m.HotText(), m.StarText(), m.PageText())

	fmt.Fprint(a.out, "\n 硬门槛（缺一即不可用）\n")
	for _, g := range v.Gates {
		mark := "OK"
		if !g.Pass {
			mark = "NG"
		}
		fmt.Fprintf(a.out, "   %s  %s %s\n", mark, padRight(g.Name, 12), g.Detail)
	}

	if len(v.Signals) > 0 {
		fmt.Fprint(a.out, "\n 软信号（只影响推荐度）\n")
		for _, s := range v.Signals {
			fmt.Fprintf(a.out, "   %s %s %+d  %s\n", padRight(s.Name, 8), padRight(s.Level, 3), s.Penalty, s.Detail)
		}
	}

	if h := c.SameSite; h != nil && h.Cert != nil {
		cert := h.Cert
		fmt.Fprint(a.out, "\n 证书\n")
		fmt.Fprintf(a.out, "   CN         %s\n", cert.CN)
		fmt.Fprintf(a.out, "   签发者     %s\n", cert.Issuer)
		fmt.Fprintf(a.out, "   有效期     %s → %s\n",
			cert.NotBefore.Format("2006-01-02"), cert.NotAfter.Format("2006-01-02"))
		fmt.Fprintf(a.out, "   指纹       %s\n", cert.SHA256)
		fmt.Fprintf(a.out, "   SAN        %s\n", strings.Join(cert.SANs, ", "))
	}

	if c.Default != nil && c.Default.Cert != nil {
		fmt.Fprint(a.out, "\n 默认证书（不带 SNI）\n")
		fmt.Fprintf(a.out, "   CN         %s\n", c.Default.Cert.CN)
		fmt.Fprintf(a.out, "   指纹       %s\n", c.Default.Cert.SHA256)
		same := c.SameSite != nil && c.SameSite.Cert != nil && c.SameSite.Cert.SHA256 == c.Default.Cert.SHA256
		fmt.Fprintf(a.out, "   与 SNI 证书一致  %s\n", boolText(same))
	}

	if h := c.HTTP; h != nil {
		fmt.Fprint(a.out, "\n HTTP\n")
		if h.OK {
			fmt.Fprintf(a.out, "   状态码     %d\n", h.StatusCode)
			fmt.Fprintf(a.out, "   Server     %s\n", h.Server)
			fmt.Fprintf(a.out, "   重定向     %s\n", h.Location)
			fmt.Fprintf(a.out, "   首字节     %s\n", h.TTFB.Round(time.Millisecond))
		} else {
			fmt.Fprintf(a.out, "   未取到响应  %s\n", h.Err)
		}
	}

	_, err := a.line("\n 回车返回候选池: ")
	return err
}

// export 问路径前缀与格式，把当前报告写盘。
func (a *App) export() error {
	a.screen.Clear()
	base := fmt.Sprintf("./reality-one-%s", a.report.Started.Format("20060102-1504"))
	path, err := a.line(fmt.Sprintf(" 路径前缀 [%s]: ", base))
	if err != nil {
		return err
	}
	path = strings.TrimSpace(path)
	if path == "" {
		path = base
	}

	choice, err := a.line(" 格式 1) CSV  2) JSON  3) 域名列表 [1]: ")
	if err != nil {
		return err
	}
	var format string
	switch strings.TrimSpace(choice) {
	case "", "1":
		format = report.FormatCSV
	case "2":
		format = report.FormatJSON
	case "3":
		format = report.FormatDomains
	default:
		a.warn("未知格式 %q，已取消导出。", choice)
		return nil
	}

	ext := map[string]string{
		report.FormatCSV:     ".csv",
		report.FormatJSON:    ".json",
		report.FormatDomains: ".txt",
	}[format]
	out := strings.TrimSuffix(path, filepath.Ext(path)) + ext
	if err := report.Write(out, a.report, format); err != nil {
		a.warn("导出失败：%v", err)
		return nil
	}
	fmt.Fprintf(a.out, " 已导出 %s\n", out)
	if format == report.FormatDomains {
		fmt.Fprint(a.out, " （只含通过硬门槛的域名，可直接贴进 serverNames）\n")
	}
	return nil
}

func passText(pass bool) string {
	if pass {
		return "通过"
	}
	return "不通过"
}

func boolText(b bool) string {
	if b {
		return "是"
	}
	return "否"
}

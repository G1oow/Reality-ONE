package view

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/G1oow/Reality-ONE/internal/judge"
	"github.com/G1oow/Reality-ONE/internal/model"
)

// reportHeaders / reportAligns 逐项照 RealityChecker 的批量结果表：
// 最终域名 | 基础条件 | 握手时间 | 证书时间 | CDN | 热门 | 推荐 | 页面状态。
var reportHeaders = []string{"最终域名", "基础条件", "握手时间", "证书时间", "CDN", "热门", "推荐", "页面状态"}

var reportAligns = []Align{
	AlignLeft,   // 最终域名
	AlignCenter, // 基础条件
	AlignCenter, // 握手时间
	AlignCenter, // 证书时间
	AlignCenter, // CDN
	AlignCenter, // 热门
	AlignLeft,   // 推荐（照 RealityChecker：星级靠左留白）
	AlignCenter, // 页面状态
}

// RenderBatchReport 输出与 RealityChecker「批量检测报告」同形的报告：
// 统计头 + 适合的域名表（只列通过硬门槛的）+ 不适合的域名原因摘要。
func RenderBatchReport(w io.Writer, r *model.Report, opt Options, now time.Time) {
	if r == nil {
		return
	}

	total := len(r.Verdicts)
	suitable := make([]model.Verdict, 0, total)
	unsuitable := make([]model.Verdict, 0, total)
	conducted := 0
	for _, v := range r.Verdicts {
		if v.Candidate.SameSite != nil && v.Candidate.SameSite.OK {
			conducted++
		}
		if v.Pass {
			suitable = append(suitable, v)
		} else {
			unsuitable = append(unsuitable, v)
		}
	}

	fmt.Fprintln(w, paint(opt.Color, ansiBold+ansiCyan, "批量检测报告"))
	fmt.Fprintf(w, "%s %s\n", dim(opt.Color, "总耗时:"), bold(opt.Color, FormatDuration(r.Finished.Sub(r.Started))))
	fmt.Fprintf(w, "%s %s\n", dim(opt.Color, "检测域名:"), bold(opt.Color, fmt.Sprintf("%d 个", total)))
	fmt.Fprintf(w, "%s %s\n", dim(opt.Color, "成功率:"), bold(opt.Color, percentText(conducted, total)))
	fmt.Fprintf(w, "%s %s\n", dim(opt.Color, "适合性率:"), bold(opt.Color, percentText(len(suitable), total)))
	fmt.Fprintln(w)

	if len(suitable) > 0 {
		fmt.Fprintln(w, paint(opt.Color, ansiBold+ansiGreen, "适合的域名:"))
		fmt.Fprintln(w)
		renderReportTable(w, suitable, opt, now)
		fmt.Fprintln(w)
	}
	renderUnsuitable(w, unsuitable, opt.Color)
}

// RenderCheckResult 输出与 RealityChecker「检测结果」同形的单次体检报告。
// 与批量报告不同：即使这条不通过，也先把它的各列展示出来，再给失败摘要。
func RenderCheckResult(w io.Writer, r *model.Report, opt Options, now time.Time) {
	if r == nil {
		return
	}

	fmt.Fprintln(w, paint(opt.Color, ansiBold+ansiCyan, "检测结果:"))
	fmt.Fprintln(w)
	if len(r.Verdicts) > 0 {
		renderReportTable(w, r.Verdicts, opt, now)
		fmt.Fprintln(w)
	}

	unsuitable := make([]model.Verdict, 0, len(r.Verdicts))
	for _, v := range r.Verdicts {
		if !v.Pass {
			unsuitable = append(unsuitable, v)
		}
	}
	renderUnsuitable(w, unsuitable, opt.Color)
}

// reportRows 把判定结论折算成报告表格的一行；列序与 RealityChecker 一致。
func reportRows(vs []model.Verdict, opt Options, now time.Time) [][]string {
	rows := make([][]string, 0, len(vs))
	for _, v := range vs {
		m := Measure(v, opt, now)
		rows = append(rows, []string{
			v.Candidate.Domain,
			basicConditionText(v),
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

// renderReportTable 输出六维结果表；Color 开启时按 RealityChecker 的语义上色。
func renderReportTable(w io.Writer, vs []model.Verdict, opt Options, now time.Time) {
	rows := reportRows(vs, opt, now)
	RenderTableStyled(w, reportHeaders, reportAligns, rows, func(row, col int, text string) string {
		if !opt.Color {
			return text
		}
		if row < 0 {
			return paint(true, ansiBold, text)
		}
		v := vs[row]
		m := Measure(v, opt, now)
		switch col {
		case 0:
			return bold(true, text)
		case 1:
			if strings.TrimSpace(text) == "✓" {
				return green(true, text)
			}
			return red(true, text)
		case 2:
			switch {
			case !m.HandshakeOK:
				return red(true, text)
			case m.HandshakeMS <= 200:
				return green(true, text)
			case m.HandshakeMS <= 500:
				return yellow(true, text)
			default:
				return red(true, text)
			}
		case 3:
			switch {
			case !m.CertOK:
				return red(true, text)
			case m.CertDays >= 60:
				return green(true, text)
			case m.CertDays >= 30:
				return yellow(true, text)
			default:
				return red(true, text)
			}
		case 4:
			switch m.CDN {
			case TextNone:
				return green(true, text)
			case TextUnknown:
				return dim(true, text)
			default:
				return red(true, text)
			}
		case 5:
			if m.Hot {
				return red(true, text)
			}
			return dim(true, text)
		case 6:
			return yellow(true, text)
		case 7:
			switch {
			case !m.PageKnown:
				return dim(true, text)
			case !m.PageOK:
				return red(true, text)
			case m.PageCode == 200:
				return green(true, text)
			case m.PageCode == 301 || m.PageCode == 302:
				return yellow(true, text)
			case m.PageCode == 404:
				return blue(true, text)
			default:
				return red(true, text)
			}
		}
		return text
	})
}

// basicConditionText 照 RealityChecker 的「基础条件」：TLS 1.3、X25519、HTTP/2、SNI 匹配四项全过为 ✓。
func basicConditionText(v model.Verdict) string {
	for _, name := range []string{judge.GateTLS13, judge.GateH2, judge.GateSameSite, judge.GateX25519} {
		pass := false
		for _, g := range v.Gates {
			if g.Name == name && g.Pass {
				pass = true
				break
			}
		}
		if !pass {
			return "✗"
		}
	}
	return "✓"
}

// renderUnsuitable 输出 RealityChecker 同形的失败原因汇总：按原因分组计数。
func renderUnsuitable(w io.Writer, vs []model.Verdict, color bool) {
	if len(vs) == 0 {
		return
	}

	counts := make(map[string]int, len(vs))
	for _, v := range vs {
		counts[failReason(v)]++
	}
	reasons := make([]string, 0, len(counts))
	for reason := range counts {
		reasons = append(reasons, reason)
	}
	sort.Slice(reasons, func(i, j int) bool {
		if counts[reasons[i]] != counts[reasons[j]] {
			return counts[reasons[i]] > counts[reasons[j]]
		}
		return reasons[i] < reasons[j]
	})

	fmt.Fprintf(w, "%s\n", paint(color, ansiBold+ansiRed, fmt.Sprintf("不适合的域名 (%d个):", len(vs))))
	for _, reason := range reasons {
		fmt.Fprintf(w, "   - %d个%s\n", counts[reason], reason)
	}
	fmt.Fprintln(w)
}

// failReason 把第一条未通过的门槛翻成 RealityChecker 风格的失败原因。
func failReason(v model.Verdict) string {
	failed := v.FailedGates()
	if len(failed) == 0 {
		return "未知原因"
	}
	switch failed[0] {
	case judge.GateReachable:
		return "网络不可达"
	case judge.GateTLS13:
		return "不支持TLS 1.3"
	case judge.GateH2:
		return "不支持HTTP/2"
	case judge.GateTrusted:
		return "证书无效"
	case judge.GateSameSite:
		return "SNI不匹配"
	case judge.GateX25519:
		return "不支持X25519密钥交换"
	default:
		return strings.Join(failed, "/")
	}
}

// percentText 输出一位小数的百分比；分母为 0 时记 0.0%。
func percentText(part, total int) string {
	if total <= 0 {
		return "0.0%"
	}
	return fmt.Sprintf("%.1f%%", float64(part)*100/float64(total))
}

// FormatDuration 照 RealityChecker 的总耗时格式：µs / ms / s / m+s。
func FormatDuration(d time.Duration) string {
	switch {
	case d < time.Millisecond:
		return fmt.Sprintf("%.0fµs", float64(d.Nanoseconds())/1000)
	case d < time.Second:
		return fmt.Sprintf("%.0fms", float64(d.Nanoseconds())/1e6)
	case d < time.Minute:
		return fmt.Sprintf("%.2fs", d.Seconds())
	default:
		minutes := int(d.Minutes())
		seconds := int(d.Seconds()) % 60
		return fmt.Sprintf("%dm%ds", minutes, seconds)
	}
}

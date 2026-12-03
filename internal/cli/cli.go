// Package cli 是非交互入口：TUI 之外留给脚本与自测的薄壳。
package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/G1oow/Reality-ONE/internal/config"
	"github.com/G1oow/Reality-ONE/internal/model"
	"github.com/G1oow/Reality-ONE/internal/report"
	"github.com/G1oow/Reality-ONE/internal/scan"
	"github.com/G1oow/Reality-ONE/internal/ui"
	"github.com/G1oow/Reality-ONE/internal/view"
)

const usage = `Reality-ONE —— Reality 伪装域名查询面板

用法:
  reality-one                              启动菜单面板（任何终端可用，也可用管道喂输入）
  reality-one scan  <目标...>              非交互扫描/体检，结果打到 stdout
  reality-one check <域名...>              同上，语义上声明只做域名体检
  reality-one version                      打印版本
  reality-one help                         显示本帮助

scan/check 常用参数:
  -f <文件>        从文件读取目标（每行一个 IP / CIDR / 域名）
  -port <n>        探测端口（默认 443）
  -concurrency <n> 并发（默认 32，上限 256）
  -timeout <秒>    单次握手超时（默认 8）
  -limit <n>       单次任务的工作单元上限（默认 4096）
  -no-signals      不采集软信号（不发 HTTPS 请求、不做反向 DNS）
  -json            输出完整 JSON 报告
  -csv             输出 CSV 表格
  -domains         只输出通过硬门槛的域名
  -out <文件>      写入文件而不是 stdout
  -quiet           不打印进度

目标也可以从 stdin 读入：cat targets.txt | reality-one scan
面板也能用管道喂输入：printf '1\nexample.com\n\nq\n' | reality-one
`

// Run 是入口分发。
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return runTUI(stderr)
	}
	switch args[0] {
	case "tui":
		return runTUI(stderr)
	case "scan", "check":
		return runScan(args[1:], stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintln(stdout, "reality-one "+ui.Version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "未知子命令 %q\n\n%s", args[0], usage)
		return 2
	}
}

func runTUI(stderr io.Writer) int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(stderr, err)
	}
	if runErr := ui.New(cfg, os.Stdin, os.Stdout, stderr).Run(); runErr != nil {
		fmt.Fprintf(stderr, "面板异常退出：%v\n", runErr)
		return 1
	}
	return 0
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("f", "", "从文件读取目标")
	port := fs.Int("port", 0, "探测端口")
	conc := fs.Int("concurrency", 0, "并发数")
	timeout := fs.Int("timeout", 0, "单次握手超时（秒）")
	limit := fs.Int("limit", 0, "工作单元上限")
	noSignals := fs.Bool("no-signals", false, "不采集软信号")
	jsonOut := fs.Bool("json", false, "输出 JSON")
	csvOut := fs.Bool("csv", false, "输出 CSV")
	domainsOut := fs.Bool("domains", false, "只输出通过硬门槛的域名")
	out := fs.String("out", "", "输出文件")
	quiet := fs.Bool("quiet", false, "不打印进度")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, _ := config.Load()
	cfg = cfg.Apply(config.Override{
		Port:        optional(*port),
		Concurrency: optional(*conc),
		TimeoutSec:  optional(*timeout),
		Limit:       optional(*limit),
		Signals:     signalsOverride(*noSignals),
	})

	input, err := gatherTargets(*file, fs.Args(), stdinIsPipe())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	var (
		mu         sync.Mutex
		lastBucket = -1
	)
	rep, runErr := scan.Run(context.Background(), input, cfg.ScanOptions(), func(ev scan.Event) {
		if *quiet {
			return
		}
		switch ev.Kind {
		case scan.EventPlan:
			fmt.Fprintf(stderr, "开始：共 %d 个工作单元\n", ev.Total)
		case scan.EventNote:
			fmt.Fprintln(stderr, ev.Note)
		case scan.EventProgress, scan.EventVerdict:
			if ev.Total == 0 {
				return
			}
			pct := ev.Done * 100 / ev.Total
			mu.Lock()
			// 每 5% 打一行，避免并发事件把 stderr 刷爆
			if bucket := pct / 5; bucket != lastBucket {
				lastBucket = bucket
				if ev.Note != "" {
					fmt.Fprintf(stderr, "[%3d%%] %s\n", pct, ev.Note)
				} else {
					fmt.Fprintf(stderr, "[%3d%%] %d/%d\n", pct, ev.Done, ev.Total)
				}
			}
			mu.Unlock()
		}
	})
	if rep == nil {
		fmt.Fprintln(stderr, runErr)
		return 1
	}

	format := ""
	switch {
	case *jsonOut:
		format = report.FormatJSON
	case *csvOut:
		format = report.FormatCSV
	case *domainsOut:
		format = report.FormatDomains
	}

	if format != "" {
		if *out != "" {
			if err := report.Write(*out, rep, format); err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			fmt.Fprintf(stderr, "已写入 %s\n", *out)
		} else if err := report.Encode(stdout, rep, format); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	} else {
		printTable(stdout, rep)
	}

	if runErr != nil {
		fmt.Fprintln(stderr, runErr)
		return 1
	}
	return 0
}

func printTable(w io.Writer, r *model.Report) {
	stats := scan.StatsOf(r)
	fmt.Fprintf(w, "共 %d 条：通过 %d，不通过 %d（A %d / B %d / C %d / D %d）耗时 %s\n\n",
		stats.Total, stats.Passed, stats.Failed, stats.GradeA, stats.GradeB, stats.GradeC, stats.GradeD,
		r.Finished.Sub(r.Started).Round(1e6))

	headers := []string{"判定", "域名", "IP", "握手时间", "证书时间", "CDN", "热门", "推荐", "页面状态", "失败门槛"}
	opt := view.Options{Signals: !r.Params.NoSignal}
	now := time.Now()
	rows := make([][]string, 0, len(r.Verdicts))
	for _, v := range r.Verdicts {
		m := view.Measure(v, opt, now)
		pass := "不通过"
		if v.Pass {
			pass = "通过"
		}
		rows = append(rows, []string{
			pass, v.Candidate.Domain, v.Candidate.IP,
			m.HandshakeText(), m.CertText(), m.CDNText(), m.HotText(), m.StarText(), m.PageText(),
			strings.Join(v.FailedGates(), "/"),
		})
	}

	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = runeLen(h)
	}
	for _, row := range rows {
		for i, cell := range row {
			if n := runeLen(cell); n > widths[i] {
				widths[i] = n
			}
		}
	}
	writeRow := func(cells []string) {
		for i, cell := range cells {
			fmt.Fprint(w, cell)
			if i < len(cells)-1 {
				fmt.Fprint(w, strings.Repeat(" ", widths[i]-runeLen(cell)+2))
			}
		}
		fmt.Fprintln(w)
	}
	writeRow(headers)
	fmt.Fprintln(w, strings.Repeat("-", totalWidth(widths)))
	for _, row := range rows {
		writeRow(row)
	}
}

func totalWidth(widths []int) int {
	sum := 0
	for i, n := range widths {
		sum += n
		if i < len(widths)-1 {
			sum += 2
		}
	}
	return sum
}

// runeLen 按字符数计宽，够中文表格用；不做 East Asian Width 精确对齐。
func runeLen(s string) int { return len([]rune(s)) }

func optional(v int) *int {
	if v == 0 {
		return nil
	}
	return &v
}

func signalsOverride(noSignals bool) *bool {
	if !noSignals {
		return nil
	}
	f := false
	return &f
}

func stdinIsPipe() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice == 0
}

func gatherTargets(file string, args []string, stdinPiped bool) (string, error) {
	var parts []string
	if file != "" {
		raw, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("读取目标文件失败: %w", err)
		}
		parts = append(parts, string(raw))
	}
	if len(args) > 0 {
		parts = append(parts, strings.Join(args, "\n"))
	}
	if len(parts) == 0 && stdinPiped {
		raw, err := io.ReadAll(os.Stdin)
		if err != nil {
			return "", fmt.Errorf("读取 stdin 失败: %w", err)
		}
		parts = append(parts, string(raw))
	}
	if len(parts) == 0 {
		return "", fmt.Errorf("没有目标：请给出 IP / CIDR / 域名，或用 -f 指定文件")
	}
	return strings.Join(parts, "\n"), nil
}

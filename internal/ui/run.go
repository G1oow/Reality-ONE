package ui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

	"github.com/G1oow/Reality-ONE/internal/model"
	"github.com/G1oow/Reality-ONE/internal/probe"
	"github.com/G1oow/Reality-ONE/internal/scan"
)

// progressBucketPct 是进度输出的节流粒度：每 5% 打一行，避免并发事件刷屏。
const progressBucketPct = 5

// runForm 收集目标、预检规模，然后执行一次体检/扫描。
func (a *App) runForm(mode runMode) error {
	title, hint := "网段扫描", "每行一个 CIDR / IP / 域名，`#` 开头为注释；空行结束"
	if mode == modeCheck {
		title, hint = "快速体检", "每行一个域名，一行多个用空格分隔；空行结束"
	}
	fmt.Fprintf(a.out, "\n== %s ==\n %s\n", title, hint)
	fmt.Fprintf(a.out, " 当前参数：%s（要改参数请回菜单选 4）\n", a.paramsLine())

	var lines []string
	for {
		text, err := a.line("目标> ")
		if err != nil {
			return err
		}
		text = strings.TrimSpace(text)
		if text == "" {
			break
		}
		if strings.HasPrefix(text, "#") {
			continue
		}
		lines = append(lines, text)
	}
	input := strings.Join(lines, "\n")
	if input == "" {
		a.warn("请至少填一个目标（IP / CIDR / 域名）。")
		return nil
	}

	specs, parseErr := probe.ParseSpecs(input)
	if len(specs) == 0 {
		if parseErr != nil {
			a.warn("输入无法识别：%v", parseErr)
		} else {
			a.warn("输入里没有可用的目标。")
		}
		return nil
	}
	if parseErr != nil {
		a.warn("部分输入被忽略：%v", parseErr)
	}

	size := probe.TotalSize(specs)
	domains := len(probe.Domains(specs))
	fmt.Fprintf(a.out, "\n 目标 %d 项，预估 %d 个扫描单元（域名 %d 个）。\n", len(specs), size, domains)

	if size > uint64(a.cfg.Limit) {
		fmt.Fprintf(a.out, " 警告：预估 %d 个单元超过上限 %d，扫描会直接拒绝执行。\n", size, a.cfg.Limit)
		ans, err := a.line(" 输入 yes 继续，直接回车取消: ")
		if err != nil {
			return err
		}
		if strings.ToLower(strings.TrimSpace(ans)) != "yes" {
			fmt.Fprintln(a.out, " 已取消。")
			return nil
		}
	} else {
		ok, err := a.confirm(" 开始？", true)
		if err != nil {
			return err
		}
		if !ok {
			fmt.Fprintln(a.out, " 已取消。")
			return nil
		}
	}
	return a.execute(input)
}

// execute 在后台跑扫描，把事件按行式输出回流到终端。
func (a *App) execute(input string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	var (
		mu         sync.Mutex
		total      int
		done       int
		lastBucket = -1
	)

	// 进度节流：与 cli 一致，每 5% 一行；通过的候选另有一行即时输出。
	printProgress := func() {
		if total <= 0 || done <= 0 {
			return
		}
		pct := done * 100 / total
		if bucket := pct / progressBucketPct; bucket != lastBucket {
			lastBucket = bucket
			fmt.Fprintf(a.errOut, "[%3d%%] %d/%d\n", pct, done, total)
		}
	}

	// emit 会被多个 worker 并发调用，这里整段加锁，保证输出不交错。
	emit := func(ev scan.Event) {
		mu.Lock()
		defer mu.Unlock()
		switch ev.Kind {
		case scan.EventPlan:
			total = ev.Total
			fmt.Fprintf(a.errOut, "开始：共 %d 个工作单元（Ctrl-C 取消本次任务）\n", total)
		case scan.EventNote:
			fmt.Fprintf(a.errOut, "%s\n", ev.Note)
		case scan.EventProgress:
			done = ev.Done
			if ev.Note != "" {
				fmt.Fprintf(a.errOut, "%s\n", ev.Note)
			}
			printProgress()
		case scan.EventVerdict:
			if ev.Verdict == nil {
				return
			}
			if ev.Done > done {
				done = ev.Done
			}
			if ev.Verdict.Pass {
				fmt.Fprintf(a.out, " OK  %s (%s) %s\n",
					ev.Verdict.Candidate.Domain, ev.Verdict.Candidate.IP, ev.Verdict.Grade)
			}
			printProgress()
		}
	}

	report, runErr := a.scanFn(ctx, input, a.cfg.ScanOptions(), emit)

	if report != nil {
		a.report = report
		if saveErr := a.saveSnap(report); saveErr != nil {
			a.warn("快照未保存：%v", saveErr)
		}
	}

	if runErr != nil {
		if errors.Is(runErr, context.Canceled) {
			a.warn("已取消，保留已有结论。")
		} else {
			a.warn("任务未完成：%v", runErr)
		}
	}
	if report == nil || len(report.Verdicts) == 0 {
		return nil
	}

	fmt.Fprintf(a.out, "\n %s\n", summaryLine(report))
	ans, err := a.line(" 回车查看候选池（q 回菜单）: ")
	if err != nil {
		return err
	}
	if strings.ToLower(strings.TrimSpace(ans)) == "q" {
		return nil
	}
	return a.showPool()
}

// summaryLine 是一行统计摘要，候选池头部复用同一口径。
func summaryLine(r *model.Report) string {
	s := scan.StatsOf(r)
	return fmt.Sprintf("共 %d 条：通过 %d，不通过 %d（A %d / B %d / C %d / D %d）耗时 %s",
		s.Total, s.Passed, s.Failed, s.GradeA, s.GradeB, s.GradeC, s.GradeD,
		r.Finished.Sub(r.Started).Round(time.Millisecond))
}

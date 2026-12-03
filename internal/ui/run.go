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
	"github.com/G1oow/Reality-ONE/internal/view"
)

// progressBucketPct 是进度输出的节流粒度：每 5% 打一行，避免并发事件刷屏。
const progressBucketPct = 5

// runCheck 做单域名体检：只接受一个域名，直接判定它能不能当伪装域名。
func (a *App) runCheck() error {
	a.screen.Clear()
	fmt.Fprint(a.out, a.headingLine("快速体检"))
	fmt.Fprint(a.out, " 输入一个域名，检查它能否作为 Reality 伪装域名。\n")
	fmt.Fprintf(a.out, " %s\n\n", a.dim(a.paramsLine()))

	text, err := a.line(" 域名> ")
	if err != nil {
		return err
	}
	text = strings.TrimSpace(text)
	if text == "" {
		a.warn("请填一个域名。")
		return nil
	}

	specs, parseErr := probe.ParseSpecs(text)
	switch {
	case len(specs) > 1:
		a.warn("快速体检只接受一个域名，多个请用一键测试或 scan 子命令。")
		return nil
	case len(specs) == 0:
		if parseErr != nil {
			a.warn("输入无法识别：%v", parseErr)
		} else {
			a.warn("请填一个域名。")
		}
		return nil
	case specs[0].Kind != probe.KindDomain:
		a.warn("快速体检只接受域名，不接受 IP / CIDR：批量目标请用 scan 子命令。")
		return nil
	}

	domain := specs[0].Raw
	fmt.Fprintf(a.out, "\n 目标：%s（端口 %d）\n", domain, a.cfg.Port)
	ok, err := a.confirm(" 开始？", true)
	if err != nil {
		return err
	}
	if !ok {
		fmt.Fprintln(a.out, " 已取消。")
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	report, runErr := a.scanFn(ctx, domain, a.cfg.ScanOptions(), a.progressEmitter())
	return a.finish(report, runErr)
}

// runOneTest 是一键测试：识别出口画像 → 生成候选池 → 批量扫描 → 给出最高推荐。
func (a *App) runOneTest() error {
	a.screen.Clear()
	fmt.Fprint(a.out, a.headingLine("一键测试"))
	fmt.Fprint(a.out, " 自动识别出口 IP / ASN / 地区，扫描后只显示通过硬门槛的域名。\n")
	fmt.Fprintf(a.out, " %s\n", a.dim(a.paramsLine()))
	fmt.Fprint(a.out, a.dim(" 仅扫描你有权限的网络。\n\n"))

	ok, err := a.confirm(" 开始？", true)
	if err != nil {
		return err
	}
	if !ok {
		fmt.Fprintln(a.out, " 已取消。")
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	emit := a.progressEmitter()
	res, runErr := a.onetestFn(ctx, a.cfg.ScanOptions(), a.onetestDeps, emit)
	for _, note := range res.Notes {
		fmt.Fprintf(a.errOut, "%s\n", note)
	}
	if res.Report == nil {
		if runErr != nil {
			a.warn("任务未完成：%v", runErr)
		} else {
			a.warn("没有产出任何候选。")
		}
		return nil
	}
	return a.finish(res.Report, runErr)
}

// progressEmitter 返回一个把扫描事件渲染成行式输出的回调，含 5% 节流。
func (a *App) progressEmitter() func(scan.Event) {
	var (
		mu         sync.Mutex
		total      int
		done       int
		lastBucket = -1
	)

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

	// 回调会被多个 worker 并发调用，这里整段加锁，保证输出不交错。
	return func(ev scan.Event) {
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
}

// finish 保存快照并打印 RealityChecker 同形的检测报告；回车直接回菜单，不再进候选池。
func (a *App) finish(report *model.Report, runErr error) error {
	a.screen.Clear()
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

	fmt.Fprintln(a.out)
	color := a.screen != nil && a.screen.interactive
	opt := view.Options{Signals: !report.Params.NoSignal, Color: color}
	if report.Kind == "check" {
		view.RenderCheckResult(a.out, report, opt, time.Now())
	} else {
		view.RenderBatchReport(a.out, report, opt, time.Now())
	}

	_, err := a.line("\n 回车返回菜单: ")
	return err
}

// summaryLine 是一行统计摘要，候选池头部复用同一口径。
func summaryLine(r *model.Report) string {
	s := scan.StatsOf(r)
	return fmt.Sprintf("共 %d 条：通过 %d，不通过 %d（A %d / B %d / C %d / D %d）耗时 %s",
		s.Total, s.Passed, s.Failed, s.GradeA, s.GradeB, s.GradeC, s.GradeD,
		r.Finished.Sub(r.Started).Round(time.Millisecond))
}

// topPickLine 给出最高推荐的域名；没有通过硬门槛的候选时明确说明。
func topPickLine(r *model.Report) string {
	best, ok := scan.Best(r)
	if !ok {
		return "最高推荐：未找到通过硬门槛的域名"
	}
	c := best.Candidate
	m := view.Measure(best, view.Options{Signals: !r.Params.NoSignal}, time.Now())
	return fmt.Sprintf("最高推荐：%s（%s · 分数 %d · 握手 %s · 证书 %s · CDN %s · 热门 %s · 页面 %s · %s）",
		c.Domain, view.StarBar(best.Grade), best.Score,
		m.HandshakeText(), m.CertText(), m.CDNText(), m.HotText(), m.PageText(), c.IP)
}

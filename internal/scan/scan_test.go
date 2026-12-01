package scan_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/G1oow/Reality-ONE/internal/model"
	"github.com/G1oow/Reality-ONE/internal/scan"
	"github.com/G1oow/Reality-ONE/internal/tlstest"
)

// hermeticOpts 让扫描只碰本地测试服务器，不发任何外网请求。
func hermeticOpts(port, limit int) scan.Options {
	return scan.Options{
		Port:        port,
		Concurrency: 2,
		Timeout:     3 * time.Second,
		Limit:       limit,
		Signals:     false,
	}
}

func TestScanLocalIPProducesPassingCandidate(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := tlstest.Serve(t, tlstest.Options{
		Cert: ca.Leaf(t, "example.test"),
		ALPN: []string{"h2", "http/1.1"},
	})

	opt := hermeticOpts(srv.Port, 10)
	opt.Roots = ca.Pool

	var events []scan.Event
	rep, err := scan.Run(context.Background(), "127.0.0.1", opt, func(ev scan.Event) {
		events = append(events, ev)
	})
	if err != nil {
		t.Fatalf("扫描不应报错: %v", err)
	}
	if len(rep.Verdicts) != 1 {
		t.Fatalf("应有 1 条结果，实际 %d", len(rep.Verdicts))
	}
	v := rep.Verdicts[0]
	if !v.Pass {
		t.Fatalf("本地合规服务器应通过，失败项: %v", v.FailedGates())
	}
	if v.Candidate.Domain != "example.test" {
		t.Fatalf("候选域名应来自默认证书，实际 %q", v.Candidate.Domain)
	}
	if v.Candidate.Default == nil || v.Candidate.Default.Cert == nil {
		t.Fatal("扫描路径应保留默认证书")
	}
	if rep.Kind != "scan" {
		t.Fatalf("纯 IP 目标应记为 scan，实际 %q", rep.Kind)
	}

	var sawPlan, sawVerdict bool
	for _, ev := range events {
		switch ev.Kind {
		case scan.EventPlan:
			sawPlan = true
			if ev.Total != 1 {
				t.Fatalf("计划单元应为 1，实际 %d", ev.Total)
			}
		case scan.EventVerdict:
			sawVerdict = true
		}
	}
	if !sawPlan || !sawVerdict {
		t.Fatalf("应发出 plan 与 verdict 事件，实际 %+v", events)
	}
}

func TestScanRejectsOversizedTarget(t *testing.T) {
	opt := hermeticOpts(443, 8)
	_, err := scan.Run(context.Background(), "10.0.0.0/24", opt, nil)
	if err == nil {
		t.Fatal("超过上限应报错")
	}
	if !strings.Contains(err.Error(), "上限") {
		t.Fatalf("错误应提到上限，实际 %q", err.Error())
	}
}

func TestScanSkipNoteForClosedPort(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := tlstest.Serve(t, tlstest.Options{Cert: ca.Leaf(t, "example.test")})
	port := srv.Port
	srv.Close()

	opt := hermeticOpts(port, 4)
	rep, err := scan.Run(context.Background(), "127.0.0.1", opt, nil)
	if err != nil {
		t.Fatalf("扫描不应报错: %v", err)
	}
	if len(rep.Verdicts) != 0 {
		t.Fatalf("端口关闭时不应产出候选，实际 %d 条", len(rep.Verdicts))
	}
}

func TestStatsOfCountsGrades(t *testing.T) {
	rep := &model.Report{Verdicts: []model.Verdict{
		{Pass: true, Grade: "A"},
		{Pass: true, Grade: "B"},
		{Pass: false, Grade: "-"},
	}}
	got := scan.StatsOf(rep)
	if got.Total != 3 || got.Passed != 2 || got.Failed != 1 {
		t.Fatalf("统计不对: %+v", got)
	}
	if got.GradeA != 1 || got.GradeB != 1 {
		t.Fatalf("等级统计不对: %+v", got)
	}
}

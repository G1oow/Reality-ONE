package view

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/G1oow/Reality-ONE/internal/judge"
	"github.com/G1oow/Reality-ONE/internal/model"
)

// reportVerdict 造一条带完整六门槛与软信号的报告行。
func reportVerdict(domain string, pass bool, latency time.Duration, certDays int, cdn string, hot bool, status int) model.Verdict {
	v := model.Verdict{
		Candidate: model.Candidate{
			IP:     "203.0.113.9",
			Port:   443,
			Domain: domain,
			SameSite: &model.Handshake{
				OK:      true,
				SNI:     domain,
				Version: "TLS 1.3",
				ALPN:    "h2",
				Curve:   "X25519",
				Latency: latency,
				Cert: &model.Cert{
					CN:        domain,
					NotBefore: testNow.Add(-24 * time.Hour),
					NotAfter:  testNow.Add(time.Duration(certDays) * 24 * time.Hour),
					Trusted:   true,
					CoversSNI: true,
				},
			},
			HTTP: &model.HTTPResult{OK: true, StatusCode: status},
		},
		Pass:  pass,
		Grade: "-",
	}
	for _, g := range []string{judge.GateReachable, judge.GateTLS13, judge.GateH2, judge.GateTrusted, judge.GateSameSite, judge.GateX25519} {
		v.Gates = append(v.Gates, model.Gate{Name: g, Pass: pass})
	}
	if pass {
		v.Grade = "A"
	}
	if cdn != "" {
		v.Signals = append(v.Signals, model.Signal{Name: judge.SignalCDN, Level: cdn})
	}
	if hot {
		v.Signals = append(v.Signals, model.Signal{Name: judge.SignalHot, Level: judge.LevelHigh})
	}
	return v
}

// 报告头、列序、列宽、对齐必须与 RealityChecker 的批量输出一致。
func TestRenderBatchReportMatchesRealityChecker(t *testing.T) {
	r := &model.Report{
		Started:  testNow,
		Finished: testNow.Add(2 * time.Second),
		Verdicts: []model.Verdict{
			reportVerdict("cdnjs.cloudflare.com", true, 42*time.Millisecond, 89, "", false, 200),
			{
				Candidate: model.Candidate{IP: "203.0.113.10", Port: 443, Domain: "bad.test"},
				Gates:     []model.Gate{{Name: judge.GateReachable, Pass: false, Detail: "timeout"}},
				Pass:      false,
				Grade:     "-",
			},
		},
	}

	var buf bytes.Buffer
	RenderBatchReport(&buf, r, Options{Signals: true}, testNow)
	got := buf.String()

	want := `批量检测报告
总耗时: 2.00s
检测域名: 2 个
成功率: 50.0%
适合性率: 50.0%

适合的域名:

+----------------------+----------+----------+----------+-----+------+-------+----------+
| 最终域名             | 基础条件 | 握手时间 | 证书时间 | CDN | 热门 | 推荐  | 页面状态 |
+----------------------+----------+----------+----------+-----+------+-------+----------+
| cdnjs.cloudflare.com |     ✓    |   42ms   |   89天   |  无 |   -  | ***** |    200   |
+----------------------+----------+----------+----------+-----+------+-------+----------+

不适合的域名 (1个):
   - 1个网络不可达

`
	if got != want {
		t.Fatalf("报告输出与 RealityChecker 样例不一致：\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

// 单次体检即使不通过，也先在「检测结果」表里展示这一条，再给失败摘要。
func TestRenderCheckResultShowsSingleRowAndSummary(t *testing.T) {
	r := &model.Report{
		Verdicts: []model.Verdict{
			{
				Candidate: model.Candidate{IP: "203.0.113.10", Port: 443, Domain: "bad.test"},
				Gates:     []model.Gate{{Name: judge.GateReachable, Pass: false, Detail: "timeout"}},
				Pass:      false,
				Grade:     "-",
			},
		},
	}

	var buf bytes.Buffer
	RenderCheckResult(&buf, r, Options{Signals: true}, testNow)
	text := buf.String()

	for _, want := range []string{"检测结果:", "| bad.test", "✗", "不适合的域名 (1个):", "- 1个网络不可达"} {
		if !strings.Contains(text, want) {
			t.Fatalf("单次体检报告应包含 %q，实际：\n%s", want, text)
		}
	}
}

// 通过筛选的表格只列通过行，失败行只出现在摘要计数里。
func TestRenderBatchReportHidesFailedRowsFromTable(t *testing.T) {
	r := &model.Report{
		Started:  testNow,
		Finished: testNow.Add(time.Second),
		Verdicts: []model.Verdict{
			reportVerdict("good.test", true, 10*time.Millisecond, 90, "", false, 200),
			{
				Candidate: model.Candidate{IP: "203.0.113.11", Port: 443, Domain: "bad.test"},
				Gates:     []model.Gate{{Name: judge.GateTLS13, Pass: false}},
				Pass:      false,
				Grade:     "-",
			},
		},
	}

	var buf bytes.Buffer
	RenderBatchReport(&buf, r, Options{Signals: true}, testNow)
	text := buf.String()

	if strings.Contains(text, "| bad.test") {
		t.Fatalf("不适合的域名不应出现在适合表格中：\n%s", text)
	}
	if !strings.Contains(text, "- 1个不支持TLS 1.3") {
		t.Fatalf("失败摘要应给出原因：\n%s", text)
	}
}

// 彩色只加 ANSI 样式，不改变报告文本与对齐。
func TestRenderBatchReportColorPreservesText(t *testing.T) {
	r := &model.Report{
		Started:  testNow,
		Finished: testNow.Add(2 * time.Second),
		Verdicts: []model.Verdict{
			reportVerdict("good.test", true, 42*time.Millisecond, 89, "", false, 200),
			{
				Candidate: model.Candidate{IP: "203.0.113.10", Port: 443, Domain: "bad.test"},
				Gates:     []model.Gate{{Name: judge.GateReachable, Pass: false}},
				Pass:      false,
				Grade:     "-",
			},
		},
	}
	var plain, colored bytes.Buffer
	RenderBatchReport(&plain, r, Options{Signals: true}, testNow)
	RenderBatchReport(&colored, r, Options{Signals: true, Color: true}, testNow)

	if !strings.Contains(colored.String(), "\x1b[") {
		t.Fatal("Color 开启时应输出 ANSI 样式")
	}
	strip := regexp.MustCompile(`\x1b\[[0-9;]*m`)
	if got := strip.ReplaceAllString(colored.String(), ""); got != plain.String() {
		t.Fatalf("颜色不应改变报告文本：\n--- colored ---\n%s\n--- plain ---\n%s", got, plain.String())
	}
}

package view

import (
	"strings"
	"testing"
	"time"

	"github.com/G1oow/Reality-ONE/internal/judge"
	"github.com/G1oow/Reality-ONE/internal/model"
)

var testNow = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// verdict 造一条带软信号的判定：CDN 等级、是否热门、HTTP 状态都可控。
func verdict(cdnLevel string, hot bool, status int, httpOK bool) model.Verdict {
	v := model.Verdict{
		Candidate: model.Candidate{
			IP:     "203.0.113.9",
			Port:   443,
			Domain: "example.test",
			SameSite: &model.Handshake{
				OK:      true,
				SNI:     "example.test",
				Version: "TLS 1.3",
				ALPN:    "h2",
				Latency: 120 * time.Millisecond,
				Cert: &model.Cert{
					CN:        "example.test",
					NotBefore: testNow.Add(-24 * time.Hour),
					NotAfter:  testNow.Add(90 * 24 * time.Hour),
					Trusted:   true,
					CoversSNI: true,
				},
			},
			HTTP: &model.HTTPResult{OK: httpOK, StatusCode: status},
		},
		Pass:  true,
		Grade: "A",
	}
	if cdnLevel != "" {
		v.Signals = append(v.Signals, model.Signal{Name: judge.SignalCDN, Level: cdnLevel})
	}
	if hot {
		v.Signals = append(v.Signals, model.Signal{Name: judge.SignalHot, Level: judge.LevelHigh})
	}
	return v
}

func TestMeasureWithSignals(t *testing.T) {
	m := Measure(verdict(judge.LevelMedium, true, 200, true), Options{Signals: true}, testNow)

	if got := m.HandshakeText(); got != "120ms" {
		t.Fatalf("握手时间 = %q，期望 120ms", got)
	}
	if got := m.CertText(); got != "90天" {
		t.Fatalf("证书时间 = %q，期望 90天", got)
	}
	if got := m.CDNText(); got != "中" {
		t.Fatalf("CDN = %q，期望 中", got)
	}
	if got := m.HotText(); got != "✓" {
		t.Fatalf("热门 = %q，期望 ✓", got)
	}
	if got := m.StarText(); got != "*****" {
		t.Fatalf("推荐 = %q，期望 A 级 5 个星位", got)
	}
	if got := m.PageText(); got != "200" {
		t.Fatalf("页面状态 = %q，期望 200", got)
	}
}

// 软信号关闭时不发 HTTPS 请求，也没有信号记录：CDN / 热门 / 页面必须记「未测」。
func TestMeasureWithoutSignals(t *testing.T) {
	m := Measure(verdict("", false, 0, false), Options{Signals: false}, testNow)

	if got := m.CDNText(); got != TextUnknown {
		t.Fatalf("CDN = %q，期望 %q", got, TextUnknown)
	}
	if got := m.HotText(); got != TextUnknown {
		t.Fatalf("热门 = %q，期望 %q", got, TextUnknown)
	}
	if got := m.PageText(); got != TextUnknown {
		t.Fatalf("页面状态 = %q，期望 %q", got, TextUnknown)
	}
	// 握手与证书不依赖软信号，仍然有值。
	if got := m.HandshakeText(); got != "120ms" {
		t.Fatalf("握手时间 = %q，期望 120ms", got)
	}
	if got := m.CertText(); got != "90天" {
		t.Fatalf("证书时间 = %q，期望 90天", got)
	}
}

func TestMeasureNotPassed(t *testing.T) {
	v := model.Verdict{
		Candidate: model.Candidate{IP: "203.0.113.10", Port: 443, Domain: "bad.test",
			SameSite: &model.Handshake{OK: false, Err: "timeout"}},
		Grade: "-",
	}
	m := Measure(v, Options{Signals: true}, testNow)

	if got := m.HandshakeText(); got != TextAbsent {
		t.Fatalf("未握手成功时握手时间 = %q，期望 %q", got, TextAbsent)
	}
	if got := m.CertText(); got != "无效" {
		t.Fatalf("没有证书时证书时间 = %q，期望 无效", got)
	}
	if got := m.StarText(); got != TextAbsent {
		t.Fatalf("未通过时推荐 = %q，期望 %q", got, TextAbsent)
	}
	if got := m.PageText(); got != "不可访问" {
		t.Fatalf("HTTP 未成功时页面状态 = %q，期望 不可访问", got)
	}
	if got := m.CDNText(); got != TextNone {
		t.Fatalf("测过且没命中时 CDN = %q，期望 %q", got, TextNone)
	}
	if got := m.HotText(); got != TextAbsent {
		t.Fatalf("测过且非热门时热门 = %q，期望 %q", got, TextAbsent)
	}
}

func TestCertExpired(t *testing.T) {
	v := verdict("", false, 200, true)
	v.Candidate.SameSite.Cert.NotAfter = testNow.Add(-48 * time.Hour)

	if got := Measure(v, Options{Signals: true}, testNow).CertText(); got != "已过期" {
		t.Fatalf("过期证书 = %q，期望 已过期", got)
	}
}

func TestFilterMatch(t *testing.T) {
	cdn := Measure(verdict(judge.LevelHigh, true, 301, true), Options{Signals: true}, testNow)
	clean := Measure(verdict("", false, 200, true), Options{Signals: true}, testNow)
	unknown := Measure(verdict("", false, 0, false), Options{Signals: false}, testNow)

	cases := []struct {
		name string
		f    Filter
		m    Metrics
		want bool
	}{
		{"零值全部放行", Filter{}, unknown, true},
		{"星数达标", Filter{MinStars: 5}, cdn, true},
		{"星数不足", Filter{MinStars: 6}, cdn, false},
		{"仅检出 CDN", Filter{CDN: TriYes}, cdn, true},
		{"仅检出 CDN 但不命中", Filter{CDN: TriYes}, clean, false},
		{"仅未检出 CDN", Filter{CDN: TriNo}, clean, true},
		{"仅未检出 CDN 但命中", Filter{CDN: TriNo}, cdn, false},
		{"未测不能算无 CDN", Filter{CDN: TriNo}, unknown, false},
		{"仅热门", Filter{Hot: TriYes}, cdn, true},
		{"排除热门", Filter{Hot: TriNo}, clean, true},
		{"排除热门时命中", Filter{Hot: TriNo}, cdn, false},
		{"未测不能算非热门", Filter{Hot: TriNo}, unknown, false},
		{"证书天数达标", Filter{MinCertDays: 60}, cdn, true},
		{"证书天数不足", Filter{MinCertDays: 120}, cdn, false},
		{"页面可访问", Filter{Page: PageReachable}, cdn, true},
		{"页面 200 但实际 301", Filter{Page: Page200}, cdn, false},
		{"页面 200", Filter{Page: Page200}, clean, true},
		{"未测不能算可访问", Filter{Page: PageReachable}, unknown, false},
	}
	for _, c := range cases {
		if got := c.f.Match(c.m); got != c.want {
			t.Fatalf("%s：Match = %v，期望 %v", c.name, got, c.want)
		}
	}
}

func TestFilterActiveAndDescribe(t *testing.T) {
	if (Filter{}).Active() {
		t.Fatal("零值筛选不应算生效")
	}
	f := Filter{MinStars: 4, CDN: TriNo, Hot: TriNo, MinCertDays: 30, Page: PageReachable}
	if !f.Active() {
		t.Fatal("设置了条件应算生效")
	}
	got := f.Describe()
	for _, want := range []string{"推荐 ≥4★", "无 CDN", "排除热门站", "证书 ≥30 天", "页面可访问"} {
		if !strings.Contains(got, want) {
			t.Fatalf("Describe = %q，应含 %q", got, want)
		}
	}
	if got := (Filter{}).Describe(); got != "无（显示全部）" {
		t.Fatalf("零值 Describe = %q", got)
	}
}

func TestStarBar(t *testing.T) {
	cases := map[string]string{
		"A": "★★★★★",
		"B": "★★★★☆",
		"C": "★★★☆☆",
		"D": "★★☆☆☆",
		"-": "-",
		"":  "-",
	}
	for grade, want := range cases {
		if got := StarBar(grade); got != want {
			t.Fatalf("StarBar(%q) = %q，期望 %q", grade, got, want)
		}
	}
}

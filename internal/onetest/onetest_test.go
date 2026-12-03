package onetest_test

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/G1oow/Reality-ONE/internal/egress"
	"github.com/G1oow/Reality-ONE/internal/model"
	"github.com/G1oow/Reality-ONE/internal/onetest"
	"github.com/G1oow/Reality-ONE/internal/scan"
	"github.com/G1oow/Reality-ONE/internal/tlstest"
)

// info 是测试用的出口画像。
func info(asn, country string) egress.Info {
	return egress.Info{IP: "127.0.0.1", ASN: asn, Holder: "TEST-AS", Country: country, City: "Testville"}
}

// stubDeps 构造一套离线依赖；scanFn 决定每个阶段产出什么。
type stubDeps struct {
	lookup  func(context.Context) (egress.Info, error)
	asn     func(context.Context, string) ([]netip.Prefix, error)
	country func(context.Context, string) ([]netip.Prefix, error)
	scan    func(context.Context, string, scan.Options, func(scan.Event)) (*model.Report, error)
	// inputs 记录每次交给 Scan 的目标文本，用来断言阶段顺序与预算。
	mu     sync.Mutex
	inputs []string
}

func (s *stubDeps) deps() onetest.Deps {
	return onetest.Deps{
		Lookup:          s.lookup,
		ASNPrefixes:     s.asn,
		CountryPrefixes: s.country,
		Scan: func(ctx context.Context, input string, opt scan.Options, emit func(scan.Event)) (*model.Report, error) {
			s.mu.Lock()
			s.inputs = append(s.inputs, input)
			s.mu.Unlock()
			return s.scan(ctx, input, opt, emit)
		},
	}
}

func (s *stubDeps) unitCounts() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]int, 0, len(s.inputs))
	for _, in := range s.inputs {
		n := 0
		for _, line := range strings.Split(in, "\n") {
			if strings.TrimSpace(line) != "" {
				n++
			}
		}
		out = append(out, n)
	}
	return out
}

func passReport(domain string) *model.Report {
	return &model.Report{Version: 1, Kind: "scan", Verdicts: []model.Verdict{{
		Candidate: model.Candidate{IP: "127.0.0.1", Port: 443, Domain: domain},
		Gates:     []model.Gate{{Name: "可达", Pass: true}},
		Pass:      true,
		Grade:     "A",
	}}}
}

func failReport(domain string) *model.Report {
	return &model.Report{Version: 1, Kind: "scan", Verdicts: []model.Verdict{{
		Candidate: model.Candidate{IP: "127.0.0.1", Port: 443, Domain: domain},
		Gates:     []model.Gate{{Name: "可达", Pass: false, Detail: "connection refused"}},
		Pass:      false,
		Grade:     "-",
	}}}
}

func optWith(limit int) scan.Options {
	return scan.Options{Port: 443, Concurrency: 2, Timeout: 3 * time.Second, Limit: limit, Signals: false}
}

func prefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// TestRunHitsOnASNPool 覆盖正常命中路径：ASN 阶段就通过，不该回退地区。
func TestRunHitsOnASNPool(t *testing.T) {
	stub := &stubDeps{
		lookup: func(context.Context) (egress.Info, error) { return info("AS64500", "SG"), nil },
		asn:    func(context.Context, string) ([]netip.Prefix, error) { return prefixes("192.0.2.0/24"), nil },
		country: func(context.Context, string) ([]netip.Prefix, error) {
			t.Error("命中后不应查询地区前缀")
			return nil, nil
		},
		scan: func(context.Context, string, scan.Options, func(scan.Event)) (*model.Report, error) {
			return passReport("good.test"), nil
		},
	}

	var notes []string
	res, err := onetest.Run(context.Background(), optWith(10), stub.deps(), func(ev scan.Event) {
		if ev.Kind == scan.EventNote {
			notes = append(notes, ev.Note)
		}
	})
	if err != nil {
		t.Fatalf("一键测试不应报错: %v", err)
	}
	if res.Fallback {
		t.Fatal("ASN 阶段已命中时不应回退地区")
	}
	if res.ASNUnits != 1 || res.AreaUnits != 0 {
		t.Fatalf("预算记录不对: ASN=%d Area=%d", res.ASNUnits, res.AreaUnits)
	}
	if res.Report == nil || res.Report.Kind != onetest.Kind {
		t.Fatalf("报告类型应为 %s，实际 %+v", onetest.Kind, res.Report)
	}
	if len(res.Report.Verdicts) != 1 || res.Report.Verdicts[0].Candidate.Domain != "good.test" {
		t.Fatalf("应合并出 1 条候选，实际 %+v", res.Report.Verdicts)
	}
	if !strings.Contains(res.Report.Target, "AS64500") {
		t.Fatalf("报告的 Target 应写出口画像，实际 %q", res.Report.Target)
	}
	if joined := strings.Join(notes, "\n"); !strings.Contains(joined, "出口画像：") {
		t.Fatalf("应输出出口画像，实际：%s", joined)
	}
}

// TestRunFallsBackToCountry 覆盖回退路径：ASN 池全不通过时改扫同地区前缀。
func TestRunFallsBackToCountry(t *testing.T) {
	calls := 0
	stub := &stubDeps{
		lookup: func(context.Context) (egress.Info, error) { return info("AS64500", "SG"), nil },
		asn: func(context.Context, string) ([]netip.Prefix, error) {
			return prefixes("192.0.2.0/24", "192.0.3.0/24"), nil
		},
		country: func(context.Context, string) ([]netip.Prefix, error) { return prefixes("198.51.100.0/24"), nil },
		scan: func(context.Context, string, scan.Options, func(scan.Event)) (*model.Report, error) {
			calls++
			if calls == 1 {
				return failReport("bad.test"), nil
			}
			return passReport("area.test"), nil
		},
	}

	res, err := onetest.Run(context.Background(), optWith(10), stub.deps(), nil)
	if err != nil {
		t.Fatalf("一键测试不应报错: %v", err)
	}
	if !res.Fallback {
		t.Fatal("ASN 阶段没有通过候选时应回退地区")
	}
	if res.ASNUnits != 2 || res.AreaUnits != 1 {
		t.Fatalf("预算记录不对: ASN=%d Area=%d", res.ASNUnits, res.AreaUnits)
	}
	if len(res.Report.Verdicts) != 2 {
		t.Fatalf("两阶段结论应合并为 2 条，实际 %d", len(res.Report.Verdicts))
	}
	// 排序后通过者在前
	if !res.Report.Verdicts[0].Pass || res.Report.Verdicts[0].Candidate.Domain != "area.test" {
		t.Fatalf("通过的候选应排在最前，实际 %+v", res.Report.Verdicts[0])
	}
	// 阶段 1 用掉一半预算，阶段 2 用剩下的
	if got := stub.unitCounts(); len(got) != 2 || got[0] != 2 || got[1] != 1 {
		t.Fatalf("两阶段的采样数不对: %v", got)
	}
}

// TestRunSkipsFallbackWhenCountryUnknown 覆盖无地区码的情况。
func TestRunSkipsFallbackWhenCountryUnknown(t *testing.T) {
	stub := &stubDeps{
		lookup: func(context.Context) (egress.Info, error) { return info("AS64500", ""), nil },
		asn:    func(context.Context, string) ([]netip.Prefix, error) { return prefixes("192.0.2.0/24"), nil },
		country: func(context.Context, string) ([]netip.Prefix, error) {
			t.Error("地区未知时不应查询地区前缀")
			return nil, nil
		},
		scan: func(context.Context, string, scan.Options, func(scan.Event)) (*model.Report, error) {
			return failReport("bad.test"), nil
		},
	}

	res, err := onetest.Run(context.Background(), optWith(10), stub.deps(), nil)
	if err != nil {
		t.Fatalf("一键测试不应报错: %v", err)
	}
	if res.Fallback {
		t.Fatal("地区未知时不应回退")
	}
	if joined := strings.Join(res.Notes, "\n"); !strings.Contains(joined, "地区未知") {
		t.Fatalf("应说明未回退的原因，实际：%s", joined)
	}
}

// TestRunSkipsFallbackWhenBudgetExhausted 覆盖预算用尽：上限 1 时没有余量做回退。
func TestRunSkipsFallbackWhenBudgetExhausted(t *testing.T) {
	stub := &stubDeps{
		lookup: func(context.Context) (egress.Info, error) { return info("AS64500", "SG"), nil },
		asn:    func(context.Context, string) ([]netip.Prefix, error) { return prefixes("192.0.2.0/24"), nil },
		country: func(context.Context, string) ([]netip.Prefix, error) {
			t.Error("预算用尽时不应查询地区前缀")
			return nil, nil
		},
		scan: func(context.Context, string, scan.Options, func(scan.Event)) (*model.Report, error) {
			return failReport("bad.test"), nil
		},
	}

	res, err := onetest.Run(context.Background(), optWith(1), stub.deps(), nil)
	if err != nil {
		t.Fatalf("一键测试不应报错: %v", err)
	}
	if res.Fallback {
		t.Fatal("预算用尽时不应回退")
	}
	if joined := strings.Join(res.Notes, "\n"); !strings.Contains(joined, "预算已用尽") {
		t.Fatalf("应说明预算用尽，实际：%s", joined)
	}
}

// TestRunPropagatesLookupError 覆盖出口画像失败：不猜，直接报错。
func TestRunPropagatesLookupError(t *testing.T) {
	stub := &stubDeps{
		lookup: func(context.Context) (egress.Info, error) { return egress.Info{}, errors.New("网络不可用") },
	}
	if _, err := onetest.Run(context.Background(), optWith(10), stub.deps(), nil); err == nil {
		t.Fatal("出口画像失败时应报错")
	}
}

// TestRunStopsOnCancel 覆盖取消：保留已有结论但返回 ctx 错误。
func TestRunStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stub := &stubDeps{
		lookup: func(context.Context) (egress.Info, error) {
			cancel() // 识别完成后立刻取消
			return info("AS64500", "SG"), nil
		},
		asn:     func(context.Context, string) ([]netip.Prefix, error) { return prefixes("192.0.2.0/24"), nil },
		country: func(context.Context, string) ([]netip.Prefix, error) { return prefixes("198.51.100.0/24"), nil },
		scan: func(context.Context, string, scan.Options, func(scan.Event)) (*model.Report, error) {
			t.Error("取消后不应再发起扫描")
			return nil, nil
		},
	}

	_, err := onetest.Run(ctx, optWith(10), stub.deps(), nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("取消后应返回 context.Canceled，实际 %v", err)
	}
}

// TestRunUsesRealScan 用本地 TLS 服务器跑一次真实扫描，确认编排能复用 scan.Run。
func TestRunUsesRealScan(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := tlstest.Serve(t, tlstest.Options{
		Cert: ca.Leaf(t, "example.test"),
		ALPN: []string{"h2", "http/1.1"},
	})

	opt := scan.Options{
		Port:        srv.Port,
		Concurrency: 2,
		Timeout:     3 * time.Second,
		Limit:       10,
		Signals:     false,
		Roots:       ca.Pool,
	}
	stub := &stubDeps{
		lookup: func(context.Context) (egress.Info, error) {
			return egress.Info{IP: "127.0.0.1", ASN: "AS64500", Country: "SG"}, nil
		},
		// /32 前缀采样后正好是 127.0.0.1，让真实扫描打到本地服务器。
		asn:     func(context.Context, string) ([]netip.Prefix, error) { return prefixes("127.0.0.1/32"), nil },
		country: func(context.Context, string) ([]netip.Prefix, error) { return nil, errors.New("不该走到这里") },
		scan:    scan.Run,
	}

	res, err := onetest.Run(context.Background(), opt, stub.deps(), nil)
	if err != nil {
		t.Fatalf("一键测试不应报错: %v", err)
	}
	if res.Fallback {
		t.Fatal("真实扫描命中后不应回退")
	}
	if len(res.Report.Verdicts) != 1 {
		t.Fatalf("应有 1 条候选，实际 %d", len(res.Report.Verdicts))
	}
	v := res.Report.Verdicts[0]
	if !v.Pass || v.Candidate.Domain != "example.test" {
		t.Fatalf("本地合规服务器应通过，实际 %+v（失败项 %v）", v.Candidate.Domain, v.FailedGates())
	}
	best, ok := scan.Best(res.Report)
	if !ok || best.Candidate.Domain != "example.test" {
		t.Fatalf("最高推荐应为 example.test，实际 %+v ok=%v", best.Candidate, ok)
	}
}

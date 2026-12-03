// Package scan 把目标展开、并发探测与判定串成一次扫描。
package scan

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/G1oow/Reality-ONE/internal/judge"
	"github.com/G1oow/Reality-ONE/internal/model"
	"github.com/G1oow/Reality-ONE/internal/probe"
)

// MaxDomainsPerIP 限制单个 IP 的默认证书最多派生出几个候选，
// 避免 CDN 泛域名证书（动辄上百个 SAN）把任务量放大到不可控。
const MaxDomainsPerIP = 5

// 扫描过程中的事件类型。
const (
	EventPlan     = "plan"     // 任务计划确定（总数已知）
	EventProgress = "progress" // 一个工作单元完成
	EventVerdict  = "verdict"  // 产生一个判定结论
	EventNote     = "note"     // 过程说明（跳过、解析失败等）
)

// Event 是一次扫描过程中的通知。
type Event struct {
	Kind    string
	Done    int
	Total   int
	Note    string
	Verdict *model.Verdict
}

// Options 控制一次扫描。
type Options struct {
	Port        int
	Concurrency int
	Timeout     time.Duration
	Limit       int
	Signals     bool
	Roots       *x509.CertPool
}

// Default 返回默认扫描参数。
func Default() Options {
	return Options{Port: 443, Concurrency: 32, Timeout: 8 * time.Second, Limit: 4096, Signals: true}
}

func (o Options) normalized() Options {
	d := Default()
	if o.Port == 0 {
		o.Port = d.Port
	}
	if o.Concurrency <= 0 {
		o.Concurrency = d.Concurrency
	}
	if o.Concurrency > 256 {
		o.Concurrency = 256
	}
	if o.Timeout <= 0 {
		o.Timeout = d.Timeout
	}
	if o.Limit <= 0 {
		o.Limit = d.Limit
	}
	return o
}

// Run 执行一次扫描/体检。
//
// emit 会被多个 worker goroutine 并发调用，回调必须自行保证并发安全；
// 进度单元的定义是"一个 IP 的默认握手"或"一个 (IP, 域名) 判定"，
// 因此 Done 单调递增且不会超过 Total。
func Run(ctx context.Context, input string, opt Options, emit func(Event)) (*model.Report, error) {
	opt = opt.normalized()
	if emit == nil {
		emit = func(Event) {}
	}

	specs, parseErr := probe.ParseSpecs(input)
	if len(specs) == 0 {
		if parseErr != nil {
			return nil, parseErr
		}
		return nil, fmt.Errorf("没有可扫描的目标")
	}
	if parseErr != nil {
		emit(Event{Kind: EventNote, Note: "部分输入被忽略：" + parseErr.Error()})
	}

	report := &model.Report{
		Version: 1,
		Target:  strings.TrimSpace(input),
		Started: time.Now(),
		Params: model.Params{
			Port:        opt.Port,
			Concurrency: opt.Concurrency,
			Timeout:     opt.Timeout,
			Limit:       opt.Limit,
			NoSignal:    !opt.Signals,
		},
	}

	// 域名目标先解析成 IP，再按 (IP, 域名) 直接判定；纯域名输入即"快速体检"。
	domains := probe.Domains(specs)
	domainIPs, failedDomains := probe.ResolveDomains(ctx, domains)
	for _, d := range failedDomains {
		emit(Event{Kind: EventNote, Note: "DNS 解析失败，已跳过：" + d})
	}
	if len(domains) > 0 && len(domainIPs) == 0 {
		report.Finished = time.Now()
		return report, fmt.Errorf("域名全部解析失败")
	}

	var ips []netip.Addr
	for _, s := range specs {
		if s.Kind == probe.KindDomain {
			continue
		}
		ips = append(ips, s.Expand()...)
	}
	ips = probe.Dedupe(ips)

	type pair struct {
		ip     netip.Addr
		domain string
	}
	var direct []pair
	for d, list := range domainIPs {
		for _, ip := range list {
			direct = append(direct, pair{ip: ip, domain: d})
		}
	}
	sort.Slice(direct, func(i, j int) bool {
		if direct[i].domain != direct[j].domain {
			return direct[i].domain < direct[j].domain
		}
		return direct[i].ip.String() < direct[j].ip.String()
	})

	total := len(ips) + len(direct)
	if total == 0 {
		return nil, fmt.Errorf("没有可扫描的目标")
	}
	if total > opt.Limit {
		return nil, fmt.Errorf("目标展开后共 %d 个工作单元，超过上限 %d：请缩小范围，或在设置里调大上限", total, opt.Limit)
	}

	if len(ips) == 0 {
		report.Kind = "check"
	} else {
		report.Kind = "scan"
	}
	emit(Event{Kind: EventPlan, Done: 0, Total: total})

	judgeOpt := judge.Options{
		Port:          opt.Port,
		Timeout:       opt.Timeout,
		X25519Timeout: opt.Timeout,
		Roots:         opt.Roots,
		Signals:       opt.Signals,
	}

	var (
		mu       sync.Mutex
		verdicts []model.Verdict
		done     int
	)

	record := func(v model.Verdict) {
		mu.Lock()
		verdicts = append(verdicts, v)
		done++
		d := done
		mu.Unlock()
		emit(Event{Kind: EventVerdict, Done: d, Total: total, Verdict: &v})
	}
	skip := func(note string) {
		mu.Lock()
		done++
		d := done
		mu.Unlock()
		emit(Event{Kind: EventProgress, Done: d, Total: total, Note: note})
	}

	sem := make(chan struct{}, opt.Concurrency)
	var wg sync.WaitGroup
	run := func(fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			fn()
		}()
	}

	// 域名目标：解析到的每个 IP 各判一次，用来选出"证书最正规的那台"。
	for _, p := range direct {
		p := p
		run(func() {
			if ctx.Err() != nil {
				return
			}
			cand := model.Candidate{IP: p.ip.String(), Port: opt.Port, Domain: p.domain, Origin: "domain"}
			record(judge.Candidate(ctx, cand, judgeOpt))
		})
	}

	// IP 目标：先取默认证书，再把证书里的域名逐个回连校验（同站校验）。
	for _, ip := range ips {
		ip := ip
		run(func() {
			if ctx.Err() != nil {
				return
			}
			addr := ip.String()
			def := probe.Handshake(ctx, net.JoinHostPort(addr, fmt.Sprint(opt.Port)), probe.Options{
				Timeout: opt.Timeout,
				Roots:   opt.Roots,
			})
			if !def.OK || def.Cert == nil {
				skip("跳过 " + addr + "：无默认证书或握手失败")
				return
			}
			names := usableDomains(def.Cert.Domains())
			if len(names) > MaxDomainsPerIP {
				names = names[:MaxDomainsPerIP]
			}
			// 一个 IP 只占一个进度单元：它的候选判定都归在这一格里，
			// 否则 Total 需要在探测过程中动态变化，进度条会来回跳。
			if len(names) == 0 {
				skip("跳过 " + addr + "：默认证书里没有可用域名")
				return
			}
			for _, d := range names {
				cand := model.Candidate{IP: addr, Port: opt.Port, Domain: d, Origin: "scan"}
				v := judge.Candidate(ctx, cand, judgeOpt)
				v.Candidate.Default = def
				mu.Lock()
				verdicts = append(verdicts, v)
				mu.Unlock()
				emit(Event{Kind: EventVerdict, Total: total, Verdict: &v})
			}
			skip("")
		})
	}

	wg.Wait()

	report.Verdicts = rank(verdicts)
	report.Finished = time.Now()
	if err := ctx.Err(); err != nil {
		return report, err
	}
	return report, nil
}

// usableDomains 过滤掉通配符与空项：通配符不能直接填进 serverNames。
func usableDomains(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, d := range in {
		d = strings.TrimSpace(strings.ToLower(d))
		if d == "" || strings.Contains(d, "*") {
			continue
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}

// gradeOrder 把推荐度映射成排序权重，A 最优先。
func gradeOrder(g string) int {
	switch g {
	case "A":
		return 0
	case "B":
		return 1
	case "C":
		return 2
	case "D":
		return 3
	default:
		return 4
	}
}

// Rank 把判定结论按界面口径排序：通过者在前，再按推荐度、分数、域名、IP。
func Rank(verdicts []model.Verdict) []model.Verdict {
	return rank(verdicts)
}

// rank 让通过者排在前面，再按推荐度、分数、域名字典序排列。
func rank(verdicts []model.Verdict) []model.Verdict {
	sort.SliceStable(verdicts, func(i, j int) bool {
		a, b := verdicts[i], verdicts[j]
		if a.Pass != b.Pass {
			return a.Pass
		}
		if ga, gb := gradeOrder(a.Grade), gradeOrder(b.Grade); ga != gb {
			return ga < gb
		}
		if a.Score != b.Score {
			return a.Score < b.Score
		}
		if a.Candidate.Domain != b.Candidate.Domain {
			return a.Candidate.Domain < b.Candidate.Domain
		}
		return a.Candidate.IP < b.Candidate.IP
	})
	return verdicts
}

// Best 返回通过硬门槛的候选里推荐度最高的那一条。
//
// 比较次序与 rank 一致（推荐度 → 分数 → 域名字典序），最后再用握手延迟兜底：
// 同域名同分数时，延迟低的更适合当伪装域名。
func Best(r *model.Report) (model.Verdict, bool) {
	if r == nil {
		return model.Verdict{}, false
	}
	best := model.Verdict{}
	found := false
	for _, v := range r.Verdicts {
		if !v.Pass {
			continue
		}
		if !found || betterVerdict(v, best) {
			best, found = v, true
		}
	}
	return best, found
}

// betterVerdict 判断 a 是否优于 b，口径与 rank 的排序键一致。
func betterVerdict(a, b model.Verdict) bool {
	if ga, gb := gradeOrder(a.Grade), gradeOrder(b.Grade); ga != gb {
		return ga < gb
	}
	if a.Score != b.Score {
		return a.Score < b.Score
	}
	if la, lb := latencyOf(a), latencyOf(b); la != lb {
		return la < lb
	}
	if a.Candidate.Domain != b.Candidate.Domain {
		return a.Candidate.Domain < b.Candidate.Domain
	}
	return a.Candidate.IP < b.Candidate.IP
}

// latencyOf 取同站校验的握手延迟；没有握手记录时视为最慢，排在后面。
func latencyOf(v model.Verdict) time.Duration {
	if v.Candidate.SameSite == nil {
		return time.Duration(1<<62 - 1)
	}
	return v.Candidate.SameSite.Latency
}

// StatsOf 汇总一份报告的统计。
func StatsOf(r *model.Report) model.Stats {
	s := model.Stats{Total: len(r.Verdicts)}
	for _, v := range r.Verdicts {
		if v.Pass {
			s.Passed++
		} else {
			s.Failed++
		}
		switch v.Grade {
		case "A":
			s.GradeA++
		case "B":
			s.GradeB++
		case "C":
			s.GradeC++
		case "D":
			s.GradeD++
		}
	}
	return s
}

// Package onetest 是「一键测试」的编排：先识别本机出口画像，再按出口 ASN 生成候选池
// 批量扫描，ASN 池里没有通过硬门槛的候选时回退到同地区前缀。
package onetest

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/G1oow/Reality-ONE/internal/egress"
	"github.com/G1oow/Reality-ONE/internal/model"
	"github.com/G1oow/Reality-ONE/internal/scan"
)

// Kind 是一键测试报告的类型标记。
const Kind = "onetest"

// Deps 是一键测试依赖的外部能力，抽成字段便于离线测试注入。
type Deps struct {
	Lookup          func(context.Context) (egress.Info, error)
	ASNPrefixes     func(context.Context, string) ([]netip.Prefix, error)
	CountryPrefixes func(context.Context, string) ([]netip.Prefix, error)
	Scan            func(context.Context, string, scan.Options, func(scan.Event)) (*model.Report, error)
}

// Default 返回接入真实网络与扫描器的依赖。
func Default() Deps {
	client := egress.New()
	return Deps{
		Lookup:          client.Lookup,
		ASNPrefixes:     client.PrefixesForASN,
		CountryPrefixes: client.PrefixesForCountry,
		Scan:            scan.Run,
	}
}

// Result 是一次一键测试的产物。
type Result struct {
	Info      egress.Info
	Report    *model.Report
	Fallback  bool // 是否触发了地区回退
	ASNUnits  int  // ASN 阶段规划的 IP 数
	AreaUnits int  // 地区阶段规划的 IP 数
	Notes     []string
}

// Run 执行一次一键测试。
//
// 预算在采样阶段就按 opt.Limit 规划，不会静默超限：ASN 阶段最多用掉一半预算，
// 剩下的留给地区回退。emit 会被多个 worker 并发调用，实现方需自行保证并发安全。
func Run(ctx context.Context, opt scan.Options, deps Deps, emit func(scan.Event)) (Result, error) {
	if emit == nil {
		emit = func(scan.Event) {}
	}
	if deps.Lookup == nil || deps.Scan == nil {
		return Result{}, fmt.Errorf("一键测试依赖未初始化")
	}
	limit := opt.Limit
	if limit <= 0 {
		limit = scan.Default().Limit
	}

	started := time.Now()
	info, err := deps.Lookup(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("识别出口画像失败: %w", err)
	}
	res := Result{Info: info}
	emit(scan.Event{Kind: scan.EventNote, Note: "出口画像：" + info.String()})

	// 阶段 1：出口 ASN 的候选池。
	asnVerdicts, asnUnits, asnNotes := runStage(ctx, stageInput{
		label:  "阶段 1/2 · ASN 候选池",
		seed:   info.ASN,
		budget: asnBudgetOf(limit),
		prefixes: func() ([]netip.Prefix, error) {
			if deps.ASNPrefixes == nil {
				return nil, fmt.Errorf("未提供 ASN 前缀查询")
			}
			return deps.ASNPrefixes(ctx, info.ASN)
		},
		scan: deps.Scan,
		opt:  opt,
	}, emit)
	res.ASNUnits = asnUnits
	res.Notes = append(res.Notes, asnNotes...)

	// 阶段 2：ASN 池没有通过硬门槛的候选时，回退到同地区前缀。
	var areaVerdicts []model.Verdict
	areaBudget := limit - asnUnits
	switch {
	case hasPass(asnVerdicts):
		res.Notes = append(res.Notes, "ASN 候选池已命中通过硬门槛的域名，不再回退地区")
	case info.Country == "":
		res.Notes = append(res.Notes, "地区未知，无法回退同地区前缀")
	case areaBudget <= 0:
		res.Notes = append(res.Notes, "预算已用尽，无法回退同地区前缀")
	default:
		res.Fallback = true
		var areaNotes []string
		areaVerdicts, res.AreaUnits, areaNotes = runStage(ctx, stageInput{
			label:  "阶段 2/2 · 地区候选池",
			seed:   info.Country,
			budget: areaBudget,
			prefixes: func() ([]netip.Prefix, error) {
				if deps.CountryPrefixes == nil {
					return nil, fmt.Errorf("未提供地区前缀查询")
				}
				return deps.CountryPrefixes(ctx, info.Country)
			},
			scan: deps.Scan,
			opt:  opt,
		}, emit)
		res.Notes = append(res.Notes, areaNotes...)
	}

	all := append(append([]model.Verdict{}, asnVerdicts...), areaVerdicts...)
	res.Report = &model.Report{
		Version:  1,
		Kind:     Kind,
		Target:   info.String(),
		Started:  started,
		Finished: time.Now(),
		Params: model.Params{
			Port:        opt.Port,
			Concurrency: opt.Concurrency,
			Timeout:     opt.Timeout,
			Limit:       limit,
			NoSignal:    !opt.Signals,
		},
		Verdicts: scan.Rank(all),
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	return res, nil
}

// stageInput 描述一个扫描阶段。
type stageInput struct {
	label    string
	seed     string
	budget   int
	prefixes func() ([]netip.Prefix, error)
	scan     func(context.Context, string, scan.Options, func(scan.Event)) (*model.Report, error)
	opt      scan.Options
}

// runStage 采样一个阶段的候选池并跑一次扫描。
func runStage(ctx context.Context, in stageInput, emit func(scan.Event)) ([]model.Verdict, int, []string) {
	if err := ctx.Err(); err != nil {
		return nil, 0, nil
	}
	prefixes, err := in.prefixes()
	if err != nil {
		return nil, 0, []string{in.label + " 跳过：" + err.Error()}
	}
	addrs := egress.Sample(prefixes, in.budget, in.seed)
	if len(addrs) == 0 {
		return nil, 0, []string{in.label + " 跳过：没有采到可扫的 IP"}
	}
	emit(scan.Event{Kind: scan.EventNote, Note: fmt.Sprintf(
		"%s：%d 个前缀，采样 %d 个 IP", in.label, len(prefixes), len(addrs))})

	// 复用 scan.Run：默认证书、同站校验与判定都由它负责，这里只提供候选池。
	rep, runErr := in.scan(ctx, joinAddrs(addrs), in.opt, func(ev scan.Event) {
		// 阶段内部只透传判定结论，进度由上层按阶段预算折算。
		if ev.Kind == scan.EventVerdict {
			emit(ev)
		}
	})
	var notes []string
	if runErr != nil && ctx.Err() == nil {
		notes = append(notes, in.label+" 扫描未完成："+runErr.Error())
	}
	if rep == nil {
		return nil, len(addrs), notes
	}
	if len(rep.Verdicts) == 0 {
		notes = append(notes, in.label+" 没有产出候选（默认证书里没有可用域名，或全部不可达）")
	}
	return rep.Verdicts, len(addrs), notes
}

// asnBudgetOf 给 ASN 阶段分配预算：最多一半，至少 1 个。
func asnBudgetOf(limit int) int {
	if limit <= 1 {
		return 1
	}
	return limit / 2
}

func hasPass(vs []model.Verdict) bool {
	for _, v := range vs {
		if v.Pass {
			return true
		}
	}
	return false
}

// joinAddrs 把地址拼成 scan.Run 能解析的输入（一行一个）。
func joinAddrs(addrs []netip.Addr) string {
	var sb strings.Builder
	for _, a := range addrs {
		sb.WriteString(a.String())
		sb.WriteString("\n")
	}
	return sb.String()
}

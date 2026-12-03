// Package view 把判定结论折算成结果表上的展示维度：握手时间、证书时间、CDN、
// 热门、推荐、页面状态。
//
// 它只做展示：所有取值都来自 model.Verdict 里已有的事实，硬门槛与推荐度口径见
// internal/judge，这里既不新增判定，也不改变等级。
package view

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/G1oow/Reality-ONE/internal/judge"
	"github.com/G1oow/Reality-ONE/internal/model"
)

// 列文本里的固定标记。
const (
	TextUnknown = "未测" // 软信号关闭或该维度没有采集
	TextNone    = "无"  // 采集过且没有命中
	TextAbsent  = "-"  // 没有这项事实
)

// Options 说明这份报告是否采集过软信号。
//
// 关掉软信号时不发 HTTPS 请求，CDN、热门站与页面状态都没有事实依据，对应列记
// 「未测」而不是「无」，避免把没测当成没检出。
type Options struct {
	Signals bool
	Color   bool
}

// Metrics 是一行结果的六个展示维度。
//
// 它同时保留原始取值与「是否测得」，因此筛选与格式化都从这里派生，不各自解析文本。
type Metrics struct {
	HandshakeOK bool
	HandshakeMS int

	CertOK   bool
	CertDays int

	CDN string // 高 / 中 / 低 / 无 / 未测

	Hot      bool
	HotKnown bool

	Stars int

	PageKnown bool
	PageOK    bool
	PageCode  int
}

// Measure 从一条判定结论里取出展示维度；now 用于算证书剩余天数。
func Measure(v model.Verdict, opt Options, now time.Time) Metrics {
	m := Metrics{CDN: TextUnknown}

	if hs := v.Candidate.SameSite; hs != nil {
		if hs.OK {
			m.HandshakeOK = true
			m.HandshakeMS = int(hs.Latency.Milliseconds())
		}
		if c := hs.Cert; c != nil && !c.NotAfter.IsZero() {
			m.CertOK = true
			m.CertDays = int(math.Floor(c.NotAfter.Sub(now).Hours() / 24))
		}
	}

	m.Stars = judge.Stars(v.Grade)

	if !opt.Signals {
		return m
	}
	m.CDN = TextNone
	m.HotKnown = true
	m.PageKnown = true

	for _, s := range v.Signals {
		switch s.Name {
		case judge.SignalCDN:
			if s.Level != judge.LevelNone {
				m.CDN = s.Level
			}
		case judge.SignalHot:
			m.Hot = true
		}
	}
	if h := v.Candidate.HTTP; h != nil {
		m.PageOK = h.OK
		m.PageCode = h.StatusCode
	}
	return m
}

// HandshakeText 是握手耗时列。
func (m Metrics) HandshakeText() string {
	if !m.HandshakeOK {
		return TextAbsent
	}
	return strconv.Itoa(m.HandshakeMS) + "ms"
}

// CertText 是证书剩余时间列。
func (m Metrics) CertText() string {
	switch {
	case !m.CertOK:
		return "无效"
	case m.CertDays < 0:
		return "已过期"
	default:
		return strconv.Itoa(m.CertDays) + "天"
	}
}

// CDNText 是 CDN 列：高 / 中 / 低 / 无 / 未测。
func (m Metrics) CDNText() string { return m.CDN }

// HotText 是热门站列。
func (m Metrics) HotText() string {
	switch {
	case !m.HotKnown:
		return TextUnknown
	case m.Hot:
		return "✓"
	default:
		return TextAbsent
	}
}

// StarText 是推荐列：按星数重复 *，未通过硬门槛记 -。
//
// 表格里用 * 而不是 ★，是为了避免宽字符让列错位；星级口径与 judge.Stars 一致。
func (m Metrics) StarText() string {
	if m.Stars <= 0 {
		return TextAbsent
	}
	return strings.Repeat("*", m.Stars)
}

// PageText 是页面状态列。
func (m Metrics) PageText() string {
	switch {
	case !m.PageKnown:
		return TextUnknown
	case !m.PageOK:
		return "不可访问"
	case m.PageCode > 0:
		return strconv.Itoa(m.PageCode)
	default:
		return TextUnknown
	}
}

// StarBar 把推荐度渲染成 ★/☆ 星条，供表格之外的单行摘要使用。
func StarBar(grade string) string {
	n := judge.Stars(grade)
	if n <= 0 {
		return TextAbsent
	}
	return strings.Repeat("★", n) + strings.Repeat("☆", 5-n)
}

// Tri 是三态筛选条件。
type Tri int

const (
	TriAny Tri = iota
	TriYes
	TriNo
)

// PageRule 是页面状态的筛选条件。
type PageRule int

const (
	PageAny PageRule = iota
	PageReachable
	Page200
)

// Filter 是结果表上的筛选条件；零值表示全部显示。
type Filter struct {
	MinStars    int // 最低星数，0 不限
	CDN         Tri // CDN 检出情况
	Hot         Tri // 热门站情况
	MinCertDays int // 证书剩余天数下限，0 不限
	Page        PageRule
}

// Active 报告是否设置了任何条件。
func (f Filter) Active() bool { return f != Filter{} }

// Match 判断一条结果是否满足筛选条件。
//
// 条件与「未测」冲突时判为不匹配：要求「无 CDN」但没测过 CDN，不能算满足。
func (f Filter) Match(m Metrics) bool {
	if f.MinStars > 0 && m.Stars < f.MinStars {
		return false
	}

	cdnKnown := m.CDN != TextUnknown && m.CDN != TextNone
	switch f.CDN {
	case TriYes:
		if !cdnKnown {
			return false
		}
	case TriNo:
		if m.CDN != TextNone {
			return false
		}
	}

	switch f.Hot {
	case TriYes:
		if !m.HotKnown || !m.Hot {
			return false
		}
	case TriNo:
		if !m.HotKnown || m.Hot {
			return false
		}
	}

	if f.MinCertDays > 0 && (!m.CertOK || m.CertDays < f.MinCertDays) {
		return false
	}

	switch f.Page {
	case PageReachable:
		if !m.PageKnown || !m.PageOK {
			return false
		}
	case Page200:
		if !m.PageKnown || !m.PageOK || m.PageCode != 200 {
			return false
		}
	}
	return true
}

// Describe 把筛选条件写成一行，供候选池头部展示。
func (f Filter) Describe() string {
	parts := make([]string, 0, 5)
	if f.MinStars > 0 {
		parts = append(parts, fmt.Sprintf("推荐 ≥%d★", f.MinStars))
	}
	switch f.CDN {
	case TriYes:
		parts = append(parts, "有 CDN")
	case TriNo:
		parts = append(parts, "无 CDN")
	}
	switch f.Hot {
	case TriYes:
		parts = append(parts, "仅热门站")
	case TriNo:
		parts = append(parts, "排除热门站")
	}
	if f.MinCertDays > 0 {
		parts = append(parts, fmt.Sprintf("证书 ≥%d 天", f.MinCertDays))
	}
	switch f.Page {
	case PageReachable:
		parts = append(parts, "页面可访问")
	case Page200:
		parts = append(parts, "页面 200")
	}
	if len(parts) == 0 {
		return "无（显示全部）"
	}
	return strings.Join(parts, " · ")
}
